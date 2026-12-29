#!/usr/bin/env python3
"""target-gc.py -- bounded, fail-closed cleanup of Cargo target directories.

WHY
---
Cargo has no native size limit for target/. This script bounds the size of the
two intended Cargo output roots of this repository:

  * <repo>/target        -- workspace build + G1 evidence directory
  * <repo>/fuzz/target   -- nested cargo-fuzz build directory

It is an after-the-fact threshold cleanup, never a hard cap during a build and
never a daily sweep. It is only called after the relevant gate succeeded.

POLICY
------
* Fail-closed active-build detection: cargo/rustc/rustdoc/rustfmt/clippy-driver
  processes are checked via their command line AND their working directory
  (relative-path invocations such as `cd repo && cargo build` have no path in
  argv). If the process table, a candidate's cwd, or a candidate's environment
  cannot be inspected, deletion is refused.
* Hardlink-correct accounting: total size counts each (dev, ino) once; freed
  bytes are counted once per inode and only when every link of that inode was
  inside the scanned target roots and was actually unlinked. Groups with an
  external link are never deleted and never counted as freed.
* Conservative age/threshold policy: default threshold 5 GiB
  ($TARGET_GC_MAX_GB), default minimum age 7 days
  ($TARGET_GC_MIN_AGE_DAYS, floor 1 day). Future-dated and recently touched
  files are kept. Eviction stops as soon as the estimated unique size is at or
  below the threshold.
* Target validation: a target root must be an existing directory (not a
  symlink), inside this repository, named `target`, and carry Cargo target
  markers (`CACHEDIR.TAG`, `.rustc_info.json`, or a known profile directory).
* Evidence and non-Cargo preservation: only files below known Cargo build
  profile subtrees are candidates. `target/g1-report.json`, `target/g1/**`
  (tests/build/fuzz/coverage/net-smoke logs and `evidence/**`), other
  `g1*`/`g2*`/report/evidence files, top-level non-Cargo files, Cargo metadata
  and the `release/` outputs of the root target are never evicted. The nested
  `fuzz/target` additionally permits eviction of its disposable `release/`
  build outputs; `fuzz/corpus`, `fuzz/artifacts` and `fuzz/coverage` are
  outside the scanned roots.

USAGE
-----
  scripts/target-gc.py [--max-gb N] [--min-age-days N] [--target-dir DIR]
                       [--dry-run] [--json]

Without --target-dir both canonical roots are considered (missing roots are a
no-op). --target-dir may be repeated. --dry-run performs no writes at all,
including lock-file creation.

No hardware/root paths or fabricated evidence appear in this script; tests in
scripts/test_target_gc.py pin the policy with synthetic temporary trees.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import re
import stat
import subprocess
import sys
import time
from typing import Callable, Iterable, Sequence

LOCK_NAME = ".target-gc.lock"
CARGO_MARKERS = ("CACHEDIR.TAG", ".rustc_info.json", ".cargo-lock")

# Only these first-level components may ever be evicted from a target root.
# The root workspace target keeps release/ outputs because CI and verify-g1.sh
# check/publish them; fuzz/target is dedicated to disposable fuzz build output.
DEV_PROFILES = frozenset({"debug", "dev-fulldebug"})
FUZZ_PROFILES = DEV_PROFILES | frozenset({"release"})
CARGO_SUBDIRS = frozenset({
    "deps", "incremental", ".fingerprint", "build", "examples",
    "native", "tmp", "scratch", "saved-state.json",
})
CARGO_FILE_EXTS = frozenset({
    ".d", ".rlib", ".rmeta", ".a", ".so", ".dylib", ".dll",
    ".o", ".bc", ".pdb", ".exe",
})
TRIPLE_RE = re.compile(r"^[a-z0-9_]+-[a-z0-9_]+-[a-z0-9_-]+$")

# Evidence/protection prefixes at any depth inside a target root.
PROTECTED_PREFIXES = ("g1", "g2", "evidence", "report", "coverage", "net-smoke", "smoke")
PROTECTED_BASENAMES = frozenset({"CACHEDIR.TAG", ".rustc_info.json", ".cargo-lock", LOCK_NAME})
# Non-Cargo files directly inside target/ (logs, reports, JSON, captures) are
# protected structurally: profile_parts() only admits Cargo profile trees, so
# anything at the target root never reaches the evictable scope.

BUILD_TOOL_NAMES = frozenset({
    "cargo", "rustc", "rustdoc", "rustfmt", "clippy-driver",
    "cargo-fuzz", "cargo-llvm-cov", "llvm-cov",
})
ENV_PATH_KEYS = frozenset({
    "CARGO_TARGET_DIR", "CARGO_BUILD_TARGET_DIR", "CARGO_MANIFEST_DIR", "OUT_DIR",
})


class TargetValidationError(Exception):
    """Raised when a requested target directory is not a safe Cargo target."""


@dataclasses.dataclass(frozen=True)
class FileEntry:
    path: str
    rel: str
    mtime_ns: int
    size: int
    dev: int
    ino: int
    nlink: int


@dataclasses.dataclass(frozen=True)
class ScanResult:
    entries: list[FileEntry]
    total_bytes: int          # unique regular-file bytes, hardlink-deduplicated
    hardlinked_paths: int     # paths skipped because st_nlink > 1


@dataclasses.dataclass(frozen=True)
class EvictionGroup:
    key: tuple[int, int]
    size: int
    mtime_ns: int
    rels: tuple[str, ...]
    paths: tuple[str, ...]
    nlink: int

    @property
    def complete_in_target(self) -> bool:
        """True only when every link of this inode lives in the scanned roots."""
        return self.nlink == len(self.paths)


@dataclasses.dataclass(frozen=True)
class ProcessInfo:
    pid: int
    comm: str
    args: tuple[str, ...]
    cwd: str | None = None    # None = unknown (fail closed)
    env: dict[str, str] | None = None  # None = unknown (fail closed)
    raw: str = ""


@dataclasses.dataclass(frozen=True)
class GcOutcome:
    root: str
    status: str               # ok | skipped | failed
    reason: str
    total_bytes: int = 0
    freed_bytes: int = 0
    removed_paths: int = 0
    dry_run: bool = False


def log(msg: str) -> None:
    print(f"[{time.strftime('%F %T')}] target-gc: {msg}", file=sys.stderr, flush=True)


# ---------------------------------------------------------------------------
# Path validation and evidence / Cargo-artifact classification
# ---------------------------------------------------------------------------

def canonical_roots(repo_root: str) -> list[str]:
    repo = os.path.realpath(repo_root)
    return [os.path.join(repo, "target"), os.path.join(repo, "fuzz", "target")]


def is_within(path: str, parent: str) -> bool:
    try:
        return os.path.commonpath([path, parent]) == parent
    except ValueError:
        return False


def canonical_existing(path: str) -> str:
    """Resolve symlinks when the path exists; otherwise normalize lexically."""
    if os.path.exists(path):
        try:
            return os.path.realpath(path)
        except OSError:
            pass
    return os.path.normpath(os.path.abspath(path))


def validate_target_dir(target: str, repo_root: str) -> str:
    """Return the resolved target path or raise TargetValidationError."""
    repo = os.path.realpath(repo_root)
    if not target or not os.path.isabs(target):
        raise TargetValidationError("target path must be absolute")
    if os.path.islink(target):
        raise TargetValidationError(f"target is a symlink: {target}")
    resolved = os.path.realpath(target)
    if not os.path.isdir(resolved):
        raise TargetValidationError(f"not a directory: {target}")
    if os.path.basename(resolved) != "target":
        raise TargetValidationError(f"target basename must be 'target': {resolved}")
    if resolved == repo or is_within(repo, resolved):
        raise TargetValidationError(f"target must be inside the repository, not above it: {resolved}")
    if not is_within(resolved, repo):
        raise TargetValidationError(f"target is outside the repository: {resolved}")
    roots = canonical_roots(repo)
    if resolved not in roots:
        raise TargetValidationError(f"target is not one of the canonical roots {roots}: {resolved}")
    entries = set(os.listdir(resolved))
    has_marker = bool(entries.intersection(CARGO_MARKERS))
    profiles = DEV_PROFILES if resolved == roots[0] else FUZZ_PROFILES
    has_profile = any(name in profiles or TRIPLE_RE.match(name) for name in entries)
    if not (has_marker or has_profile):
        raise TargetValidationError(f"missing Cargo target markers in {resolved}")
    return resolved


def is_protected_component(name: str) -> bool:
    # Prefix match is case-insensitive (fail-safe direction: more protection);
    # marker basenames stay exact.
    return name in PROTECTED_BASENAMES or name.lower().startswith(PROTECTED_PREFIXES)


def profile_parts(rel_parts: Sequence[str], root_kind: str) -> tuple[tuple[str, ...], tuple[str, ...]] | None:
    """Split rel_parts into (profile prefix, remaining parts) if evictable scope."""
    profiles = FUZZ_PROFILES if root_kind == "fuzz" else DEV_PROFILES
    if not rel_parts or is_protected_component(rel_parts[0]):
        return None
    if rel_parts[0] in profiles:
        return (rel_parts[0],), rel_parts[1:]
    if (len(rel_parts) >= 2 and TRIPLE_RE.match(rel_parts[0])
            and rel_parts[1] in profiles):
        return (rel_parts[0], rel_parts[1]), rel_parts[2:]
    return None


def is_evictable_rel(rel_parts: Sequence[str], root_kind: str) -> bool:
    split = profile_parts(rel_parts, root_kind)
    if split is None:
        return False
    rest = split[1]
    if not rest:
        return False  # never delete the profile directory itself
    if any(is_protected_component(part) for part in rest):
        return False
    if rest[0] in CARGO_SUBDIRS:
        return True
    if rest[0].endswith(".dSYM"):
        return True  # macOS debug symbol bundle generated by Cargo
    if len(rest) == 1:
        name = rest[0]
        if name.startswith("."):
            return False
        ext = os.path.splitext(name)[1]
        return ext in CARGO_FILE_EXTS or ext == ""
    return False


def is_prunable_dir(rel_parts: Sequence[str], root_kind: str) -> bool:
    """Only empty directories inside Cargo profile subtrees may be pruned."""
    split = profile_parts(rel_parts, root_kind)
    return split is not None and bool(split[1])


def scan_target(root: str, root_kind: str) -> ScanResult:
    entries: list[FileEntry] = []
    seen_inodes: set[tuple[int, int]] = set()
    total = 0
    hardlinked_paths = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [
            d for d in dirnames
            if not os.path.islink(os.path.join(dirpath, d))
            and not is_protected_component(d)
        ]
        for name in filenames:
            full = os.path.join(dirpath, name)
            try:
                st = os.lstat(full)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode) or name in PROTECTED_BASENAMES:
                continue
            rel = os.path.relpath(full, root)
            rel_parts = rel.split(os.sep)
            if any(is_protected_component(part) for part in rel_parts):
                continue
            key = (st.st_dev, st.st_ino)
            if key not in seen_inodes:
                seen_inodes.add(key)
                total += st.st_size
            if st.st_nlink > 1:
                hardlinked_paths += 1
            entries.append(FileEntry(
                path=full, rel=rel, mtime_ns=st.st_mtime_ns,
                size=st.st_size, dev=st.st_dev, ino=st.st_ino, nlink=st.st_nlink,
            ))
    return ScanResult(entries, total, hardlinked_paths)


def candidate_groups(
    scans: Sequence[ScanResult], root_kinds: Sequence[str],
    min_age_s: float, now_ns: int,
) -> list[EvictionGroup]:
    """Group eligible files by inode across all scanned roots."""
    groups: dict[tuple[int, int], list[FileEntry]] = {}
    min_age_ns = int(min_age_s * 1_000_000_000)
    for scan, kind in zip(scans, root_kinds):
        for entry in scan.entries:
            if now_ns - entry.mtime_ns < min_age_ns:
                continue
            if not is_evictable_rel(entry.rel.split(os.sep), kind):
                continue
            groups.setdefault((entry.dev, entry.ino), []).append(entry)
    result: list[EvictionGroup] = []
    for key, members in groups.items():
        mtime_ns = max(m.mtime_ns for m in members)
        rels = tuple(sorted(m.rel for m in members))
        paths = tuple(sorted(m.path for m in members))
        nlink = members[0].nlink
        result.append(EvictionGroup(
            key=key, size=members[0].size, mtime_ns=mtime_ns,
            rels=rels, paths=paths, nlink=nlink,
        ))
    return sorted(result, key=lambda g: (g.mtime_ns, g.rels))


def _unlink_group(group: EvictionGroup) -> bool:
    """Unlink all links of an inode; return True only if no external link exists."""
    expected = group.nlink
    if expected != len(group.paths):
        return False
    for index, path in enumerate(group.paths):
        try:
            st = os.lstat(path)
        except OSError:
            return False
        if (not stat.S_ISREG(st.st_mode)
                or (st.st_dev, st.st_ino) != group.key
                or st.st_nlink != expected - index):
            return False
        try:
            os.unlink(path)
        except OSError as exc:
            log(f"WARN: cannot remove {path}: {exc}")
            return False
    return True


def prune_empty_dirs(root: str, root_kind: str) -> None:
    for dirpath, _dirnames, _filenames in os.walk(root, topdown=False, followlinks=False):
        rel = os.path.relpath(dirpath, root)
        if rel == "." or not is_prunable_dir(rel.split(os.sep), root_kind):
            continue
        try:
            os.rmdir(dirpath)  # only succeeds when empty
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Fail-closed active build detection
# ---------------------------------------------------------------------------

def tool_name(proc: ProcessInfo) -> str | None:
    for candidate in (proc.args[0] if proc.args else "", proc.comm):
        if not candidate:
            continue
        base = os.path.basename(candidate.strip("[]"))
        if base in BUILD_TOOL_NAMES or base.startswith("cargo-"):
            return base
    return None


class SystemProcessInspector:
    """Read process table + cwd/env with stdlib and platform utilities."""

    def snapshot(self) -> list[ProcessInfo] | None:
        raw = self._ps_output()
        if raw is None:
            return None
        lines = [line for line in raw.splitlines() if line.strip()]
        if not lines:
            return None  # empty process table means the probe failed
        processes: list[ProcessInfo] = []
        for line in lines:
            parts = line.lstrip().split(None, 2)
            if len(parts) < 2 or not parts[0].isdigit():
                continue
            pid = int(parts[0])
            comm = parts[1]
            args_line = parts[2] if len(parts) == 3 else ""
            tokens = tuple(args_line.split())
            info = ProcessInfo(pid=pid, comm=comm, args=tokens, raw=args_line)
            if pid == os.getpid() or tool_name(info) is None:
                processes.append(info)
                continue
            cwd = self._cwd(pid)
            env = self._env(pid)
            processes.append(dataclasses.replace(info, cwd=cwd, env=env))
        if not processes:
            return None  # non-empty output without a single parsable PID row: probe failed
        return processes

    @staticmethod
    def _ps_output() -> str | None:
        for cmd in (["ps", "-axo", "pid=,comm=,args="],
                    ["ps", "-eo", "pid=,comm=,args="]):
            try:
                done = subprocess.run(
                    cmd, capture_output=True, text=True, timeout=10,
                )
            except (OSError, subprocess.SubprocessError):
                continue
            if done.returncode == 0:
                return done.stdout
        return None

    @staticmethod
    def _cwd(pid: int) -> str | None:
        proc_cwd = f"/proc/{pid}/cwd"
        if os.path.exists(proc_cwd):
            try:
                return os.readlink(proc_cwd)
            except OSError:
                return None
        try:
            done = subprocess.run(
                ["lsof", "-a", "-p", str(pid), "-d", "cwd", "-Fn"],
                capture_output=True, text=True, timeout=10,
            )
            if done.returncode == 0:
                for line in done.stdout.splitlines():
                    if line.startswith("n") and len(line) > 1:
                        return line[1:]
        except (OSError, subprocess.SubprocessError):
            pass
        return None

    @staticmethod
    def _env(pid: int) -> dict[str, str] | None:
        proc_environ = f"/proc/{pid}/environ"
        if not os.path.exists(proc_environ):
            return None  # macOS does not expose another process' environment
        try:
            with open(proc_environ, "rb") as handle:
                data = handle.read()
        except OSError:
            return None
        env: dict[str, str] = {}
        for item in data.split(b"\0"):
            if b"=" not in item:
                continue
            key, value = item.split(b"=", 1)
            env[key.decode("utf-8", "replace")] = value.decode("utf-8", "replace")
        return env


def _resolve_arg_path(cwd: str, value: str) -> str:
    if not value:
        return ""
    if not os.path.isabs(value):
        value = os.path.join(cwd, value)
    return canonical_existing(value)


def active_build_reasons(
    processes: Iterable[ProcessInfo], repo_root: str, target_roots: Sequence[str],
) -> dict[str, list[str]]:
    """Map each target root to reasons why deletion must be refused."""
    repo = os.path.realpath(repo_root)
    roots = [os.path.realpath(path) for path in target_roots]
    blocked: dict[str, list[str]] = {root: [] for root in roots}
    for proc in processes:
        tool = tool_name(proc)
        if tool is None or proc.pid == os.getpid():
            continue
        cwd = canonical_existing(proc.cwd) if proc.cwd else None
        if cwd is None:
            reason = f"pid {proc.pid} ({tool}): unknown cwd -> fail closed"
            for root in roots:
                blocked[root].append(reason)
            continue
        if is_within(cwd, repo):
            # Relative-path invocations and inherited CARGO_TARGET_DIR make the
            # destination unprovable without the process environment; block all
            # canonical roots of this workspace.
            reason = f"pid {proc.pid} ({tool}): active in workspace cwd {cwd}"
            for root in roots:
                blocked[root].append(reason)
            continue
        if proc.env is None:
            # Unknown env on macOS: CARGO_TARGET_DIR could point into our roots.
            reason = f"pid {proc.pid} ({tool}): unknown environment -> fail closed"
            for root in roots:
                blocked[root].append(reason)
            continue
        # Process outside the workspace with a known environment: only block
        # roots that its argv/environment actually reference.
        path_tokens: list[str] = []
        for token in proc.args:
            value = token.split("=", 1)[1] if token.startswith("--") and "=" in token else token
            path_tokens.append(value)
        for key in ENV_PATH_KEYS:
            if key in proc.env:
                path_tokens.append(proc.env[key])
        hit: set[str] = set()
        fuzz_dir = os.path.join(repo, "fuzz")
        fuzz_root = os.path.realpath(os.path.join(repo, "fuzz", "target"))
        for root in roots:
            if root in proc.raw or (root == fuzz_root and fuzz_dir in proc.raw):
                hit.add(root)
        for token in path_tokens:
            resolved = _resolve_arg_path(cwd, token)
            if not resolved or resolved == cwd:
                continue
            matched_root = False
            for root in roots:
                if is_within(resolved, root):
                    hit.add(root)
                    matched_root = True
            if not matched_root and is_within(resolved, repo):
                # e.g. --manifest-path <repo>/Cargo.toml: destination may be
                # any target root of this workspace -> fail closed for both.
                hit.update(roots)
        for root in hit:
            blocked[root].append(f"pid {proc.pid} ({tool}): targets {root}")
    return blocked


# ---------------------------------------------------------------------------
# Garbage collection
# ---------------------------------------------------------------------------

def _positive_float(text: str) -> float:
    try:
        value = float(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive number") from exc
    if not (value > 0) or value != value or value == float("inf"):
        raise argparse.ArgumentTypeError("must be a finite positive number")
    return value


def _safe_min_age(text: str) -> float:
    value = _positive_float(text)
    if value < 1.0:
        raise argparse.ArgumentTypeError("minimum age must be at least 1 day")
    return value


def run_gc(
    roots: Sequence[str], repo_root: str, max_bytes: int, min_age_s: float,
    *, dry_run: bool, processes: Iterable[ProcessInfo] | None,
    now_ns: int | None = None,
) -> list[GcOutcome]:
    """Run the bounded policy over the given validated roots."""
    now_ns = time.time_ns() if now_ns is None else now_ns
    if processes is None:
        return [GcOutcome(path, "skipped", "process inspection failed -> fail closed")
                for path in roots]
    blocked = active_build_reasons(processes, repo_root, roots)
    outcomes: list[GcOutcome] = []
    for root in roots:
        root_kind = "fuzz" if os.path.realpath(root) == os.path.realpath(
            os.path.join(os.path.realpath(repo_root), "fuzz", "target")
        ) else "root"
        if blocked.get(root):
            outcomes.append(GcOutcome(
                root, "skipped", "active build: " + "; ".join(blocked[root][:3]),
            ))
            continue
        lock_path = os.path.join(root, LOCK_NAME)
        if not dry_run:
            try:
                fd = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            except FileExistsError:
                outcomes.append(GcOutcome(root, "skipped", "another target-gc run holds the lock"))
                continue
            except OSError as exc:
                outcomes.append(GcOutcome(root, "skipped", f"cannot create lock: {exc}"))
                continue
            os.write(fd, str(os.getpid()).encode("ascii"))
            os.close(fd)
        elif os.path.exists(lock_path):
            outcomes.append(GcOutcome(root, "skipped", "another target-gc run holds the lock"))
            continue
        try:
            scan = scan_target(root, root_kind)
            groups = candidate_groups([scan], [root_kind], min_age_s, now_ns)
            total = scan.total_bytes
            freed = 0
            removed = 0
            skipped_hardlinks = 0
            for group in groups:
                if total - freed <= max_bytes:
                    break
                if not group.complete_in_target:
                    skipped_hardlinks += 1
                    continue
                if dry_run:
                    freed += group.size
                    removed += len(group.paths)
                    continue
                if _unlink_group(group):
                    freed += group.size
                    removed += len(group.paths)
                else:
                    log(f"WARN: skipping hardlink group {group.rels[0]} (external link or race)")
            if not dry_run and removed:
                prune_empty_dirs(root, root_kind)
            remaining = total - freed
            status = "ok" if remaining <= max_bytes else "over-threshold"
            reason = (
                f"{total / 1024**3:.2f} GiB unique -> "
                f"{'would free' if dry_run else 'freed'} {freed / 1024**3:.2f} GiB "
                f"({removed} paths, {scan.hardlinked_paths} hardlinked paths seen, "
                f"{skipped_hardlinks} hardlink groups with external links skipped); "
                f"remaining ~{remaining / 1024**3:.2f} GiB"
            )
            outcomes.append(GcOutcome(
                root, status, reason, total, freed, removed, dry_run,
            ))
        finally:
            if not dry_run:
                try:
                    os.unlink(lock_path)
                except OSError:
                    pass
    return outcomes


def main(argv: Sequence[str] | None = None) -> int:
    script_dir = os.path.dirname(os.path.abspath(__file__))
    repo_root = os.path.dirname(script_dir)
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--max-gb", type=_positive_float,
                    default=_positive_float(os.environ.get("TARGET_GC_MAX_GB", "5")),
                    help="threshold in GiB (default: $TARGET_GC_MAX_GB or 5)")
    ap.add_argument("--min-age-days", type=_safe_min_age,
                    default=_safe_min_age(os.environ.get("TARGET_GC_MIN_AGE_DAYS", "7")),
                    help="minimum untouched age in days, >= 1 (default: $TARGET_GC_MIN_AGE_DAYS or 7)")
    ap.add_argument("--target-dir", action="append", default=None,
                    help="validated Cargo target root (repeatable; default: both canonical roots)")
    ap.add_argument("--dry-run", action="store_true",
                    default=os.environ.get("TARGET_GC_DRY_RUN", "") == "1",
                    help="report without any filesystem writes")
    ap.add_argument("--json", action="store_true", help="emit machine-readable results")
    args = ap.parse_args(argv)

    max_bytes = int(args.max_gb * 1024 ** 3)
    min_age_s = args.min_age_days * 86400
    explicit = args.target_dir is not None
    requested = list(args.target_dir) if explicit else canonical_roots(repo_root)
    roots: list[str] = []
    for path in requested:
        candidate = path if os.path.isabs(path) else os.path.join(repo_root, path)
        if not explicit and not os.path.exists(candidate):
            log(f"no target dir at {candidate} -- nothing to do")
            continue
        try:
            roots.append(validate_target_dir(candidate, repo_root))
        except TargetValidationError as exc:
            log(f"REFUSING: {exc}")
            return 2
    if not roots:
        log("no valid Cargo target roots -- nothing to do")
        if args.json:
            print(json.dumps([], indent=2))
        return 0

    log(f"roots={roots} limit={args.max_gb:g} GiB min_age={args.min_age_days:g}d "
        f"dry_run={args.dry_run}")
    inspector = SystemProcessInspector()
    try:
        processes: list[ProcessInfo] | None = inspector.snapshot()
    except Exception:  # pragma: no cover - defensive fail-closed boundary
        processes = None
    outcomes = run_gc(
        roots, repo_root, max_bytes, min_age_s,
        dry_run=args.dry_run, processes=processes,
    )
    for outcome in outcomes:
        log(f"{outcome.root}: [{outcome.status}] {outcome.reason}")
    if args.json:
        print(json.dumps([dataclasses.asdict(o) for o in outcomes], indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
