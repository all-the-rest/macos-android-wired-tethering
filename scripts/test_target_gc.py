#!/usr/bin/env python3
"""Regression tests for scripts/target-gc.py (stdlib unittest, no Cargo runs).

All fixtures are synthetic temporary directories; no real target/, hardware or
root paths are touched, and no build/fuzz/lint gate is invoked.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
from unittest.mock import patch
import importlib.util
import os
import sys
import tempfile
import time
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "target-gc.py")
SPEC = importlib.util.spec_from_file_location("target_gc", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
gc = importlib.util.module_from_spec(SPEC)
sys.modules["target_gc"] = gc  # needed by dataclasses on Python 3.9
SPEC.loader.exec_module(gc)

OLD_AGE_S = 10 * 86400
DEFAULT_MIN_AGE_S = 7 * 86400
CHUNK = 64 * 1024


def write_file(path: str, size: int = CHUNK, age_s: float = OLD_AGE_S) -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(b"x" * size)
    stamp = time.time() - age_s
    os.utime(path, (stamp, stamp))
    return path


def proc(tool: str, *, cwd: str | None, args: tuple[str, ...],
         env: dict[str, str] | None = None, raw: str | None = None,
         pid: int = 4242) -> gc.ProcessInfo:
    return gc.ProcessInfo(
        pid=pid, comm=tool, args=args, cwd=cwd, env=env,
        raw=raw if raw is not None else " ".join(args),
    )


class TargetGcTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="target-gc-test-")
        self.base = os.path.realpath(self.tmp.name)
        self.repo = os.path.join(self.base, "repo")
        self.root = os.path.join(self.repo, "target")
        self.fuzz_root = os.path.join(self.repo, "fuzz", "target")
        for target in (self.root, self.fuzz_root):
            os.makedirs(target, exist_ok=True)
            write_file(os.path.join(target, "CACHEDIR.TAG"), 128)
            write_file(os.path.join(target, ".rustc_info.json"), 128)
            write_file(os.path.join(target, ".cargo-lock"), 128)
        os.makedirs(os.path.join(self.repo, "fuzz"), exist_ok=True)
        self.other_cwd = os.path.join(self.base, "unrelated-cwd")
        os.makedirs(self.other_cwd, exist_ok=True)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def collect(self, paths: list[str], *, processes, max_bytes: int = CHUNK,
                min_age_s: float = DEFAULT_MIN_AGE_S, dry_run: bool = False,
                now_ns: int | None = None):
        roots = [gc.validate_target_dir(path, self.repo) for path in paths]
        return gc.run_gc(
            roots, self.repo, max_bytes, min_age_s,
            dry_run=dry_run, processes=processes, now_ns=now_ns,
        )

    def test_json_output_is_machine_readable(self) -> None:
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(gc, '__file__', os.path.join(self.base, 'empty', 'scripts', 'target-gc.py')):
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                self.assertEqual(gc.main(['--dry-run', '--json']), 0)
        self.assertEqual(json.loads(stdout.getvalue()), [])
        self.assertIn('no valid Cargo target roots', stderr.getvalue())

    # -- target validation -------------------------------------------------

    def test_validate_canonical_roots_and_reject_unsafe_paths(self) -> None:
        self.assertEqual(gc.validate_target_dir(self.root, self.repo), self.root)
        self.assertEqual(gc.validate_target_dir(self.fuzz_root, self.repo), self.fuzz_root)
        empty = os.path.join(self.repo, "target-empty")
        os.makedirs(empty)
        with self.assertRaises(gc.TargetValidationError):
            gc.validate_target_dir(empty, self.repo)
        with self.assertRaises(gc.TargetValidationError):
            gc.validate_target_dir(self.repo, self.repo)
        with self.assertRaises(gc.TargetValidationError):
            gc.validate_target_dir(os.path.join(self.repo, "fuzz", "corpus"), self.repo)
        link = os.path.join(self.repo, "target-link")
        os.symlink(self.root, link)
        with self.assertRaises(gc.TargetValidationError):
            gc.validate_target_dir(link, self.repo)
        outside = os.path.join(self.other_cwd, "target")
        os.makedirs(outside)
        write_file(os.path.join(outside, "CACHEDIR.TAG"), 128)
        with self.assertRaises(gc.TargetValidationError):
            gc.validate_target_dir(outside, self.repo)

    # -- fail-closed active build detection --------------------------------

    def test_relative_path_cargo_invocation_blocks_deletion(self) -> None:
        artifact = write_file(os.path.join(self.root, "debug", "deps", "libold.rlib"), 4 * CHUNK)
        table = [proc("cargo", cwd=self.repo, args=("cargo", "build"), env={})]
        reasons = gc.active_build_reasons(table, self.repo, [self.root, self.fuzz_root])
        self.assertTrue(reasons[self.root])
        self.assertTrue(reasons[self.fuzz_root])
        outcomes = self.collect([self.root], processes=table, max_bytes=CHUNK)
        self.assertEqual(outcomes[0].status, "skipped")
        self.assertIn("active in workspace cwd", outcomes[0].reason)
        self.assertTrue(os.path.isfile(artifact))

    def test_relative_path_fuzz_invocation_blocks_deletion(self) -> None:
        artifact = write_file(
            os.path.join(self.fuzz_root, "aarch64-apple-darwin", "release", "descriptors"),
            4 * CHUNK,
        )
        table = [proc("cargo-fuzz", cwd=os.path.join(self.repo, "fuzz"),
                      args=("cargo", "fuzz", "build"), env={})]
        outcomes = self.collect([self.fuzz_root], processes=table, max_bytes=CHUNK)
        self.assertEqual(outcomes[0].status, "skipped")
        self.assertTrue(os.path.isfile(artifact))

    def test_rustc_out_dir_from_unrelated_cwd_blocks_only_referenced_root(self) -> None:
        out_dir = os.path.join(self.root, "debug", "deps")
        os.makedirs(out_dir, exist_ok=True)
        table = [proc("rustc", cwd=self.other_cwd, env={},
                      args=("rustc", "--crate-name", "tether_core", "--out-dir", out_dir))]
        reasons = gc.active_build_reasons(table, self.repo, [self.root, self.fuzz_root])
        self.assertTrue(reasons[self.root])
        self.assertFalse(reasons[self.fuzz_root])

    def test_unknown_cwd_fails_closed(self) -> None:
        artifact = write_file(os.path.join(self.root, "debug", "deps", "libold.rlib"), 4 * CHUNK)
        table = [proc("cargo", cwd=None, args=("cargo", "build"), env={})]
        reasons = gc.active_build_reasons(table, self.repo, [self.root, self.fuzz_root])
        self.assertTrue(reasons[self.root])
        self.assertTrue(reasons[self.fuzz_root])
        outcomes = self.collect([self.root], processes=table, max_bytes=CHUNK)
        self.assertEqual(outcomes[0].status, "skipped")
        self.assertTrue(os.path.isfile(artifact))

    def test_unknown_environment_fails_closed(self) -> None:
        artifact = write_file(os.path.join(self.root, "debug", "deps", "libold.rlib"), 4 * CHUNK)
        table = [proc("cargo", cwd=self.other_cwd, args=("cargo", "build"), env=None)]
        reasons = gc.active_build_reasons(table, self.repo, [self.root, self.fuzz_root])
        self.assertTrue(reasons[self.root])
        self.assertTrue(reasons[self.fuzz_root])
        outcomes = self.collect([self.root], processes=table, max_bytes=CHUNK)
        self.assertEqual(outcomes[0].status, "skipped")
        self.assertTrue(os.path.isfile(artifact))

    def test_process_probe_failure_fails_closed(self) -> None:
        artifact = write_file(os.path.join(self.root, "debug", "deps", "libold.rlib"), 4 * CHUNK)
        outcomes = self.collect([self.root], processes=None, max_bytes=CHUNK)
        self.assertEqual(outcomes[0].status, "skipped")
        self.assertIn("fail closed", outcomes[0].reason)
        self.assertTrue(os.path.isfile(artifact))

    def test_unrelated_cargo_with_known_env_does_not_block(self) -> None:
        artifact = write_file(os.path.join(self.root, "debug", "deps", "libold.rlib"), 4 * CHUNK)
        table = [proc("cargo", cwd=self.other_cwd, args=("cargo", "build", "--release"), env={})]
        reasons = gc.active_build_reasons(table, self.repo, [self.root, self.fuzz_root])
        self.assertFalse(reasons[self.root])
        self.assertFalse(reasons[self.fuzz_root])
        outcomes = self.collect([self.root], processes=table, max_bytes=CHUNK)
        self.assertEqual(outcomes[0].status, "ok")
        self.assertFalse(os.path.exists(artifact))

    def test_cargo_target_dir_env_blocks_referenced_root(self) -> None:
        table = [proc("cargo", cwd=self.other_cwd, args=("cargo", "build"),
                      env={"CARGO_TARGET_DIR": self.fuzz_root})]
        reasons = gc.active_build_reasons(table, self.repo, [self.root, self.fuzz_root])
        self.assertFalse(reasons[self.root])
        self.assertTrue(reasons[self.fuzz_root])

    # -- hardlink accounting ----------------------------------------------

    def test_hardlink_with_external_link_is_never_deleted_or_counted_as_freed(self) -> None:
        inside_a = write_file(os.path.join(self.root, "debug", "deps", "libshared.rlib"), 4 * CHUNK)
        inside_b = os.path.join(self.root, "debug", "incremental", "libshared-copy.rlib")
        outside = os.path.join(self.other_cwd, "external-libshared.rlib")
        os.makedirs(os.path.dirname(inside_b), exist_ok=True)
        os.link(inside_a, inside_b)
        os.link(inside_a, outside)

        scan = gc.scan_target(self.root, "root")
        self.assertEqual(scan.total_bytes, 4 * CHUNK)
        self.assertEqual(scan.hardlinked_paths, 2)

        dry = self.collect([self.root], processes=[], max_bytes=CHUNK, dry_run=True)
        self.assertEqual(dry[0].freed_bytes, 0)
        self.assertTrue(os.path.isfile(inside_a))
        self.assertTrue(os.path.isfile(outside))

        real = self.collect([self.root], processes=[], max_bytes=CHUNK)
        self.assertEqual(real[0].freed_bytes, 0)
        self.assertIn("external links skipped", real[0].reason)
        self.assertTrue(os.path.isfile(inside_a))
        self.assertTrue(os.path.isfile(inside_b))
        self.assertTrue(os.path.isfile(outside))

    def test_hardlink_group_fully_inside_target_frees_size_once(self) -> None:
        first = write_file(os.path.join(self.root, "debug", "deps", "libshared.rlib"), 4 * CHUNK)
        second = os.path.join(self.root, "debug", "incremental", "libshared-copy.rlib")
        os.makedirs(os.path.dirname(second), exist_ok=True)
        os.link(first, second)

        outcomes = self.collect([self.root], processes=[], max_bytes=CHUNK)
        self.assertEqual(outcomes[0].freed_bytes, 4 * CHUNK)
        self.assertEqual(outcomes[0].removed_paths, 2)
        self.assertFalse(os.path.exists(first))
        self.assertFalse(os.path.exists(second))
        rescan = gc.scan_target(self.root, "root")
        self.assertEqual(rescan.total_bytes, 0)

    def test_dry_run_side_effect_free(self) -> None:
        artifact = write_file(os.path.join(self.root, "debug", "deps", "libold.rlib"), 4 * CHUNK)
        outcomes = self.collect([self.root], processes=[], max_bytes=CHUNK, dry_run=True)
        self.assertEqual(outcomes[0].status, "ok")
        self.assertEqual(outcomes[0].freed_bytes, 4 * CHUNK)
        self.assertEqual(outcomes[0].removed_paths, 1)
        self.assertTrue(os.path.isfile(artifact))
        self.assertFalse(os.path.exists(os.path.join(self.root, gc.LOCK_NAME)))

    # -- evidence, non-Cargo files, release outputs ------------------------

    def test_g1_evidence_and_non_cargo_files_are_preserved(self) -> None:
        protected = [
            "g1-report.json",
            "g1/tests.log",
            "g1/build.log",
            "g1/fuzz-build.log",
            "g1/fuzz-descriptors.log",
            "g1/fuzz-rndis.log",
            "g1/fuzz-ethernet.log",
            "g1/coverage.json",
            "g1/coverage.log",
            "g1/net-smoke.json",
            "g1/evidence/status-live.json",
            "g1/evidence/feth100.txt",
            "g1/evidence/dhcp.txt",
            "g1/evidence/routes.txt",
            "g1/evidence/dns-via-phone.txt",
            "g1/evidence/ping-gateway.txt",
            "g1/evidence/curl-https-google.txt",
            "g1/evidence/no-uplink/ping.txt",
            "g1/evidence/upload-1mb.txt",
            "g1/evidence/download-1mb.txt",
            "g1/evidence/stability.log",
            "g1/evidence/helper-uninstall/status.json",
            "g2-report.json",
            "net-smoke.json",
            "coverage.json",
            "notes.txt",
            "CACHEDIR.TAG",
            ".rustc_info.json",
            ".cargo-lock",
            "release/android-tether",
            "aarch64-apple-darwin/release/android-tether",
            "aarch64-apple-darwin/release/android-tether-helper",
            # Prefix protection is case-insensitive (fail-safe direction).
            "G1-REPORT.json",
            "debug/deps/Evidence-note.txt",
        ]
        for rel in protected:
            write_file(os.path.join(self.root, rel), 2 * CHUNK)
        disposable = [
            write_file(os.path.join(self.root, "debug", "deps", "libold.rlib"), 4 * CHUNK),
            write_file(os.path.join(self.root, "debug", "incremental", "old-chunk"), 4 * CHUNK),
            write_file(os.path.join(self.root, "dev-fulldebug", "deps", "libold.rlib"), 4 * CHUNK),
            write_file(os.path.join(self.root, "aarch64-apple-darwin", "debug", "deps", "libold.rlib"), 4 * CHUNK),
        ]
        outcomes = self.collect([self.root], processes=[], max_bytes=CHUNK)
        self.assertGreater(outcomes[0].freed_bytes, 0)
        for rel in protected:
            self.assertTrue(os.path.isfile(os.path.join(self.root, rel)), rel)
        for path in disposable:
            self.assertFalse(os.path.exists(path), path)

    def test_age_guard_and_threshold_stop(self) -> None:
        old = write_file(os.path.join(self.root, "debug", "deps", "libold.rlib"), 8 * CHUNK)
        recent = write_file(os.path.join(self.root, "debug", "deps", "libnew.rlib"),
                            8 * CHUNK, age_s=60)
        with self.assertRaises(argparse.ArgumentTypeError):
            gc._safe_min_age("0")
        outcomes = self.collect([self.root], processes=[], max_bytes=10 * CHUNK)
        self.assertEqual(outcomes[0].status, "ok")
        self.assertEqual(outcomes[0].freed_bytes, 8 * CHUNK)
        self.assertFalse(os.path.exists(old))
        self.assertTrue(os.path.isfile(recent))

    def test_lock_file_skips_real_and_dry_run(self) -> None:
        artifact = write_file(os.path.join(self.root, "debug", "deps", "libold.rlib"), 4 * CHUNK)
        lock = write_file(os.path.join(self.root, gc.LOCK_NAME), 16)
        for dry in (False, True):
            outcomes = self.collect([self.root], processes=[], max_bytes=CHUNK, dry_run=dry)
            self.assertEqual(outcomes[0].status, "skipped")
            self.assertTrue(os.path.isfile(artifact))
            self.assertTrue(os.path.isfile(lock))

    # -- nested fuzz target lifecycle -------------------------------------

    def test_root_and_nested_fuzz_target_lifecycle(self) -> None:
        g1_report = write_file(os.path.join(self.root, "g1-report.json"), 2 * CHUNK)
        g1_tests = write_file(os.path.join(self.root, "g1", "tests.log"), 2 * CHUNK)
        g1_evidence = write_file(os.path.join(self.root, "g1", "evidence", "status-live.json"), 2 * CHUNK)
        root_artifact = write_file(os.path.join(self.root, "debug", "deps", "libold.rlib"), 4 * CHUNK)
        root_release = write_file(os.path.join(self.root, "release", "android-tether"), 2 * CHUNK)

        fuzz_artifact = write_file(os.path.join(self.fuzz_root, "aarch64-apple-darwin", "release", "descriptors"), 4 * CHUNK)
        fuzz_artifact_2 = write_file(os.path.join(self.fuzz_root, "release", "rndis"), 4 * CHUNK)
        fuzz_metadata = [
            os.path.join(self.fuzz_root, "CACHEDIR.TAG"),
            os.path.join(self.fuzz_root, ".rustc_info.json"),
            os.path.join(self.fuzz_root, ".cargo-lock"),
        ]
        fuzz_non_cargo = [
            write_file(os.path.join(self.repo, "fuzz", "corpus", "seed-1"), CHUNK),
            write_file(os.path.join(self.repo, "fuzz", "artifacts", "crash-1"), CHUNK),
            write_file(os.path.join(self.repo, "fuzz", "coverage", "cov.json"), CHUNK),
        ]
        outcomes = self.collect(
            [self.root, self.fuzz_root], processes=[], max_bytes=CHUNK,
        )
        # The root target cannot reach the tiny test threshold because G1
        # evidence and release outputs are protected; fuzz/target can.
        self.assertEqual([o.status for o in outcomes], ["over-threshold", "ok"])
        self.assertFalse(os.path.exists(root_artifact))
        self.assertFalse(os.path.exists(fuzz_artifact))
        self.assertFalse(os.path.exists(fuzz_artifact_2))
        for path in (g1_report, g1_tests, g1_evidence, root_release, *fuzz_metadata, *fuzz_non_cargo):
            self.assertTrue(os.path.isfile(path), path)


if __name__ == "__main__":
    unittest.main()
