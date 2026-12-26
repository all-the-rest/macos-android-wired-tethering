#!/usr/bin/env bash
set -euo pipefail

# Deterministic G1 evidence run.  The macOS feth/BPF smoke test is only
# executed when the privileged helper is already running; otherwise the report
# records it as skipped.  This never escalates privileges itself.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
mkdir -p target/g1

echo "== ratchet fast gates =="
if command -v ratchet >/dev/null 2>&1; then
  ratchet check
else
  echo "ratchet not installed; skipping fast gates"
fi

echo "== rustfmt =="
cargo fmt --all -- --check

echo "== clippy =="
cargo clippy --workspace --all-targets -- -D warnings

echo "== tests =="
cargo test --workspace --all-targets 2>&1 | tee target/g1/tests.log

echo "== arm64 release build =="
cargo build --release --target aarch64-apple-darwin --workspace 2>&1 | tee target/g1/build.log

TEST_STATS="$(python3 - target/g1/tests.log <<'PY'
import re, sys
text = open(sys.argv[1], encoding='utf-8', errors='replace').read()
passed = failed = 0
for match in re.finditer(r'test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed', text):
    passed += int(match.group(1))
    failed += int(match.group(2))
print(f"{passed} {failed}")
PY
)"
TEST_PASSED="${TEST_STATS%% *}"
TEST_FAILED="${TEST_STATS##* }"
TEST_COUNT=$((TEST_PASSED + TEST_FAILED))

FUZZ_STATUS="skipped"
FUZZ_DETAIL="cargo-fuzz or nightly toolchain unavailable"
if command -v cargo-fuzz >/dev/null 2>&1 && rustup run nightly rustc --version >/dev/null 2>&1; then
  echo "== fuzz build =="
  (cd fuzz && cargo +nightly fuzz build) 2>&1 | tee "$ROOT/target/g1/fuzz-build.log"
  FUZZ_STATUS="passed"
  FUZZ_DETAIL=""
  for target in descriptors rndis ethernet; do
    echo "== fuzz $target =="
    if ! (cd fuzz && cargo +nightly fuzz run "$target" -- -max_total_time=8 -print_final_stats=1) \
        >"$ROOT/target/g1/fuzz-$target.log" 2>&1; then
      FUZZ_STATUS="failed"
      FUZZ_DETAIL="target $target failed"
    fi
  done
fi

COVERAGE_STATUS="skipped"
COVERAGE_LINES=""
if command -v cargo-llvm-cov >/dev/null 2>&1 && rustup component list --installed 2>/dev/null | grep -q 'llvm-tools'; then
  echo "== coverage =="
  if cargo llvm-cov --workspace --json --summary-only \
      --output-path target/g1/coverage.json >target/g1/coverage.log 2>&1; then
    COVERAGE_STATUS="measured"
    COVERAGE_LINES="$(python3 - target/g1/coverage.json <<'PY'
import json, sys
totals = json.load(open(sys.argv[1], encoding='utf-8'))["data"][0]["totals"]["lines"]
print(f"{totals['covered']} {totals['count']} {totals['percent']:.2f}")
PY
)"
  else
    COVERAGE_STATUS="failed"
    echo "coverage measurement failed; see target/g1/coverage.log"
  fi
fi

echo "== net-smoke =="
set +e
NET_SMOKE_JSON="$(cargo run -q -p tether-cli -- net-smoke --json 2>/dev/null)"
NET_SMOKE_STATUS=$?
set -e
printf '%s\n' "$NET_SMOKE_JSON" > target/g1/net-smoke.json
case "$NET_SMOKE_STATUS" in
  0) NET_SMOKE_STATE="passed" ;;
  3) NET_SMOKE_STATE="skipped" ;;
  *) NET_SMOKE_STATE="failed" ;;
esac
if [ "$NET_SMOKE_STATUS" -ne 0 ]; then
  echo "net-smoke exited with $NET_SMOKE_STATUS ($NET_SMOKE_STATE)"
fi

COMMIT="unversioned"
if git -C "$ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  COMMIT="$(git -C "$ROOT" rev-parse HEAD)"
fi

python3 - "$TEST_COUNT" "$TEST_PASSED" "$TEST_FAILED" "$FUZZ_STATUS" "$FUZZ_DETAIL" "$COMMIT" "$NET_SMOKE_STATE" "$COVERAGE_STATUS" "$COVERAGE_LINES" <<'PY'
import json, pathlib, sys
(count, passed, failed, fuzz_status, fuzz_detail, commit, smoke_state,
 coverage_status, coverage_lines) = sys.argv[1:]
req_path = pathlib.Path("docs/requirements.json")
requirements = json.loads(req_path.read_text())["requirements"]
req_summary = {"total": len(requirements)}
for requirement in requirements:
    status = requirement["status"]
    req_summary[status] = req_summary.get(status, 0) + 1
coverage = {"status": coverage_status}
if coverage_status == "measured":
    covered, total, percent = coverage_lines.split()
    coverage.update({
        "lines_covered": int(covered),
        "lines_total": int(total),
        "lines_percent": float(percent),
        "report": "target/g1/coverage.json",
    })
else:
    coverage["report"] = None
limitations = [
    "real-device G2 verification is separate; this report covers synthetic G1 "
    "plus the macOS runtime smoke",
    "no NCM/ECM data path",
]
if smoke_state == "passed":
    limitations.append("privileged feth/BPF/scutil paths executed by net-smoke")
else:
    limitations.append("macOS feth/BPF smoke requires the privileged helper")
if coverage_status == "measured":
    limitations.append(
        f"line coverage {coverage['lines_percent']:.2f}% overall; "
        "privileged helper paths are exercised only by the net-smoke check"
    )
else:
    limitations.append("line coverage not measured")
report = {
    "g1": {
        "protocol_core": "verified" if int(failed) == 0 else "failed",
        "macos_runtime_smoke": smoke_state,
    },
    "commit": commit,
    "tests": {"count": int(count), "passed": int(passed), "failed": int(failed)},
    "fuzz": {"status": fuzz_status, "detail": fuzz_detail,
             "targets": ["descriptors", "rndis", "ethernet"],
             "max_total_time_seconds": 8},
    "coverage": coverage,
    "build": {"target": "aarch64-apple-darwin", "status": "passed"},
    "requirements": req_summary,
    "limitations": limitations,
}
pathlib.Path("target/g1-report.json").write_text(json.dumps(report, indent=2) + "\n")
print(json.dumps(report, indent=2))
PY

# Only after every G1 gate above succeeded (set -e): pin the GC policy with
# synthetic tests, then bound the canonical Cargo targets. The GC keeps
# target/g1-report.json, target/g1/**, release outputs and non-Cargo files; a
# GC refusal must never change the exit status of the gates above.
echo "== target-gc policy tests =="
python3 "$ROOT/scripts/test_target_gc.py"

echo "== target-gc (post-gate, evidence-protected) =="
python3 "$ROOT/scripts/target-gc.py" || echo "target-gc skipped; G1 gate status preserved"
