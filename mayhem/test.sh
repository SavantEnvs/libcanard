#!/usr/bin/env bash
# mayhem/test.sh — runs upstream's Unity test suite (tests/src/*, built by mayhem/build.sh). Each Unity runner
# asserts concrete values (encoded CAN IDs/frames, reassembled payloads, CRCs, error counters) and prints
# "N Tests F Failures I Ignored"; the per-test PASS/FAIL lines are counted into a CTRF report.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

TESTS=(test_helpers test_intrusive_util test_intrusive_tx test_intrusive_rx test_intrusive_rx_filter
       test_intrusive_rx_admission test_intrusive_rx_session test_intrusive_misc
       test_api_tx test_api_rx test_api_roundtrip test_api_tx_queue test_api_rx_edge test_api_lifecycle)
passed=0 failed=0 skipped=0
for t in "${TESTS[@]}"; do
  bin="$SRC/build-mayhem/tests/$t"
  if [ ! -x "$bin" ]; then
    echo "missing test runner $bin (mayhem/build.sh must build it)" >&2
    failed=$((failed + 1)); continue
  fi
  out="$("$bin" 2>&1)"; rc=$?
  echo "$out"
  p=$(grep -cE ':PASS$' <<<"$out"); f=$(grep -cE ':FAIL(:|$)' <<<"$out"); s=$(grep -cE ':IGNORE(:|$)' <<<"$out")
  # A runner that reports no results, disagrees with its own summary, or exits non-zero counts as a failure.
  summary=$(grep -E '^[0-9]+ Tests [0-9]+ Failures [0-9]+ Ignored' <<<"$out" | tail -1)
  if [ -z "$summary" ] || [ "$rc" -ne 0 ] || [ "$p" -eq 0 ]; then
    echo "FAIL: $t (rc=$rc, summary='${summary}', passed=$p)" >&2
    [ "$f" -eq 0 ] && f=1
  else
    read -r st _ sf _ si _ <<<"$summary"
    if [ "$st" -ne $((p + f + s)) ] || [ "$sf" -ne "$f" ]; then
      echo "FAIL: $t counts disagree with its summary '$summary'" >&2
      [ "$f" -eq 0 ] && f=1
    fi
  fi
  passed=$((passed + p)); failed=$((failed + f)); skipped=$((skipped + s))
done
emit_ctrf "unity" "$passed" "$failed" "$skipped"
