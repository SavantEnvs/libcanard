#!/usr/bin/env bash
# mayhem/build.sh — builds the libcanard fuzz harnesses (libFuzzer + standalone reproducers) and upstream's own
# Unity test suite. libcanard is a single C file (libcanard/canard.c + header-only lib/cavl2), so each harness
# compiles it directly with the sanitizer flags; upstream's CMake only drives tests/demos behind clang-tidy,
# cppcheck and -Werror, so the tests are compiled here with the same sources, defines and C/C++ standards.
# Idempotent and offline: everything goes to build-mayhem/ (gitignored by upstream's build*/ rule).
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${UNITY_SRC:=/opt/toolchains/deps/unity-51d2db9/src}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
OUT="$SRC/build-mayhem"
mkdir -p "$OUT/tests"

INC=(-I"$SRC/libcanard" -I"$SRC/lib/cavl2" -I"$SRC/mayhem/harnesses")

# 1+2) Fuzz harnesses. canard.c is compiled into each with the sanitizer flags (assertions on: CANARD_ASSERT is
# assert(), and the library's asserts are part of the oracle) and SanCov via $LIB_FUZZING_ENGINE.
for h in fuzz_rx fuzz_ops fuzz_roundtrip; do
  # shellcheck disable=SC2086
  $CC -std=c11 -O1 $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "${INC[@]}" \
      "$SRC/mayhem/harnesses/$h.c" "$SRC/libcanard/canard.c" "$SRC/mayhem/lsan_off.c" -o "$OUT/$h"
  # shellcheck disable=SC2086
  $CC -std=c11 -O1 $SANITIZER_FLAGS $DEBUG_FLAGS "${INC[@]}" "$STANDALONE_FUZZ_MAIN" \
      "$SRC/mayhem/harnesses/$h.c" "$SRC/libcanard/canard.c" "$SRC/mayhem/lsan_off.c" -o "$OUT/$h-standalone"
done

# 3) Upstream's test suite (tests/CMakeLists.txt), normal flags, 64-bit C11 variant of its matrix.
UDEFS=(-DUNITY_INCLUDE_DOUBLE=1 -DUNITY_SUPPORT_64=1 -DUNITY_SHORTHAND_AS_RAW=1)
TINC=(-I"$SRC/libcanard" -isystem "$SRC/lib/cavl2" -isystem "$UNITY_SRC/src")
# shellcheck disable=SC2086
$CC -O1 -g $COVERAGE_FLAGS "${UDEFS[@]}" -isystem "$UNITY_SRC/src" -c "$UNITY_SRC/src/unity.c" -o "$OUT/tests/unity.o"
# shellcheck disable=SC2086
$CC -std=c11 -O1 -g $COVERAGE_FLAGS -isystem "$SRC/lib/cavl2" -c "$SRC/libcanard/canard.c" -o "$OUT/tests/canard.o"
for t in test_helpers test_intrusive_util test_intrusive_tx test_intrusive_rx test_intrusive_rx_filter \
         test_intrusive_rx_admission test_intrusive_rx_session test_intrusive_misc; do
  # shellcheck disable=SC2086
  $CC -std=c11 -O1 -g $COVERAGE_FLAGS "${UDEFS[@]}" "${TINC[@]}" "$SRC/tests/src/$t.c" "$OUT/tests/unity.o" \
      -o "$OUT/tests/$t"
done
for t in test_api_tx test_api_rx test_api_roundtrip test_api_tx_queue test_api_rx_edge test_api_lifecycle; do
  # shellcheck disable=SC2086
  $CXX -std=c++20 -O1 -g $COVERAGE_FLAGS "${UDEFS[@]}" "${TINC[@]}" "$SRC/tests/src/$t.cpp" "$OUT/tests/canard.o" \
      "$OUT/tests/unity.o" -o "$OUT/tests/$t"
done
