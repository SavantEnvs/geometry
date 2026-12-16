#!/usr/bin/env bash
#
# mayhem/build.sh — build the Boost.Geometry fuzz harnesses and a subset of upstream's unit tests.
#
# Boost.Geometry is header-only: the "project build" is the harness compile itself, so every
# harness TU (which instantiates the library templates) is compiled with $SANITIZER_FLAGS +
# $DEBUG_FLAGS. The rest of Boost (headers only) comes from the image at
# /opt/toolchains/deps/boost-1.89.0/include; this repo's include/ goes FIRST on the include path.
# Outputs land in mayhem/out/ (gitignored), so a `git clean -ffdX` tree rebuilds from scratch.
# A re-run only rebuilds what is older than its inputs (harness, include/, extensions, test/).
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${BOOST_DEPS:=/opt/toolchains/deps/boost-1.89.0/include}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE STANDALONE_FUZZ_MAIN COVERAGE_FLAGS BOOST_DEPS

SRC="${SRC:-/mayhem}"
cd "$SRC"
OUT="$SRC/mayhem/out"
mkdir -p "$OUT/obj" "$OUT/tests"

[ -d "$BOOST_DEPS/boost" ] || { echo "missing Boost headers at $BOOST_DEPS" >&2; exit 1; }

INC=(-I"$SRC/include" -I"$BOOST_DEPS")

# needs_build <output> <inputs...>: true when the output is missing or older than any input
# file (directories are scanned recursively).
needs_build() {
    local out="$1"; shift
    [ -e "$out" ] || return 0
    [ -n "$(find "$@" -newer "$out" -type f -print -quit 2>/dev/null)" ]
}
export -f needs_build

# Every fuzz binary gets the leak-detection opt-out (SPEC §6.2 item 15) and the run-once driver.
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/obj/standalone_main.o"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$OUT/obj/lsan_off.o"

build_harness() {
    local name="$1" src="$SRC/mayhem/harnesses/$1.cpp"
    local bin="$OUT/$name"
    if needs_build "$bin" "$src" "$SRC/mayhem/harnesses/fuzz_common.hpp" "$SRC/mayhem/build.sh" "$SRC/include"; then
        echo "[build] $name"
        $CXX -std=c++17 -O1 $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link \
            -I"$SRC/include" -I"$BOOST_DEPS" -c "$src" -o "$OUT/obj/$name.o"
        $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/obj/$name.o" "$OUT/obj/lsan_off.o" -o "$bin.tmp"
        $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/obj/standalone_main.o" "$OUT/obj/$name.o" "$OUT/obj/lsan_off.o" \
            -o "$bin-standalone"
        mv "$bin.tmp" "$bin"
    else
        echo "[up-to-date] $name"
    fi
}
export -f build_harness
export SRC OUT

HARNESSES=$(cd "$SRC/mayhem/harnesses" && ls fuzz_*.cpp | sed 's/\.cpp$//')

# Upstream unit tests (Boost.Test, header-only "included" variant), built with NORMAL flags —
# they are the functional oracle for mayhem/test.sh, not fuzz artifacts.
TESTS="io/wkt/wkt io/wkt/wkt_multi algorithms/line_interpolate algorithms/area/area
algorithms/is_valid algorithms/relate/relate_areal_areal
algorithms/set_operations/union/union algorithms/buffer/buffer_linestring algorithms/simplify
algorithms/convex_hull/convex_hull"
build_test() {
    local t="$1" name
    name=$(echo "$t" | tr '/' '_')
    if needs_build "$OUT/tests/$name" "$SRC/test" "$SRC/include" "$SRC/mayhem/build.sh"; then
        echo "[build-test] $t"
        $CXX -std=c++17 -O1 $COVERAGE_FLAGS -DBOOST_GEOMETRY_TEST_ONLY_ONE_TYPE \
            -I"$SRC/include" -I"$SRC/test" -I"$BOOST_DEPS" \
            "$SRC/test/$t.cpp" -o "$OUT/tests/$name.tmp"
        mv "$OUT/tests/$name.tmp" "$OUT/tests/$name"
    else
        echo "[up-to-date] test $t"
    fi
}
export -f build_test

{
    for h in $HARNESSES; do echo "build_harness $h"; done
    for t in $TESTS; do echo "build_test $t"; done
} | xargs -P "$MAYHEM_JOBS" -I{} bash -c 'set -euo pipefail; {}'

for h in $HARNESSES; do
    [ -x "$OUT/$h" ] && [ -x "$OUT/$h-standalone" ] || { echo "missing $h" >&2; exit 1; }
done
echo "build.sh: done"
