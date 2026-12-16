#!/usr/bin/env bash
#
# mayhem/build.sh — FakePDB: sanitized libFuzzer harnesses over the three CLIs' commands, plus a
# normal-flags build of the upstream CLIs (fakepdb_pe / fakepdb_pdb / fakepdb_coff) for test.sh.
# Runs as `mayhem` in /mayhem. Offline and re-runnable: the only dependency is the distro LLVM 19
# (llvm-19-dev, installed by mayhem/Dockerfile); nlohmann json is vendored upstream.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
LLVM_DIR="$(llvm-config-19 --cmakedir)"
LLVM_INC="$(llvm-config-19 --includedir)"
LLVM_LIBDIR="$(llvm-config-19 --libdir)"

# Coverage instrumentation for the fuzzed project code, without linking libFuzzer's main. Only when
# libFuzzer is the engine and sanitizers are on (the sancov callbacks come with their runtimes).
COV_FLAGS=""
if [ -n "$SANITIZER_FLAGS" ] && [ "$LIB_FUZZING_ENGINE" = "-fsanitize=fuzzer" ]; then
  COV_FLAGS="-fsanitize=fuzzer-no-link"
fi
FUZZ_CXXFLAGS="$SANITIZER_FLAGS $COV_FLAGS $DEBUG_FLAGS -O1"

# 1) The project's common library (PeFile, DB, Segment, GUID, commands), sanitized + instrumented.
cmake -S src_cpp -B build/fuzz -G Ninja -DCMAKE_BUILD_TYPE=None \
      -DLLVM_DIR="$LLVM_DIR" \
      -DCMAKE_C_FLAGS="$FUZZ_CXXFLAGS" -DCMAKE_CXX_FLAGS="$FUZZ_CXXFLAGS"
cmake --build build/fuzz -j"$MAYHEM_JOBS" --target fakepdb_common

# The per-CLI sources (PDB creator, import-lib creator) live in the executables, not the library:
# compile them the same way for the harnesses.
INC=(-Isrc_cpp/src_common -Isrc_cpp/src_pdb -Isrc_cpp/src_coff -Isrc_cpp/src_pe -I"$LLVM_INC" -DJSON_DIAGNOSTICS=1)
OBJ=build/fuzz/mayhem-obj
mkdir -p "$OBJ"
for s in src_pdb/pdb/pdb_creator.cpp src_pdb/pdb/pdb_symfactory.cpp src_coff/coff/lib_creator.cpp; do
  $CXX -std=c++20 $FUZZ_CXXFLAGS "${INC[@]}" -c "src_cpp/$s" -o "$OBJ/$(basename "${s%.cpp}").o"
done
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$OBJ/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OBJ/standalone_main.o"

LIBS=(build/fuzz/libfakepdb_common.a -L"$LLVM_LIBDIR" -Wl,-rpath,"$LLVM_LIBDIR" -lLLVM-19 -lpthread)

# 2) Harnesses: fuzzer + standalone reproducer each.
build_harness() {  # <name> <source> [extra objs / defines...]
  local name="$1" src="$2"; shift 2
  local defs=() objs=()
  for a in "$@"; do case "$a" in -D*) defs+=("$a");; *) objs+=("$a");; esac; done
  $CXX -std=c++20 $FUZZ_CXXFLAGS "${INC[@]}" -Imayhem/harnesses "${defs[@]}" -c "mayhem/harnesses/$src" -o "$OBJ/$name.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OBJ/$name.o" "${objs[@]}" "$OBJ/lsan_off.o" "${LIBS[@]}" -o "/mayhem/fuzz_$name"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OBJ/standalone_main.o" "$OBJ/$name.o" "${objs[@]}" "$OBJ/lsan_off.o" "${LIBS[@]}" -o "/mayhem/fuzz_$name-standalone"
}
build_harness pe_guidage fuzz_pe_guidage.cpp
PDB_OBJS=("$OBJ/pdb_creator.o" "$OBJ/pdb_symfactory.o")
build_harness pdb_generate fuzz_pdb_generate.cpp "${PDB_OBJS[@]}"
build_harness pdb_generate_labels fuzz_pdb_generate.cpp -DFAKEPDB_WITH_LABELS "${PDB_OBJS[@]}"
build_harness coff_createlib fuzz_coff_createlib.cpp "$OBJ/lib_creator.o"

# 3) The upstream CLIs with normal flags, for mayhem/test.sh.
cmake -S src_cpp -B build/tests -G Ninja -DCMAKE_BUILD_TYPE=Release \
      -DLLVM_DIR="$LLVM_DIR" \
      -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS"
cmake --build build/tests -j"$MAYHEM_JOBS"
