#!/usr/bin/env bash
#
# mayhem/test.sh — known-answer tests of the three FakePDB CLIs (built by mayhem/build.sh with normal
# flags into build/tests). Upstream ships no test suite; each case runs a CLI on a committed input
# (mayhem/testdata: two lld-link-built DLLs from sample.c and IDA-style JSON dbs) and asserts the
# output: GUID/age strings, the exported names/sections in the JSON it writes, the public symbols and
# GUID in the PDB it writes (read back with llvm-pdbutil), the import symbols in the .lib (llvm-nm).
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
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

BIN=build/tests
TD=mayhem/testdata
for b in fakepdb_pe fakepdb_pdb fakepdb_coff; do
  [ -x "$BIN/$b" ] || { echo "missing $BIN/$b — mayhem/build.sh did not build it" >&2; emit_ctrf fakepdb-cli 0 1; exit 1; }
done
PDBUTIL="$(command -v llvm-pdbutil-19 || command -v llvm-pdbutil || echo /usr/lib/llvm-19/bin/llvm-pdbutil)"
NM="$(command -v llvm-nm-19 || command -v llvm-nm || echo /usr/lib/llvm-19/bin/llvm-nm)"
W="$(mktemp -d "${TMPDIR:-/tmp}/fakepdb-test.XXXXXX")"
trap 'rm -rf "$W"' EXIT

passed=0 failed=0
check() {  # <name> <command...>: the command must exit 0
  local name="$1"; shift
  if "$@" >"$W/log" 2>&1; then passed=$((passed+1)); echo "PASS $name"
  else failed=$((failed+1)); echo "FAIL $name"; sed 's/^/    /' "$W/log" | head -20; fi
}
has() { grep -qF -- "$2" "$1"; }   # <file> <literal>

# pe_guidage prints GUID::ToHex(guid) + hex(age). Upstream's GUID struct uses `unsigned long Data1`,
# which is 8 bytes on LP64 Linux (4 on Windows), so today's Linux output is shuffled and its last
# bytes are read past the 16-byte GUID. Accept today's output (its stable prefix) or the correct
# Windows-layout one, so a patch that fixes the struct still passes.
guidage_ok() {  # <out> <buggy-prefix> <correct> <age>
  [ "$1" = "$3" ] || { [ "${1#"$2"}" != "$1" ] && [ "${1: -1}" = "$4" ] && [ "${#1}" -eq $(( ${#2} + 9 )) ]; }
}
t_guidage64() { out="$("$BIN/fakepdb_pe" pe_guidage "$TD/sample64.dll" </dev/null)"; echo "got: $out"
  guidage_ok "$out" 5B1286AB7ED980694C4C20445044422E 7ED9806986AB5B124C4C44205044422E1 1; }
t_guidage32() { out="$("$BIN/fakepdb_pe" pe_guidage "$TD/sample32.dll" </dev/null)"; echo "got: $out"
  guidage_ok "$out" C26FFE15E29843454C4C20445044422E E2984345FE15C26F4C4C44205044422E1 1; }
t_guidage_junk() { printf 'not a pe' > "$W/junk.dll"; out="$("$BIN/fakepdb_pe" pe_guidage "$W/junk.dll" </dev/null)"; echo "got: $out"
  [ "$out" = "00000000000000000000000" ] || [[ "$out" =~ ^0{14}[0-9A-F]{8}0$ ]]; }
# The GUID/age PdbCreator copies from the exe's RSDS record into the PDB (no ToHex involved).
t_pdb_exe_guid() {
  "$BIN/fakepdb_pdb" pdb_generate "$TD/db64.json" "$W/x.pdb" "$TD/sample64.dll" </dev/null || return 1
  "$PDBUTIL" dump -summary "$W/x.pdb" > "$W/x.txt" || return 1
  cat "$W/x.txt"
  has "$W/x.txt" 'GUID: {7ED98069-86AB-5B12-4C4C-44205044422E}' && has "$W/x.txt" 'Age: 1'
}
t_exports_json() {
  "$BIN/fakepdb_pe" pe_exports "$TD/sample64.dll" "$W/e64.json" </dev/null || return 1
  tr -d ' \n' < "$W/e64.json" > "$W/e64.min"; cat "$W/e64.min"; echo
  has "$W/e64.min" '"architecture":"x86"' && has "$W/e64.min" '"bitness":64' \
    && has "$W/e64.min" '"filename":"sample64.dll"' \
    && has "$W/e64.min" '"name":"fakepdb_add"' && has "$W/e64.min" '"name":"fakepdb_mul"' \
    && has "$W/e64.min" '"name":"fakepdb_data"' && has "$W/e64.min" '"name":".text"'
}
t_exports_stdout32() {
  "$BIN/fakepdb_pe" pe_exports "$TD/sample32.dll" > "$W/e32.txt" </dev/null || return 1
  cat "$W/e32.txt"
  has "$W/e32.txt" 'Name   : fakepdb_add' && has "$W/e32.txt" 'Name   : fakepdb_mul' && has "$W/e32.txt" 'Ordinal: 3'
}
t_pdb() {
  "$BIN/fakepdb_pdb" pdb_generate "$TD/db64.json" "$W/o.pdb" </dev/null || return 1
  "$PDBUTIL" dump -publics -summary "$W/o.pdb" > "$W/pdb.txt" || return 1
  cat "$W/pdb.txt"
  has "$W/pdb.txt" '`fakepdb_add`' && has "$W/pdb.txt" '`fakepdb_mul`' && has "$W/pdb.txt" '`fakepdb_data`' \
    && has "$W/pdb.txt" '{04030201-0605-0807-090A-0B0C0D0E0F10}' && has "$W/pdb.txt" 'Age: 3' \
    && ! has "$W/pdb.txt" 'add_loop'
}
t_pdb_labels() {
  "$BIN/fakepdb_pdb" pdb_generate -l "$TD/db64.json" "$W/l.pdb" "$W/no-such.exe" </dev/null || return 1
  "$PDBUTIL" dump -publics "$W/l.pdb" > "$W/pdbl.txt" || return 1
  cat "$W/pdbl.txt"
  has "$W/pdbl.txt" '`fakepdb_add:::add_loop`' && has "$W/pdbl.txt" '`fakepdb_add`'
}
t_lib32() {
  "$BIN/fakepdb_coff" coff_createlib "$TD/db32.json" "$W/o32.lib" </dev/null || return 1
  "$NM" "$W/o32.lib" > "$W/nm32.txt" || return 1
  cat "$W/nm32.txt"
  has "$W/nm32.txt" '__imp__fakepdb_add' && has "$W/nm32.txt" '__imp__fakepdb_mul'
}
t_lib64() {
  "$BIN/fakepdb_coff" coff_createlib "$TD/db64.json" "$W/o64.lib" </dev/null || return 1
  "$NM" "$W/o64.lib" > "$W/nm64.txt" || return 1
  cat "$W/nm64.txt"
  has "$W/nm64.txt" '__imp_fakepdb_add' && ! has "$W/nm64.txt" '__imp__fakepdb_add'
}

check pe_guidage_64 t_guidage64
check pe_guidage_32 t_guidage32
check pe_guidage_not_pe t_guidage_junk
check pe_exports_json_64 t_exports_json
check pe_exports_stdout_32 t_exports_stdout32
check pdb_generate t_pdb
check pdb_generate_labels t_pdb_labels
check pdb_generate_exe_guid t_pdb_exe_guid
check coff_createlib_x86 t_lib32
check coff_createlib_x64 t_lib64

emit_ctrf fakepdb-cli "$passed" "$failed"
