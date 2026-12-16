// fakepdb_coff coff_createlib <json> <out.lib>: DB::load, SectionGeneral machine mapping,
// LibCreator (export list, x86 decoration) and LLVM writeImportLibrary, via the upstream
// CommandCoffCreatelib. stdin -> /dev/null once, as in fuzz_pdb_generate.cpp.
#include <cstdio>
#include <unistd.h>

#include "commands/command_coff_createlib.h"
#include "fuzz_cli.h"

extern "C" int LLVMFuzzerInitialize(int*, char***) {
    if (!freopen("/dev/null", "r", stdin)) perror("freopen");
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    std::string in = fpdb_fuzz::MakeFile(data, size, ".json");
    std::string out = fpdb_fuzz::MakeFile(nullptr, 0, ".lib");
    FakePDB::Commands::CommandCoffCreatelib cmd;
    try {
        fpdb_fuzz::RunCommand(cmd, {"fakepdb_coff", "coff_createlib", in, out});
    } catch (const nlohmann::json::exception&) {
        // nlohmann parse_error for non-JSON text: the CLI's error contract (see fuzz_pdb_generate.cpp).
    }
    unlink(in.c_str());
    unlink(out.c_str());
    return 0;
}
