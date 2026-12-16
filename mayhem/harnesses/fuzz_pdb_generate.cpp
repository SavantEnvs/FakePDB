// fakepdb_pdb pdb_generate [-l] <json> <out.pdb> [exe]: DB::load (nlohmann JSON -> Root),
// PdbCreator (GSI publics, symbols, section map) and the LLVM PDB writer, via the upstream
// CommandPdbGenerate. Built twice: without and with FAKEPDB_WITH_LABELS (the -l path).
//
// State kept across inputs: none besides stdin, which is pointed at /dev/null once (Root's
// from_json waits on getchar() after reporting a deserialisation error; with /dev/null that
// returns EOF at once instead of blocking).
#include <cstdio>
#include <unistd.h>

#include "commands/command_pdb_generate.h"
#include "fuzz_cli.h"

extern "C" int LLVMFuzzerInitialize(int*, char***) {
    if (!freopen("/dev/null", "r", stdin)) perror("freopen");
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    std::string in = fpdb_fuzz::MakeFile(data, size, ".json");
    std::string out = fpdb_fuzz::MakeFile(nullptr, 0, ".pdb");
    FakePDB::Commands::CommandPdbGenerate cmd;
    try {
#ifdef FAKEPDB_WITH_LABELS
        // -l is honoured only with the 4th (exe) argument; a missing exe makes PdbCreator take
        // the GUID/age from the JSON, which is what this target fuzzes.
        std::string exe = fpdb_fuzz::TmpDir() + "/fakepdb-fuzz-no-such.exe";
        fpdb_fuzz::RunCommand(cmd, {"fakepdb_pdb", "pdb_generate", "-l", in, out, exe});
#else
        fpdb_fuzz::RunCommand(cmd, {"fakepdb_pdb", "pdb_generate", in, out});
#endif
    } catch (const nlohmann::json::exception&) {
        // DB::load lets nlohmann's documented parse_error escape for text that is not JSON;
        // the CLI dies with that message. It is the library's error contract, not a defect.
    }
    unlink(in.c_str());
    unlink(out.c_str());
    return 0;
}
