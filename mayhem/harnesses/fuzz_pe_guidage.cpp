// pe_guidage: PeFile::GetPdbGuid/GetPdbAge/GetPdbFilepath (LLVM COFF reader, debug directory and
// CodeView RSDS record) — what `fakepdb_pe pe_guidage <pe_file>` (CommandPeGuidAge) reads.
//
// Not driven through CommandPeGuidAge::Run: that prints the GUID with Common::GUID::ToHex, whose
// struct declares `unsigned long Data1` (8 bytes on LP64 Linux, 4 on Windows), so it reads 24 bytes
// out of the 16-byte llvm::codeview::GUID on EVERY call (ASan stack-buffer-overflow at
// types/guid.cpp:10, whatever the input). With halting ASan the command target would report that
// one crash for every input and fuzz nothing else; the GUID is formatted with LLVM's own printer
// instead.
#include <unistd.h>

#include <llvm/DebugInfo/CodeView/GUID.h>
#include <llvm/Support/raw_ostream.h>

#include "fuzz_cli.h"
#include "pe/pe_file.h"
#include "types/hex.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    std::string in = fpdb_fuzz::MakeFile(data, size, ".dll");
    {
        FakePDB::PE::PeFile pefile(in);
        std::string text;
        llvm::raw_string_ostream os(text);
        os << pefile.GetPdbGuid();
        os << FakePDB::Common::Hex::IntToHex(pefile.GetPdbAge());
        os << pefile.GetPdbFilename().string();
        os.flush();
    }
    unlink(in.c_str());
    return 0;
}
