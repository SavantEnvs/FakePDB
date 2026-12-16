// Shared helpers for the FakePDB CLI harnesses: each harness drives one upstream command class
// (the exact object the fakepdb_* executables dispatch to) through its public Run(argc, argv)
// entry, with the fuzz input staged as the command's input file.
#pragma once

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <unistd.h>
#include <vector>

namespace fpdb_fuzz {

// Scratch dir: $TMPDIR, falling back to /tmp (the image dir is read-only under Mayhem).
inline std::string TmpDir() {
    const char* t = getenv("TMPDIR");
    return (t && *t) ? std::string(t) : std::string("/tmp");
}

// Creates a fresh, uniquely named file with the given suffix; writes data (may be empty).
inline std::string MakeFile(const uint8_t* data, size_t size, const char* suffix) {
    std::string tmpl = TmpDir() + "/fakepdb-fuzz-XXXXXX" + suffix;
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    int fd = mkstemps(buf.data(), (int)std::string(suffix).size());
    if (fd < 0) {
        perror("mkstemps");
        abort();
    }
    size_t off = 0;
    while (off < size) {
        ssize_t n = write(fd, data + off, size - off);
        if (n <= 0) {
            perror("write");
            abort();
        }
        off += (size_t)n;
    }
    close(fd);
    return std::string(buf.data());
}

// Runs a command the way CommandExecutor::Run does after matching the name: Run(argc, argv)
// with argv[0] = program, argv[1] = command name, argv[2..] = the command's arguments.
template <typename Cmd>
inline int RunCommand(Cmd& cmd, std::vector<std::string> args) {
    std::vector<char*> argv;
    for (auto& a : args) argv.push_back(a.data());
    argv.push_back(nullptr);
    return cmd.Run((int)args.size(), argv.data());
}

}  // namespace fpdb_fuzz
