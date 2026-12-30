#include <string>
#include <vector>

std::vector<std::string> &ctor_log();

struct ArchiveGlobal {
    ArchiveGlobal() { ctor_log().push_back("arch_global"); }
};
static ArchiveGlobal g_arch_global;

__attribute__((constructor))
static void arch_ctor(void) {
    ctor_log().push_back("arch_ctor");
}

extern "C" int archive_touch(void) {
    return 77;
}
