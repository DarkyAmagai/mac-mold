#include <string>
#include <vector>

std::vector<std::string> &ctor_log();

struct ExtraGlobal {
    ExtraGlobal() { ctor_log().push_back("extra_global"); }
};
static ExtraGlobal g_extra_global;

__attribute__((constructor))
static void extra_ctor(void) {
    ctor_log().push_back("extra_ctor");
}
