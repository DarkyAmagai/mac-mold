#include <algorithm>
#include <iostream>
#include <string>
#include <vector>

std::vector<std::string> &ctor_log() {
    static std::vector<std::string> log;
    return log;
}

extern "C" int archive_touch(void);

struct MainGlobal {
    MainGlobal() { ctor_log().push_back("main_global"); }
};
static MainGlobal g_main_global;

__attribute__((constructor))
static void main_ctor(void) {
    ctor_log().push_back("main_ctor");
}

__attribute__((destructor))
static void main_dtor(void) {
    std::cout << "dtor: main_destructor_ok\n";
}

int main() {
    int a = archive_touch();
    auto items = ctor_log();
    std::sort(items.begin(), items.end());
    std::cout << "ctors:";
    for (size_t i = 0; i < items.size(); ++i) {
        std::cout << (i == 0 ? " " : ",") << items[i];
    }
    std::cout << " arch=" << a << "\n";
    return 0;
}
