#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

static void might_throw(bool fail) {
    if (fail) {
        throw std::runtime_error("cpp-exception-ok");
    }
}

int main() {
    std::vector<int> nums = {10, 20, 30, 40};
    int sum = 0;
    for (int n : nums) {
        sum += n;
    }

    std::string caught = "none";
    try {
        might_throw(true);
    } catch (const std::exception &e) {
        caught = e.what();
    }

    std::cout << "cpp: sum=" << sum << " caught=" << caught << "\n";
    return 0;
}
