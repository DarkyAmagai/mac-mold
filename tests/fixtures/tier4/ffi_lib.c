#include <stddef.h>
#include <stdint.h>

const int32_t FFI_MAGIC = 4242;

int32_t ffi_add(int32_t a, int32_t b) {
    return a + b;
}

uint32_t ffi_checksum(const uint8_t *data, size_t len) {
    uint32_t sum = 0;
    for (size_t i = 0; i < len; i++) {
        sum = (sum * 31u) + (uint32_t)data[i];
    }
    return sum;
}
