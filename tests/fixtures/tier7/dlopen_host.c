#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>

/* Weak-imported symbol that is intentionally absent at link & runtime */
extern int missing_weak_fn(void) __attribute__((weak_import));

typedef int (*plugin_fn)(int);

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: dlopen_host <path-to-libplugin.dylib>\n");
        return 2;
    }

    void *handle = dlopen(argv[1], RTLD_NOW);
    if (!handle) {
        fprintf(stderr, "dlopen failed: %s\n", dlerror());
        return 1;
    }

    plugin_fn fn = (plugin_fn)dlsym(handle, "plugin_run");
    if (!fn) {
        fprintf(stderr, "dlsym failed: %s\n", dlerror());
        dlclose(handle);
        return 1;
    }

    int res = fn(6);
    dlclose(handle);

    const char *weak_status = (missing_weak_fn == NULL) ? "null" : "nonnull";
    printf("dlopen: plugin=%d weak_missing=%s\n", res, weak_status);
    return 0;
}
