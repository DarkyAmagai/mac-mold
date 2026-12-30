#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Defined in helper.c */
extern int g_counter;
extern const int g_magic;
extern const char *g_greeting;
extern int helper_add(int a, int b);
extern int helper_mul(int a, int b);

/* Weak symbol defined here, overridden strongly in helper.c */
__attribute__((weak)) int weak_overridden(void) {
    return 111;
}

/* Weak symbol NOT overridden anywhere */
__attribute__((weak)) int weak_default(void) {
    return 222;
}

/* Defined in libmathutil.a (lib_a.o -> lib_b.o) */
extern int archive_compute(int x);

typedef int (*binop_fn)(int, int);

int main(void) {
    /* 1. Global mutable & const vars */
    g_counter += 5;
    printf("globals: counter=%d magic=%d greeting=%s\n", g_counter, g_magic, g_greeting);

    /* 2. Function pointers */
    binop_fn ops[2] = { helper_add, helper_mul };
    int r_add = ops[0](10, 20);
    int r_mul = ops[1](6, 7);
    printf("fnptrs: add=%d mul=%d\n", r_add, r_mul);

    /* 3. Weak symbols */
    printf("weak: overridden=%d default=%d\n", weak_overridden(), weak_default());

    /* 4. Static archive (.a) with transitive member dependency */
    printf("archive: compute(7)=%d\n", archive_compute(7));

    /* 5. Dynamic allocation (malloc/free) & string literals */
    const char *lit = "heap-string-ok";
    size_t len = strlen(lit) + 1;
    char *buf = (char *)malloc(len);
    if (!buf) {
        fprintf(stderr, "malloc failed\n");
        return 1;
    }
    memcpy(buf, lit, len);
    printf("heap: %s\n", buf);
    free(buf);

    return 0;
}
