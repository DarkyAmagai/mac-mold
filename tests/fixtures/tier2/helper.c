int g_counter = 37;
const int g_magic = 0x1234;
const char *g_greeting = "tier2-hello";

int helper_add(int a, int b) {
    return a + b;
}

int helper_mul(int a, int b) {
    return a * b;
}

/* Strong override of weak_overridden in main.c */
int weak_overridden(void) {
    return 999;
}
