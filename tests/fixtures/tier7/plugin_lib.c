extern int base_mul(int x);

int plugin_run(int x) {
    return base_mul(x) + 5;
}
