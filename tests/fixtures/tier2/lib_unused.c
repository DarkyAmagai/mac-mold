/* Unreferenced archive member: should NOT break linking even though it references a nonexistent symbol */
extern int this_symbol_does_not_exist(void);

int unused_archive_fn(void) {
    return this_symbol_does_not_exist();
}
