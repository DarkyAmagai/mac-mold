/* Archive member B: pulled in transitively by lib_a.o */
static const int SCALE_FACTOR = 10;

int archive_leaf_scale(int v) {
    return v * SCALE_FACTOR;
}
