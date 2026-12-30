/* Archive member A: references archive member B */
extern int archive_leaf_scale(int v);

int archive_compute(int x) {
    return archive_leaf_scale(x) + 3;
}
