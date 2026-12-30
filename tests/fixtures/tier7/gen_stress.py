#!/usr/bin/env python3
"""Generate a large multi-object C stress test (40 files, 10,000 functions,
10,000 globals, 10,000 string literals, cross-file calls & function pointer table)."""
import os
import sys

def main():
    if len(sys.argv) < 2:
        print("usage: gen_stress.py <out_dir> [num_files=40] [funcs_per_file=250]", file=sys.stderr)
        sys.exit(2)
    out_dir = sys.argv[1]
    num_files = int(sys.argv[2]) if len(sys.argv) > 2 else 40
    funcs_per_file = int(sys.argv[3]) if len(sys.argv) > 3 else 250
    os.makedirs(out_dir, exist_ok=True)

    # Generate unit_00.c .. unit_{N-1}.c
    for u in range(num_files):
        next_u = (u + 1) % num_files
        lines = [
            "#include <stdint.h>",
            "#include <stddef.h>",
            f"extern uint64_t fn_{next_u:02d}_000(uint64_t x);",
        ]
        # Globals & string literals
        for f in range(funcs_per_file):
            val = (u * 1000 + f) + 1
            lines.append(f"uint64_t g_{u:02d}_{f:03d} = {val}ULL;")
            lines.append(f'const char *s_{u:02d}_{f:03d} = "str_{u:02d}_{f:03d}";')
        # Functions
        for f in range(funcs_per_file):
            if f == funcs_per_file - 1 and u < num_files - 1:
                body = f"return x + g_{u:02d}_{f:03d} + (uint64_t)s_{u:02d}_{f:03d}[4] + fn_{next_u:02d}_000(1ULL);"
            else:
                body = f"return x + g_{u:02d}_{f:03d} + (uint64_t)s_{u:02d}_{f:03d}[4];"
            lines.append(f"uint64_t fn_{u:02d}_{f:03d}(uint64_t x) {{ {body} }}")
        with open(os.path.join(out_dir, f"unit_{u:02d}.c"), "w") as fp:
            fp.write("\n".join(lines) + "\n")

    # Generate driver.c with function pointer table over all functions
    dlines = [
        "#include <stdint.h>",
        "#include <stdio.h>",
        "typedef uint64_t (*stress_fn)(uint64_t);",
    ]
    for u in range(num_files):
        for f in range(funcs_per_file):
            dlines.append(f"extern uint64_t fn_{u:02d}_{f:03d}(uint64_t x);")
    dlines.append("static const stress_fn dispatch_table[] = {")
    for u in range(num_files):
        for f in range(funcs_per_file):
            dlines.append(f"    fn_{u:02d}_{f:03d},")
    dlines.append("};")
    dlines.append("""
int main(void) {
    size_t count = sizeof(dispatch_table) / sizeof(dispatch_table[0]);
    uint64_t acc = 0;
    for (size_t i = 0; i < count; ++i) {
        acc = (acc * 31ULL) ^ dispatch_table[i]((uint64_t)i);
    }
    printf("stress: funcs=%zu acc=%llu\\n", count, (unsigned long long)acc);
    return 0;
}
""")
    with open(os.path.join(out_dir, "driver.c"), "w") as fp:
        fp.write("\n".join(dlines) + "\n")

if __name__ == "__main__":
    main()
