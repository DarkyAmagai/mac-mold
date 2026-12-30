#[link(name = "calc", kind = "dylib")]
extern "C" {
    fn calc_mul_add(a: i64, b: i64, c: i64) -> i64;
    fn calc_format_len(n: u32) -> usize;
}

fn main() {
    let r1 = unsafe { calc_mul_add(6, 7, 100) };
    let r2 = unsafe { calc_format_len(12345) };
    println!("cdylib: mul_add={} fmt_len={}", r1, r2);
}
