#[no_mangle]
pub extern "C" fn calc_mul_add(a: i64, b: i64, c: i64) -> i64 {
    let v: Vec<i64> = vec![a * b, c];
    v.into_iter().sum()
}

#[no_mangle]
pub extern "C" fn calc_format_len(n: u32) -> usize {
    let s = format!("dylib-val-{}", n);
    s.len()
}
