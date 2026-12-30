fn main() {
    let summary = mylib::summarize(&["rust", "arm64", "rust", "mold", "arm64", "rust"]);
    let f10 = mylib::fib(10);
    println!("cargo_app: summary={} fib10={}", summary, f10);
}
