use std::collections::HashMap;
use std::env;

fn main() {
    println!("Hello from mac-mold Tier 3 (Rust std)!");

    // Vec & String
    let mut items: Vec<String> = vec![
        String::from("alpha"),
        String::from("beta"),
        String::from("gamma"),
    ];
    items.push(format!("count={}", items.len()));
    println!("vec: {}", items.join(","));

    // HashMap (sorted for deterministic output)
    let mut map: HashMap<&str, i32> = HashMap::new();
    map.insert("arm64", 64);
    map.insert("macho", 2);
    map.insert("mold", 1);
    let mut keys: Vec<&&str> = map.keys().collect();
    keys.sort();
    let pairs: Vec<String> = keys
        .iter()
        .map(|k| format!("{}={}", k, map[*k]))
        .collect();
    println!("map: {}", pairs.join(" "));

    // Command-line args (skip argv[0])
    let args: Vec<String> = env::args().skip(1).collect();
    println!("args: {}", args.join("|"));

    // Environment variable
    let env_val = env::var("MAC_MOLD_TEST_ENV").unwrap_or_else(|_| String::from("UNSET"));
    println!("env: {}", env_val);
}
