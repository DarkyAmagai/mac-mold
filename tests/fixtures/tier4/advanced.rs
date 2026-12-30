use std::cell::Cell;
use std::env;
use std::fs;
use std::panic;
use std::path::PathBuf;
use std::thread;

thread_local! {
    static TLS_VAL: Cell<u64> = const { Cell::new(100) };
}

trait Compute: Send + Sync {
    fn label(&self) -> &'static str;
    fn run(&self, x: i64) -> i64;
}

struct Multiplier(i64);
impl Compute for Multiplier {
    fn label(&self) -> &'static str {
        "mul"
    }
    fn run(&self, x: i64) -> i64 {
        x * self.0
    }
}

struct Adder(i64);
impl Compute for Adder {
    fn label(&self) -> &'static str {
        "add"
    }
    fn run(&self, x: i64) -> i64 {
        x + self.0
    }
}

#[link(name = "ffi_helper", kind = "static")]
extern "C" {
    static FFI_MAGIC: i32;
    fn ffi_add(a: i32, b: i32) -> i32;
    fn ffi_checksum(data: *const u8, len: usize) -> u32;
}

fn apply_closure<F: FnMut(i64) -> i64>(vals: &[i64], mut f: F) -> i64 {
    vals.iter().map(|&v| f(v)).sum()
}

fn main() {
    // 1. Threads + TLS
    TLS_VAL.with(|c| c.set(c.get() + 1)); // main thread: 101
    let mut handles = Vec::new();
    for tid in 1u64..=4 {
        handles.push(thread::spawn(move || {
            TLS_VAL.with(|c| {
                let before = c.get(); // must be fresh 100 per thread
                c.set(before + tid * 10);
                (tid, before, c.get())
            })
        }));
    }
    let mut thread_results = Vec::new();
    for h in handles {
        thread_results.push(h.join().expect("thread join failed"));
    }
    thread_results.sort_by_key(|t| t.0);
    let main_tls = TLS_VAL.with(|c| c.get());
    let summary: Vec<String> = thread_results
        .iter()
        .map(|(tid, b, a)| format!("t{}:{}->{}", tid, b, a))
        .collect();
    println!("threads_tls: main={} {}", main_tls, summary.join(" "));

    // 2. Panic unwinding (eh_frame / personality / LSDA)
    let ok_res = panic::catch_unwind(|| 21 * 2);
    // Suppress default panic hook output during expected unwind test
    let prev_hook = panic::take_hook();
    panic::set_hook(Box::new(|_| {}));
    let err_res = panic::catch_unwind(|| {
        panic!("expected-unwind-payload");
    });
    panic::set_hook(prev_hook);

    let err_msg = match err_res {
        Ok(_) => "UNEXPECTED_OK".to_string(),
        Err(payload) => {
            if let Some(s) = payload.downcast_ref::<&str>() {
                (*s).to_string()
            } else if let Some(s) = payload.downcast_ref::<String>() {
                s.clone()
            } else {
                "UNKNOWN_PAYLOAD".to_string()
            }
        }
    };
    println!("unwind: ok={} err={}", ok_res.unwrap(), err_msg);

    // 3. std::fs read/write/remove
    let tmp_dir = env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(env::temp_dir);
    let test_file = tmp_dir.join(format!("mac_mold_tier4_{}.txt", std::process::id()));
    let content = "tier4-fs-roundtrip-ok";
    fs::write(&test_file, content).expect("fs::write failed");
    let read_back = fs::read_to_string(&test_file).expect("fs::read_to_string failed");
    fs::remove_file(&test_file).expect("fs::remove_file failed");
    println!("fs: {}", read_back);

    // 4. Trait objects & closures
    let ops: Vec<Box<dyn Compute>> = vec![Box::new(Multiplier(3)), Box::new(Adder(5))];
    let mut acc = 10i64;
    let mut labels = Vec::new();
    for op in &ops {
        labels.push(op.label());
        acc = op.run(acc);
    }
    let mut bonus = 0i64;
    let closure_sum = apply_closure(&[1, 2, 3, 4], |v| {
        bonus += 1;
        v * 2 + bonus
    });
    println!("dyn_closure: ops={} acc={} csum={}", labels.join("+"), acc, closure_sum);

    // 5. C FFI (static .a library)
    let sample = b"mac-mold";
    let (magic, added, cksum) = unsafe {
        (
            FFI_MAGIC,
            ffi_add(123, 456),
            ffi_checksum(sample.as_ptr(), sample.len()),
        )
    };
    println!("ffi: magic={} add={} cksum={}", magic, added, cksum);
}
