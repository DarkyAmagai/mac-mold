use std::backtrace::Backtrace;
use std::env;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::sync::{Arc, Condvar, Mutex};
use std::thread;

#[inline(never)]
fn backtrace_marker_fn() -> String {
    let bt = Backtrace::force_capture();
    format!("{}", bt)
}

fn test_loopback_io() -> String {
    // Prefer TCP loopback; if sandbox blocks inet bind/connect, fall back cleanly to UnixStream::pair
    if let Ok(listener) = TcpListener::bind("127.0.0.1:0") {
        if let Ok(addr) = listener.local_addr() {
            if let Ok(mut client) = TcpStream::connect(addr) {
                let server = thread::spawn(move || {
                    let (mut stream, _) = listener.accept().expect("accept");
                    let mut buf = [0u8; 32];
                    let n = stream.read(&mut buf).expect("server read");
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    stream.write_all(b"pong-mold").expect("server write");
                    req
                });
                client.write_all(b"ping-mold").expect("client write");
                let mut resp = [0u8; 32];
                let n = client.read(&mut resp).expect("client read");
                let reply = String::from_utf8_lossy(&resp[..n]).to_string();
                let req = server.join().expect("server join");
                return format!("{}>{}", req, reply);
            }
        }
    }
    let (mut s1, mut s2) = UnixStream::pair().expect("UnixStream::pair");
    let server = thread::spawn(move || {
        let mut buf = [0u8; 32];
        let n = s1.read(&mut buf).expect("unix read");
        let req = String::from_utf8_lossy(&buf[..n]).to_string();
        s1.write_all(b"pong-mold").expect("unix write");
        req
    });
    s2.write_all(b"ping-mold").expect("client unix write");
    let mut resp = [0u8; 32];
    let n = s2.read(&mut resp).expect("client unix read");
    let reply = String::from_utf8_lossy(&resp[..n]).to_string();
    let req = server.join().expect("unix join");
    format!("{}>{}", req, reply)
}

fn main() {
    let is_stripped = env::args().any(|a| a == "--stripped");

    // 1. Backtrace capture
    let bt_str = backtrace_marker_fn();
    let bt_ok = if is_stripped {
        !bt_str.is_empty()
    } else {
        bt_str.contains("backtrace_marker_fn")
    };
    if !bt_ok {
        eprintln!("Backtrace did not contain expected symbol:\n{}", bt_str);
        std::process::exit(1);
    }

    // 2. Network loopback (TcpListener/TcpStream, fallback UnixStream if sandboxed)
    let net_res = test_loopback_io();

    // 3. std::process::Command
    let output = Command::new("/bin/echo")
        .arg("cmd-ok")
        .output()
        .expect("Command::output failed");
    assert!(output.status.success());
    let cmd_str = String::from_utf8_lossy(&output.stdout).trim().to_string();

    // 4. Arc + Mutex + Condvar handshake
    let pair = Arc::new((Mutex::new(0u32), Condvar::new()));
    let pair2 = Arc::clone(&pair);
    let t = thread::spawn(move || {
        let (lock, cvar) = &*pair2;
        let mut val = lock.lock().unwrap();
        *val = 99;
        cvar.notify_one();
    });
    let (lock, cvar) = &*pair;
    let mut val = lock.lock().unwrap();
    while *val == 0 {
        val = cvar.wait(val).unwrap();
    }
    let sync_val = *val;
    drop(val);
    t.join().unwrap();

    println!(
        "hardcore: bt={} net={} cmd={} sync={}",
        if bt_ok { "ok" } else { "fail" },
        net_res,
        cmd_str,
        sync_val
    );
}
