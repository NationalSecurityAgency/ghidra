// cp-proxy — transparent capture proxy for Ghidra's decompile.exe
//
// Drop-in replacement for decompile.exe: Java starts this process (same stdin/stdout
// pipes), we forward the SAME bytes to decompile_real.exe in both directions while
// logging them to disk, then relay the real child's output verbatim.
//
// This is Stage 0 G2/G4 instrumentation only — not the eventual Rust backend.
// std-only, no external crates.
//
// Usage (capture mode):
//   cp-proxy --out-dir <dir> --real-exe <path> -- child args...
//
// Usage (replay mode):
//   cp-proxy --replay <out-file>
//
// Env: CP_LOG_MAX default 8388608 bytes per direction.

use std::env;
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Write};
use std::path::PathBuf;
use std::process::{exit, Command, Stdio};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_MAX: u64 = 8 * 1024 * 1024;
const CHUNK: usize = 4096;

fn eprintln_err(msg: &str) {
    let _ = writeln!(io::stderr(), "[cp-proxy] {}", msg);
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 4);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();

    if args.first().map(|s| s.as_str()) == Some("--replay") {
        if args.len() < 2 {
            eprintln_err("replay: missing <out-file>");
            exit(2);
        }
        let p = PathBuf::from(&args[1]);
        let data = match fs::read(&p) {
            Ok(d) => d,
            Err(e) => {
                eprintln_err(&format!("replay: cannot read {}: {}", p.display(), e));
                exit(2);
            }
        };
        if let Err(e) = io::stdout().write_all(&data) {
            eprintln_err(&format!("replay: stdout write failed: {}", e));
            exit(1);
        }
        let _ = io::stdout().flush();
        return;
    }

    // capture mode. Java calls runtime.exec(exepath) with NO args, so config must also
    // be available via environment variables (inherited from the headless JVM).
    // CLI flags win when present (used by the smoke test); env is the real-install path.
    let mut out_dir: Option<PathBuf> = None;
    let mut real_exe: Option<PathBuf> = None;
    let mut rest: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--out-dir" => {
                i += 1;
                if i < args.len() {
                    out_dir = Some(PathBuf::from(&args[i]));
                }
            }
            "--real-exe" => {
                i += 1;
                if i < args.len() {
                    real_exe = Some(PathBuf::from(&args[i]));
                }
            }
            "--" => {
                rest = args[i + 1..].to_vec();
                break;
            }
            other => rest.push(other.to_string()),
        }
        i += 1;
    }

    if out_dir.is_none() {
        out_dir = env::var("CP_PROXY_OUT_DIR").ok().map(PathBuf::from);
    }
    if real_exe.is_none() {
        real_exe = env::var("CP_PROXY_REAL_EXE").ok().map(PathBuf::from);
    }
    // Installed form: proxy is named decompile.exe, original renamed decompile_real.exe
    // next to it. Derive both from our own location when no config was supplied.
    let self_dir = env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|x| x.to_path_buf()));
    if real_exe.is_none() {
        real_exe = self_dir.as_ref().map(|d| d.join("decompile_real.exe"));
    }
    if out_dir.is_none() {
        out_dir = self_dir.as_ref().map(|d| d.join("captures"));
    }

    let out_dir = match out_dir {
        Some(d) => d,
        None => {
            eprintln_err("capture: cannot determine out-dir");
            exit(2);
        }
    };
    let real = match real_exe {
        Some(p) => p,
        None => {
            eprintln_err("capture: cannot determine real-exe");
            exit(2);
        }
    };
    let _ = fs::create_dir_all(&out_dir);
    let max_bytes: u64 = env::var("CP_LOG_MAX")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_MAX);

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);

    let mut cmd = Command::new(&real);
    cmd.args(&rest);
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln_err(&format!("spawn {} failed: {}", real.display(), e));
            exit(1);
        }
    };

    let mut child_stdin = child.stdin.take().expect("child stdin");
    let mut child_stdout = child.stdout.take().expect("child stdout");
    let mut child_stderr = child.stderr.take().expect("child stderr");

    // stderr drain (keeps real stderr flowing; also logs)
    let log_err_path = out_dir.join(format!("stderr-{}.log", stamp));
    thread::spawn(move || {
        let f = match File::create(&log_err_path) {
            Ok(f) => f,
            Err(e) => {
                let _ = writeln!(
                    io::stderr(),
                    "[cp-proxy] cannot create {}: {}",
                    log_err_path.display(),
                    e
                );
                let mut sink = Vec::new();
                let _ = io::copy(&mut child_stderr, &mut sink);
                return;
            }
        };
        let mut w = BufWriter::new(f);
        let _ = io::copy(&mut child_stderr, &mut w);
        let _ = w.flush();
    });

    // output forwarder thread: child stdout -> parent stdout + file
    {
        let out_dir = out_dir.clone();
        thread::spawn(move || {
            let log_path = out_dir.join(format!("stdout-{}.bin", stamp));
            let f = match File::create(&log_path) {
                Ok(f) => f,
                Err(e) => {
                    eprintln_err(&format!("cannot create {}: {}", log_path.display(), e));
                    let mut sink = Vec::new();
                    let _ = io::copy(&mut child_stdout, &mut sink);
                    return;
                }
            };
            let mut w = BufWriter::new(f);
            let mut stdout = io::stdout().lock();
            let mut buf = [0u8; CHUNK];
            loop {
                match child_stdout.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        // Protocol bytes have no newlines: Stdout is line-buffered, so
                        // flush every chunk or Java blocks waiting for the response.
                        let _ = stdout.write_all(&buf[..n]);
                        let _ = stdout.flush();
                        let _ = w.write_all(&buf[..n]);
                        let _ = w.flush();
                    }
                    Err(e) => {
                        eprintln_err(&format!("stdout read error: {}", e));
                        break;
                    }
                }
            }
            let _ = stdout.flush();
            let _ = w.flush();
        });
    }

    // input forwarder (main thread): parent stdin -> child stdin + file
    {
        let log_path = out_dir.join(format!("stdin-{}.bin", stamp));
        let mut log = File::create(&log_path)
            .ok()
            .map(BufWriter::new);
        let mut buf = [0u8; CHUNK];
        let mut total: u64 = 0;
        loop {
            match io::stdin().read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if child_stdin.write_all(&buf[..n]).is_err() {
                        eprintln_err("child stdin closed early");
                        break;
                    }
                    if let Some(w) = log.as_mut() {
                        let _ = w.write_all(&buf[..n]);
                        let _ = w.flush();
                    }
                    total += n as u64;
                    if total > max_bytes {
                        eprintln_err("CP_LOG_MAX exceeded; stopping stdin forward");
                        break;
                    }
                }
                Err(e) => {
                    eprintln_err(&format!("stdin read error: {}", e));
                    break;
                }
            }
        }
        drop(child_stdin);
        if let Some(mut w) = log {
            let _ = w.flush();
        }
    }

    let status = child.wait();
    match status {
        Ok(s) => {
            if s.success() {
                exit(0);
            } else {
                exit(s.code().unwrap_or(1));
            }
        }
        Err(e) => {
            eprintln_err(&format!("wait failed: {}", e));
            exit(1);
        }
    }
}