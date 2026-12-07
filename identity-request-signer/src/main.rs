//! Thin front end: parse args, then hand over to the library's CLI entrances.

use std::path::PathBuf;
use std::process::exit;
use std::sync::Arc;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut mode: Option<String> = None;
    let mut config_path: Option<String> = None;
    let mut iter = args.iter().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "sign" => {
                mode = Some(String::from("sign"));
            }
            "--config" => {
                config_path = iter.next().cloned();
            }
            other => {
                eprintln!("unknown argument: {other}");
                exit(2);
            }
        }
    }
    let path = match config_path {
        Some(p) => PathBuf::from(p),
        None => {
            eprintln!("usage: identity-request-signer [sign] --config PATH");
            exit(2);
        }
    };
    let clock: Arc<dyn identity_request_auth::Clock> = Arc::new(identity_request_auth::SystemClock);
    let log: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(|line| eprintln!("{line}"));
    if mode.as_deref() == Some("sign") {
        exit(identity_request_signer::cli::sign_once(
            &path,
            std::io::stdin().lock(),
            &mut std::io::stdout().lock(),
            clock,
            log,
        ));
    }
    match identity_request_signer::cli::serve(&path, clock, log) {
        Ok(running) => {
            std::thread::park();
            running.stop();
        }
        Err(e) => {
            eprintln!("start refused: {}", coded_error::CodedError::code(&e));
            exit(1);
        }
    }
}
