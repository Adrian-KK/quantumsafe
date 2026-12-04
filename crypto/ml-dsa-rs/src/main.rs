use std::{
    io::{self, BufRead, IsTerminal, Read},
    path::Path,
    process::ExitCode,
    time::Duration,
};

use quantumsafe_mldsa::{
    service::{Control, serve, verify_json},
    store::{Password, StoreError},
};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

fn password() -> Result<Password, StoreError> {
    let stdin = io::stdin();
    if stdin.is_terminal() {
        return Err(StoreError::InvalidPassword);
    }
    let mut line = Zeroizing::new(Vec::new());
    stdin.lock().take(1026).read_until(b'\n', &mut line)?;
    if line.pop() != Some(b'\n') {
        return Err(StoreError::InvalidPassword);
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Password::new(std::mem::take(&mut *line))
}

fn command_channel() -> mpsc::Receiver<Control> {
    let (tx, rx) = mpsc::channel(2);
    std::thread::spawn(move || {
        let stdin = io::stdin();
        loop {
            let mut line = Zeroizing::new(Vec::new());
            let length = stdin.lock().take(32).read_until(b'\n', &mut line);
            if !matches!(length, Ok(1..=31)) {
                break;
            }
            let command = match line.as_slice() {
                b"rotate\n" | b"rotate\r\n" => Control::Rotate,
                b"shutdown\n" | b"shutdown\r\n" => Control::Shutdown,
                _ => break,
            };
            if tx.blocking_send(command).is_err() || matches!(command, Control::Shutdown) {
                break;
            }
        }
    });
    rx
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [command, root, port, ttl] if command == "serve" => {
            let port = port.to_str().and_then(|value| value.parse::<u16>().ok());
            let ttl = ttl.to_str().and_then(|value| value.parse::<u64>().ok());
            if let (Some(port), Some(ttl)) = (port, ttl) {
                match password() {
                    Ok(password) => {
                        let controls = command_channel();
                        return match serve(
                            Path::new(root),
                            port,
                            Duration::from_secs(ttl),
                            password,
                            controls,
                        )
                        .await
                        {
                            Ok(()) => ExitCode::SUCCESS,
                            Err(_) => {
                                eprintln!("signer startup or shutdown failed");
                                ExitCode::FAILURE
                            }
                        };
                    }
                    Err(_) => {
                        eprintln!("a keystore password is required on inherited stdin");
                        return ExitCode::FAILURE;
                    }
                }
            }
        }
        [command] if command == "verify" => {
            let mut input = Vec::new();
            if io::stdin().take(65537).read_to_end(&mut input).is_ok()
                && input.len() <= 65536
                && let Some(valid) = verify_json(&input)
            {
                println!("{{\"valid\":{valid}}}");
                return ExitCode::SUCCESS;
            }
            eprintln!("invalid verification input");
            return ExitCode::FAILURE;
        }
        _ => {}
    }
    eprintln!(
        "usage: quantumsafe-mldsa serve <private-directory> <port|0> <ttl-seconds> or quantumsafe-mldsa verify"
    );
    ExitCode::FAILURE
}
