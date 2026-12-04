use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::Duration,
};

struct Daemon {
    child: Child,
    host: String,
    root: PathBuf,
    token: zeroize::Zeroizing<String>,
}

impl Daemon {
    fn start() -> (tempfile::TempDir, Self) {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("keys");
        let mut child = Command::new(env!("CARGO_BIN_EXE_quantumsafe-mldsa"))
            .arg("serve")
            .arg(&root)
            .args(["0", "60"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut password = zeroize::Zeroizing::new([0u8; 32]);
        getrandom::fill(password.as_mut()).unwrap();
        let encoded = zeroize::Zeroizing::new(hex::encode(password.as_ref()));
        writeln!(child.stdin.as_mut().unwrap(), "{}", encoded.as_str()).unwrap();
        let mut ready = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        let ready: serde_json::Value = serde_json::from_str(&ready).unwrap();
        let host = ready["listening"].as_str().unwrap().to_owned();
        let token =
            zeroize::Zeroizing::new(std::fs::read_to_string(root.join("session.token")).unwrap());
        (
            parent,
            Self {
                child,
                host,
                root,
                token,
            },
        )
    }

    fn request(&self, method: &str, path: &str, host: &str, body: &str) -> (u16, String) {
        let mut stream = TcpStream::connect(&self.host).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        write!(
            stream, "{method} {path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.token.as_str(),body.len()
        ).unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        let (header, body) = response.split_once("\r\n\r\n").unwrap();
        let status = header
            .split_ascii_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let lower = header.to_ascii_lowercase();
        assert!(!lower.contains("access-control-") && !lower.contains("set-cookie:"));
        (status, body.to_owned())
    }

    fn shutdown(&mut self) {
        writeln!(self.child.stdin.as_mut().unwrap(), "shutdown").unwrap();
        assert!(self.child.wait().unwrap().success());
        assert!(!self.root.join("session.token").exists());
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[test]
fn local_service_boundary_concurrency_and_shutdown() {
    let (_directory, mut daemon) = Daemon::start();
    assert!(daemon.host.starts_with("127.0.0.1:"));
    assert_eq!(daemon.request("GET", "/health", &daemon.host, "").0, 200);
    assert_eq!(daemon.request("GET", "/health", "localhost:80", "").0, 400);
    assert_eq!(daemon.request("GET", "/health", "evil.invalid", "").0, 400);
    let duplicate = format!("{}\r\nHost: {}", daemon.host, daemon.host);
    assert_eq!(daemon.request("GET", "/health", &duplicate, "").0, 400);
    assert_eq!(
        daemon.request("OPTIONS", "/health", &daemon.host, "").0,
        403
    );
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    let (status, body) = daemon.request("POST", "/v1/keys", &daemon.host, "{}");
                    assert_eq!(status, 201);
                    serde_json::from_str::<serde_json::Value>(&body).unwrap()["keyHandle"]
                        .as_str()
                        .unwrap()
                        .to_owned()
                })
            })
            .collect();
        let keys: std::collections::HashSet<_> = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect();
        assert_eq!(keys.len(), 4);
    });
    let (status, body) = daemon.request("GET", "/v1/keys", &daemon.host, "");
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<Vec<serde_json::Value>>(&body)
            .unwrap()
            .len(),
        4
    );
    daemon.shutdown();
}
