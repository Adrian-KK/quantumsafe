use std::{
    convert::Infallible,
    fs, io,
    net::{Ipv4Addr, SocketAddrV4},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HOST},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use tokio::{
    net::TcpListener,
    sync::{RwLock, Semaphore, mpsc},
    task::JoinSet,
    time::timeout,
};

use crate::{
    crypto::{PUBLIC_KEY_LEN, SIGNATURE_LEN, verify},
    digest::{DOMAINS, Hex, PopRequest, UserOpRequest, recovery::RecoverySign},
    secrets::BearerToken,
    storage_fs::atomic_write,
    store::{KeyHandle, Password, Store, StoreError},
};

const BODY_LIMIT: usize = 64 * 1024;
const RATE_LIMIT: u32 = 96;
const RATE_WINDOW: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECTIONS: usize = 32;
const BACKUP_CONFIRMATION: &str = "export encrypted backup";

#[derive(Clone, Copy)]
pub enum Control {
    Rotate,
    Shutdown,
}

#[derive(Clone, Copy)]
struct Issue {
    status: StatusCode,
    code: &'static str,
}

impl Issue {
    const fn new(status: StatusCode, code: &'static str) -> Self {
        Self { status, code }
    }
}

impl From<StoreError> for Issue {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::InvalidHandle => {
                Self::new(StatusCode::UNPROCESSABLE_ENTITY, "invalid_handle")
            }
            StoreError::NotFound => Self::new(StatusCode::NOT_FOUND, "key_not_found"),
            StoreError::AlreadyExists => Self::new(StatusCode::CONFLICT, "already_exists"),
            StoreError::ConfirmationRequired => {
                Self::new(StatusCode::BAD_REQUEST, "backup_confirmation_required")
            }
            StoreError::Authentication | StoreError::InvalidRecord => {
                Self::new(StatusCode::INTERNAL_SERVER_ERROR, "invalid_keystore_record")
            }
            _ => Self::new(StatusCode::INTERNAL_SERVER_ERROR, "operation_failed"),
        }
    }
}

const INVALID_REQUEST: Issue = Issue::new(StatusCode::BAD_REQUEST, "invalid_request");
const INVALID_FIELDS: Issue = Issue::new(StatusCode::UNPROCESSABLE_ENTITY, "invalid_fields");
const BODY_TOO_LARGE: Issue = Issue::new(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large");
const AUTH_REQUIRED: Issue = Issue::new(StatusCode::UNAUTHORIZED, "unauthorized");

struct Credentials {
    token: BearerToken,
    expires: Instant,
}

struct SessionFile {
    path: PathBuf,
    removed: bool,
}

impl SessionFile {
    fn new(path: &Path, token: &BearerToken) -> io::Result<Self> {
        let file = Self {
            path: path.to_path_buf(),
            removed: false,
        };
        atomic_write(path, token.bytes(), true)?;
        Ok(file)
    }

    fn remove(&mut self) -> io::Result<()> {
        if !self.removed {
            match fs::remove_file(&self.path) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
                _ => self.removed = true,
            }
        }
        Ok(())
    }
}

impl Drop for SessionFile {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

struct State {
    host: String,
    store: Store,
    credentials: RwLock<Credentials>,
    rate: Mutex<Rate>,
    trace: bool,
}

struct Rate {
    started: Instant,
    count: u32,
}

impl State {
    fn take_request(&self) -> Result<(), Issue> {
        let mut rate = self
            .rate
            .lock()
            .map_err(|_| Issue::new(StatusCode::INTERNAL_SERVER_ERROR, "operation_failed"))?;
        if rate.started.elapsed() >= RATE_WINDOW {
            rate.started = Instant::now();
            rate.count = 0;
        }
        if rate.count >= RATE_LIMIT {
            return Err(Issue::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited"));
        }
        rate.count += 1;
        Ok(())
    }

    async fn rotate(&self, file: &SessionFile, ttl: Duration) -> Result<(), StoreError> {
        let token = BearerToken::generate()?;
        let mut credentials = self.credentials.write().await;
        atomic_write(&file.path, token.bytes(), true)?;
        *credentials = Credentials {
            token,
            expires: Instant::now() + ttl,
        };
        Ok(())
    }

    async fn authorize(&self, request: &Request<Incoming>) -> Result<(), Issue> {
        let headers = request.headers();
        let mut auth = headers.get_all(AUTHORIZATION).iter();
        let value = auth.next().ok_or(AUTH_REQUIRED)?;
        if auth.next().is_some() {
            return Err(AUTH_REQUIRED);
        }
        let provided = value
            .as_bytes()
            .strip_prefix(b"Bearer ")
            .ok_or(AUTH_REQUIRED)?;
        let credentials = self.credentials.read().await;
        if Instant::now() >= credentials.expires
            || !bool::from(credentials.token.bytes().as_slice().ct_eq(provided))
        {
            return Err(AUTH_REQUIRED);
        }
        Ok(())
    }

    fn guard(&self, request: &Request<Incoming>) -> Result<(), Issue> {
        let uri = request.uri();
        let headers = request.headers();
        let mut hosts = headers.get_all(HOST).iter();
        if hosts.next().map(|value| value.as_bytes()) != Some(self.host.as_bytes())
            || hosts.next().is_some()
        {
            return Err(Issue::new(StatusCode::BAD_REQUEST, "invalid_host"));
        }
        if uri.query().is_some() || uri.scheme().is_some() || uri.authority().is_some() {
            return Err(INVALID_REQUEST);
        }
        if request.method() == Method::OPTIONS
            || headers.keys().any(|name| {
                let name = name.as_str();
                matches!(name, "origin" | "referer")
                    || ["sec-fetch-", "access-control-request-", "x-forwarded-"]
                        .iter()
                        .any(|prefix| name.starts_with(prefix))
            })
        {
            return Err(Issue::new(
                StatusCode::FORBIDDEN,
                "browser_request_rejected",
            ));
        }
        let mut content_type = headers.get_all(CONTENT_TYPE).iter();
        if content_type.next().map(|value| value.as_bytes()) != Some(b"application/json")
            || content_type.next().is_some()
        {
            return Err(Issue::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "json_required",
            ));
        }
        use hyper::body::Body;
        let size = request.body().size_hint();
        if size.lower() > BODY_LIMIT as u64
            || size.upper().is_some_and(|size| size > BODY_LIMIT as u64)
        {
            return Err(BODY_TOO_LARGE);
        }
        if request.method() == Method::GET && size.exact() != Some(0) {
            return Err(INVALID_REQUEST);
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Sign<T> {
    key_handle: String,
    request: T,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Backup {
    confirm: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Verification {
    public_key: Hex<PUBLIC_KEY_LEN>,
    message: Hex<32>,
    signature: Hex<SIGNATURE_LEN>,
}

pub fn verify_json(bytes: &[u8]) -> Option<bool> {
    parse::<Verification>(bytes)
        .ok()
        .map(|input| verify(&input.public_key.0, &input.message.0, &input.signature.0))
}

fn parse<T: DeserializeOwned>(body: &[u8]) -> Result<T, Issue> {
    serde_json::from_slice(body).map_err(|error| {
        if error.is_data() {
            INVALID_FIELDS
        } else {
            INVALID_REQUEST
        }
    })
}

fn json_value(value: impl Serialize) -> Result<Value, Issue> {
    serde_json::to_value(value)
        .map_err(|_| Issue::new(StatusCode::INTERNAL_SERVER_ERROR, "operation_failed"))
}

fn dispatch(
    state: &State,
    method: &Method,
    path: &str,
    bytes: &[u8],
) -> Result<(StatusCode, Value), Issue> {
    let store = &state.store;
    let result = match (method, path) {
        (&Method::GET, "/health") => json!({"status":"ok"}),
        (&Method::GET, "/v1/keys") => json_value(store.list()?)?,
        (&Method::POST, "/v1/keys") => {
            parse::<Empty>(bytes)?;
            return Ok((StatusCode::CREATED, json_value(store.create_key()?)?));
        }
        (&Method::POST, "/v1/sign/userop") => {
            let input: Sign<UserOpRequest> = parse(bytes)?;
            let request = input.request;
            let digest = request.digest().map_err(|_| INVALID_FIELDS)?;
            if request.mode == 1 {
                return Err(INVALID_FIELDS);
            }
            let handle = KeyHandle::parse(&input.key_handle)?;
            let signature = store.sign_digest(handle, &digest)?;
            json!({
                "digest":Hex(digest), "signature":Hex(signature),
                "confirmation":{
                    "account":request.account,"chainId":request.chain_id,
                    "entryPoint":request.entry_point,"operation":DOMAINS[usize::from(request.operation)],
                    "userOpHash":request.user_op_hash,"keyId":request.key_id,
                    "mode":request.mode,"version":request.version,
                    "policyEpoch":request.policy_epoch,"validAfter":request.valid_after,"validUntil":request.valid_until
                }
            })
        }
        (&Method::POST, "/v1/sign/pop") => {
            let input: Sign<PopRequest> = parse(bytes)?;
            let request = input.request;
            let digest = request.digest().map_err(|_| INVALID_FIELDS)?;
            let handle = KeyHandle::parse(&input.key_handle)?;
            if store.get(handle)?.pk_hash != request.pk_hash.to_string() {
                return Err(Issue::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "key_hash_mismatch",
                ));
            }
            if request.operation == 3 && request.target_key_id.0 == [0; 32] {
                return Err(INVALID_FIELDS);
            }
            let signature = store.sign_digest(handle, &digest)?;
            json!({
                "digest":Hex(digest), "signature":Hex(signature),
                "confirmation":{
                    "account":request.account,"chainId":request.chain_id,
                    "operation":DOMAINS[usize::from(request.operation)],"pkHash":request.pk_hash,
                    "targetKeyId":request.target_key_id,"targetKeyVersion":request.target_key_version,
                    "policyEpoch":request.policy_epoch
                }
            })
        }
        (&Method::POST, "/v1/sign/recovery") => {
            let input = parse::<RecoverySign>(bytes)?
                .prepare()
                .map_err(|_| INVALID_FIELDS)?;
            let handle = KeyHandle::parse(&input.key_handle)?;
            if let Some(hash) = input.replacement
                && store.get(handle)?.pk_hash != hash.to_string()
            {
                return Err(Issue::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "key_hash_mismatch",
                ));
            }
            let signature = store.sign_digest(handle, &input.digest)?;
            json!({"digest": Hex(input.digest), "signature": Hex(signature),
                   "confirmation": input.confirmation})
        }
        (&Method::POST, "/v1/verify") => {
            let input: Verification = parse(bytes)?;
            json!({"valid":verify(&input.public_key.0,&input.message.0,&input.signature.0)})
        }
        (&Method::GET, path) if path.starts_with("/v1/keys/") => {
            let handle = &path["/v1/keys/".len()..];
            json_value(store.get(KeyHandle::parse(handle)?)?)?
        }
        (&Method::POST, path) if path.starts_with("/v1/keys/") && path.ends_with("/backup") => {
            let name = path
                .strip_prefix("/v1/keys/")
                .and_then(|path| path.strip_suffix("/backup"))
                .ok_or(INVALID_REQUEST)?;
            let handle = KeyHandle::parse(name)?;
            let input: Backup = parse(bytes)?;
            let confirmed = input.confirm.as_deref() == Some(BACKUP_CONFIRMATION);
            json!({"encryptedBackup":store.export_backup(handle, confirmed)?})
        }
        _ => return Err(Issue::new(StatusCode::NOT_FOUND, "route_not_found")),
    };
    Ok((StatusCode::OK, result))
}

async fn request_result(
    state: Arc<State>,
    mut request: Request<Incoming>,
) -> Result<(StatusCode, Value), Issue> {
    state.guard(&request)?;
    state.authorize(&request).await?;
    state.take_request()?;
    request.headers_mut().remove(AUTHORIZATION);
    let (parts, body) = request.into_parts();
    let body = Limited::new(body, BODY_LIMIT)
        .collect()
        .await
        .map_err(|error| {
            if error.is::<LengthLimitError>() {
                BODY_TOO_LARGE
            } else {
                INVALID_REQUEST
            }
        })?
        .to_bytes();
    tokio::task::spawn_blocking(move || dispatch(&state, &parts.method, parts.uri.path(), &body))
        .await
        .map_err(|_| Issue::new(StatusCode::INTERNAL_SERVER_ERROR, "operation_failed"))?
}

async fn respond(
    state: Arc<State>,
    request: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let trace = state.trace;
    let (status, value) = match request_result(state, request).await {
        Ok(result) => result,
        Err(issue) => {
            let mut value = json!({"error":{"code":issue.code}});
            if issue.code == "backup_confirmation_required" {
                value["error"]["message"] = json!(
                    "Anyone with the backup and its password can use this key. Confirm encrypted export explicitly."
                );
            }
            (issue.status, value)
        }
    };
    if trace {
        eprintln!("signer response status={}", status.as_u16());
    }
    let mut response = Response::new(Full::new(Bytes::from(value.to_string())));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, "application/json".parse().unwrap());
    response
        .headers_mut()
        .insert(CACHE_CONTROL, "no-store".parse().unwrap());
    Ok(response)
}

#[cfg(unix)]
fn terminate_signal() -> io::Result<impl Future<Output = ()>> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    Ok(async move {
        tokio::select! { _ = interrupt.recv() => {}, _ = terminate.recv() => {} }
    })
}

#[cfg(windows)]
fn terminate_signal() -> io::Result<impl Future<Output = ()>> {
    use tokio::signal::windows::{ctrl_break, ctrl_c};
    let mut interrupt = ctrl_c()?;
    let mut terminate = ctrl_break()?;
    Ok(async move {
        tokio::select! { _ = interrupt.recv() => {}, _ = terminate.recv() => {} }
    })
}

pub async fn serve(
    root: &Path,
    port: u16,
    ttl: Duration,
    password: Password,
    mut controls: mpsc::Receiver<Control>,
) -> Result<(), StoreError> {
    if ttl.is_zero() || ttl > Duration::from_secs(24 * 60 * 60) {
        return Err(StoreError::Storage);
    }
    let terminate = terminate_signal()?;
    tokio::pin!(terminate);
    let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)).await?;
    let host = listener.local_addr()?.to_string();
    let store = Store::open(root, password)?;
    let token = BearerToken::generate()?;
    let trace = matches!(
        std::env::var("QS_PHASE3_LOG").as_deref(),
        Ok("debug" | "trace")
    );
    let state = Arc::new(State {
        host: host.clone(),
        store,
        credentials: RwLock::new(Credentials {
            token,
            expires: Instant::now() + ttl,
        }),
        rate: Mutex::new(Rate {
            started: Instant::now(),
            count: 0,
        }),
        trace,
    });
    // The file's guard drops before the store lock on every exit path.
    let mut file = {
        let credentials = state.credentials.read().await;
        SessionFile::new(&root.join("session.token"), &credentials.token)?
    };
    println!("{}", json!({"listening":host}));
    let mut connections = JoinSet::new();
    let capacity = Arc::new(Semaphore::new(CONNECTIONS));
    loop {
        tokio::select! {
            biased;
            _ = &mut terminate => break,
            command = controls.recv() => match command {
                Some(Control::Rotate) => {
                    state.rotate(&file, ttl).await?;
                    println!("{}", json!({"rotated":true}));
                }
                Some(Control::Shutdown) | None => break,
            },
            _ = connections.join_next(), if !connections.is_empty() => {},
            stream = listener.accept() => {
                let (stream, _) = stream?;
                if let Ok(permit) = capacity.clone().try_acquire_owned() {
                    let state = state.clone();
                    connections.spawn(async move {
                        let _permit = permit;
                        let connection = http1::Builder::new()
                            .timer(TokioTimer::new())
                            .header_read_timeout(Duration::from_secs(3))
                            .max_headers(24)
                            .max_buf_size(8192)
                            .keep_alive(false)
                            .serve_connection(TokioIo::new(stream), service_fn(move |request| respond(state.clone(), request)));
                        let _ = timeout(IO_TIMEOUT, connection).await;
                    });
                }
            },
        }
    }
    drop(listener);
    let removed = file.remove();
    while connections.join_next().await.is_some() {}
    drop(file);
    drop(state);
    removed?;
    Ok(())
}
