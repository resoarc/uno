//! Native Witness v1, wire-compatible with the Cloudflare event protocol.
//! Local mode uses signed, nonce-bound receipts; remote mode requires HTTPS.
//! The Witness never receives a database key, DB path or plaintext.
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use fs2::FileExt;
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};

const FORMAT: &str = "D0S_OFFHOST_WITNESS_EVENT_V1";
const ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const MAX_PACKET: usize = 8192;
fn err(s: &str) -> String {
    s.into()
}
pub fn hash(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn clock() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn valid_hash(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}
fn valid_stream(s: &str) -> bool {
    (3..=32).contains(&s.len())
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}
fn parse<T: serde::de::DeserializeOwned>(s: &[u8]) -> Result<T, String> {
    serde_json::from_slice(s).map_err(|_| err("invalid witness JSON"))
}
fn encode<T: Serialize>(v: &T) -> Result<Vec<u8>, String> {
    serde_json::to_vec(v).map_err(|_| err("witness serialization"))
}
fn read_bounded(p: &Path, max: usize) -> Result<Vec<u8>, String> {
    let m = fs::symlink_metadata(p).map_err(|_| err("witness file unavailable"))?;
    if !m.is_file() || m.file_type().is_symlink() || m.len() > max as u64 {
        return Err(err("invalid witness file"));
    }
    let mut v = Vec::new();
    File::open(p)
        .map_err(|_| err("witness file unavailable"))?
        .take(max as u64 + 1)
        .read_to_end(&mut v)
        .map_err(|_| err("witness file read"))?;
    if v.len() > max {
        return Err(err("witness file quota"));
    }
    Ok(v)
}
fn secret(p: &Path) -> Result<Vec<u8>, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = fs::symlink_metadata(p).map_err(|_| err("secret missing"))?;
        if m.mode() & 0o077 != 0 || m.uid() != unsafe { libc::geteuid() } {
            return Err(err("unsafe secret permissions"));
        }
    }
    read_bounded(p, 256)
}
fn signing(p: &Path) -> Result<SigningKey, String> {
    let v = secret(p)?;
    let bytes: [u8; 32] = v.try_into().map_err(|_| err("invalid signing key"))?;
    Ok(SigningKey::from_bytes(&bytes))
}
fn public(s: &str) -> Result<VerifyingKey, String> {
    let raw = B64.decode(s).map_err(|_| err("invalid public key"))?;
    let raw: [u8; 32] = raw.try_into().map_err(|_| err("invalid public key"))?;
    VerifyingKey::from_bytes(&raw).map_err(|_| err("invalid public key"))
}
fn check_signature(key: &VerifyingKey, raw: &[u8], sig: &str) -> Result<(), String> {
    let s = B64.decode(sig).map_err(|_| err("invalid signature"))?;
    let s = Signature::from_slice(&s).map_err(|_| err("invalid signature"))?;
    key.verify_strict(raw, &s)
        .map_err(|_| err("invalid signature"))
}
pub fn keygen(path: &Path) -> Result<String, String> {
    if !path.is_absolute() {
        return Err(err("absolute key path required"));
    }
    let key = SigningKey::generate(&mut OsRng);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|_| err("key already exists or cannot create"))?;
    f.write_all(&key.to_bytes())
        .and_then(|_| f.sync_all())
        .map_err(|_| err("key write failed"))?;
    Ok(B64.encode(key.verifying_key().to_bytes()))
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub sequence: String,
    pub sha256: String,
}
impl State {
    pub fn new(sequence: u64, sha256: String) -> Self {
        Self {
            sequence: sequence.to_string(),
            sha256,
        }
    }
    fn number(&self) -> Result<u64, String> {
        let n = self
            .sequence
            .parse::<u64>()
            .map_err(|_| err("invalid state sequence"))?;
        if self.sequence.len() > 16 || n.to_string() != self.sequence || !valid_hash(&self.sha256) {
            return Err(err("invalid state"));
        }
        Ok(n)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pending {
    pub before: State,
    pub after: State,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Head {
    pub index: u64,
    pub head: String,
    pub state: State,
    pub pending: Option<Pending>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    format: String,
    stream: String,
    index: u64,
    kind: String,
    previous: String,
    head: String,
    before: Option<State>,
    after: State,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    event: Event,
    signature: String,
}
fn advance(prior: Option<&Head>, e: &Event, stream: &str) -> Result<Head, String> {
    if e.format != FORMAT
        || e.stream != stream
        || !valid_stream(stream)
        || e.index > 9_007_199_254_740_991
        || !valid_hash(&e.previous)
        || !valid_hash(&e.head)
        || e.previous == e.head
    {
        return Err(err("invalid witness event"));
    }
    e.after.number()?;
    if let Some(s) = &e.before {
        s.number()?;
    }
    if prior.is_none() {
        if e.kind != "genesis" || e.index != 0 || e.previous != ZERO || e.before.is_some() {
            return Err(err("genesis required"));
        }
        return Ok(Head {
            index: 0,
            head: e.head.clone(),
            state: e.after.clone(),
            pending: None,
        });
    }
    let p = prior.unwrap();
    if Some(e.index) != p.index.checked_add(1) || e.previous != p.head {
        return Err(err("rollback or fork"));
    }
    let before = e.before.as_ref().ok_or("before required")?;
    let mut state = p.state.clone();
    let pending = match e.kind.as_str() {
        "prepare" => {
            if p.pending.is_some()
                || before != &p.state
                || before.number()?.checked_add(1) != Some(e.after.number()?)
                || before.sha256 == e.after.sha256
            {
                return Err(err("stale prepare"));
            }
            Some(Pending {
                before: before.clone(),
                after: e.after.clone(),
            })
        }
        "commit" | "abort" => {
            let pend = p.pending.as_ref().ok_or("missing prepare")?;
            if before != &pend.before || e.after != pend.after {
                return Err(err("unmatched finalization"));
            }
            if e.kind == "commit" {
                state = e.after.clone();
            }
            None
        }
        _ => return Err(err("unexpected event")),
    };
    Ok(Head {
        index: e.index,
        head: e.head.clone(),
        state,
        pending,
    })
}
fn create_event(
    stream: &str,
    head: Option<&Head>,
    kind: &str,
    before: Option<State>,
    after: State,
    key: &SigningKey,
) -> Result<Envelope, String> {
    let mut e = Event {
        format: FORMAT.into(),
        stream: stream.into(),
        index: head.map(|h| h.index + 1).unwrap_or(0),
        kind: kind.into(),
        previous: head.map(|h| h.head.clone()).unwrap_or_else(|| ZERO.into()),
        head: ZERO.into(),
        before,
        after,
    };
    e.head = hash(&encode(&e)?);
    advance(head, &e, stream)?;
    let signature = B64.encode(key.sign(&encode(&e)?).to_bytes());
    Ok(Envelope {
        event: e,
        signature,
    })
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    received_at: u64,
    envelope: Envelope,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonConfig {
    pub port: u16,
    pub directory: PathBuf,
    pub receipt_key: PathBuf,
    pub token_file: PathBuf,
    pub max_bytes: u64,
    pub streams: BTreeMap<String, String>,
    #[serde(default)]
    maintenance: Option<Maintenance>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Maintenance {
    archive_directory: PathBuf,
    archive_max_bytes: u64,
    retention_days: u64,
    interval_seconds: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    nonce: String,
    stream: String,
    route: String,
    status: u16,
    body: serde_json::Value,
}
fn ledger_path(config: &DaemonConfig, stream: &str) -> PathBuf {
    config.directory.join(format!("{stream}.jsonl"))
}
fn exclusive(config: &DaemonConfig) -> Result<File, String> {
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(config.directory.join("witness.lock"))
        .map_err(|_| err("witness lock unavailable"))?;
    f.try_lock_exclusive()
        .map_err(|_| err("witness daemon or maintenance is running"))?;
    Ok(f)
}
fn enrollment_path(config: &DaemonConfig, stream: &str) -> PathBuf {
    config.directory.join(format!("{stream}.enrolled"))
}
fn load_ledger(config: &DaemonConfig, stream: &str) -> Result<Option<Head>, String> {
    let pk = public(config.streams.get(stream).ok_or("unknown stream")?)?;
    let p = ledger_path(config, stream);
    let bytes = match fs::symlink_metadata(&p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if enrollment_path(config, stream).exists() {
                return Err(err("enrolled witness journal missing"));
            }
            return Ok(None);
        }
        Err(_) => return Err(err("ledger inaccessible")),
        Ok(_) => read_bounded(&p, config.max_bytes as usize)?,
    };
    if !enrollment_path(config, stream).is_file() || !bytes.ends_with(b"\n") {
        return Err(err(
            "incomplete witness journal or missing enrollment marker",
        ));
    }
    replay_journal(config, stream, &pk, &bytes)
}
fn replay_journal(
    config: &DaemonConfig,
    stream: &str,
    pk: &VerifyingKey,
    bytes: &[u8],
) -> Result<Option<Head>, String> {
    let receipt = signing(&config.receipt_key)?.verifying_key();
    replay_with_keys(stream, pk, &receipt, bytes)
}
fn replay_with_keys(
    stream: &str,
    pk: &VerifyingKey,
    receipt: &VerifyingKey,
    bytes: &[u8],
) -> Result<Option<Head>, String> {
    if !bytes.ends_with(b"\n") {
        return Err(err("incomplete archive or journal"));
    }
    let mut head = None;
    for (position, line) in bytes
        .split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .enumerate()
    {
        if position == 0 {
            let value: serde_json::Value = parse(line)?;
            if value.get("checkpoint").is_some() {
                head = Some(verified_checkpoint(&value, stream, receipt, pk)?);
                continue;
            }
        }
        let entry: Entry = parse(line)?;
        check_signature(
            pk,
            &encode(&entry.envelope.event)?,
            &entry.envelope.signature,
        )?;
        head = Some(advance(head.as_ref(), &entry.envelope.event, stream)?);
    }
    if head.is_none() {
        return Err(err("empty witness journal"));
    }
    Ok(head)
}
fn status_json(
    config: &DaemonConfig,
    stream: &str,
    head: Option<&Head>,
) -> Result<serde_json::Value, String> {
    let bytes = if head.is_some() {
        read_bounded(&ledger_path(config, stream), config.max_bytes as usize)?
    } else {
        Vec::new()
    };
    let used = bytes.len() as u64;
    let mut oldest = None::<u64>;
    let mut count = 0u64;
    for line in bytes.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        let value: serde_json::Value = parse(line)?;
        if let Some(t) = value.get("received_at").and_then(|x| x.as_u64()) {
            oldest = Some(oldest.map_or(t, |old| old.min(t)));
            count += 1;
        }
    }
    let remaining = config.max_bytes.saturating_sub(used);
    let percent = used.saturating_mul(100) / config.max_bytes.max(1);
    let age = oldest.map(|t| clock().saturating_sub(t) / 86400);
    let retention_days = config.maintenance.as_ref().map_or(30, |m| m.retention_days);
    let warning = if frozen(config, stream) {
        "frozen"
    } else if head.is_some_and(|h| h.pending.is_some()) {
        "pending"
    } else if remaining < 2 * MAX_PACKET as u64 {
        "capacity_critical"
    } else if percent >= 80 {
        "capacity_warning"
    } else if age.is_some_and(|a| a >= retention_days) {
        "retention_due"
    } else {
        "ok"
    };
    Ok(
        serde_json::json!({"stream":stream,"initialized":head.is_some(),"used_bytes":used,"max_bytes":config.max_bytes,"remaining_bytes":remaining,"used_percent":percent,"detail_events":count,"oldest_detail_age_days":age,"retention_days":retention_days,"frozen":frozen(config,stream),"retired":retired(config,stream),"pending":head.is_some_and(|h|h.pending.is_some()),"status":warning}),
    )
}
fn retired(config: &DaemonConfig, stream: &str) -> bool {
    config.directory.join(format!("{stream}.retired")).exists()
}
fn frozen(config: &DaemonConfig, stream: &str) -> bool {
    config.directory.join(format!("{stream}.frozen")).exists() || retired(config, stream)
}
fn append(
    config: &DaemonConfig,
    stream: &str,
    prior: Option<&Head>,
    e: Envelope,
) -> Result<Head, String> {
    if frozen(config, stream) {
        return Err(err("witness frozen"));
    }
    let pk = public(config.streams.get(stream).ok_or("unknown stream")?)?;
    check_signature(&pk, &encode(&e.event)?, &e.signature)?;
    let next = advance(prior, &e.event, stream)?;
    let is_prepare = e.event.kind == "prepare";
    let mut bytes = encode(&Entry {
        received_at: clock(),
        envelope: e,
    })?;
    bytes.push(b'\n');
    let path = ledger_path(config, stream);
    let len = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    // Reserve space for the corresponding commit/abort before accepting prepare.
    let reserve = if is_prepare { MAX_PACKET as u64 } else { 0 };
    if len
        .saturating_add(bytes.len() as u64)
        .saturating_add(reserve)
        > config.max_bytes
    {
        return Err(err("witness capacity exceeded"));
    }
    if prior.is_none() {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(enrollment_path(config, stream))
            .map_err(|_| err("stream already enrolled"))?;
        f.write_all(b"enrolled\n")
            .and_then(|_| f.sync_all())
            .map_err(|_| err("enrollment write failed"))?;
    }
    let mut opts = OpenOptions::new();
    opts.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&path).map_err(|_| err("witness append open"))?;
    file.write_all(&bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| err("witness durable append failed"))?;
    #[cfg(unix)]
    {
        File::open(&config.directory)
            .and_then(|f| f.sync_all())
            .map_err(|_| err("witness directory sync"))?;
    }
    Ok(next)
}
fn hdr(req: &Request, name: &str) -> String {
    req.headers()
        .iter()
        .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str().to_owned())
        .unwrap_or_default()
}
fn respond(req: Request, status: u16, body: serde_json::Value) {
    let r = Response::from_data(encode(&body).unwrap_or_default())
        .with_status_code(StatusCode(status))
        .with_header(Header::from_bytes("Content-Type", "application/json").unwrap())
        .with_header(Header::from_bytes("Cache-Control", "no-store").unwrap());
    let _ = req.respond(r);
}
fn head_json(stream: &str, h: &Head) -> serde_json::Value {
    serde_json::json!({"stream":stream,"index":h.index,"head":h.head,"state":h.state,"pending":h.pending})
}
pub fn daemon(config_path: &Path) -> Result<(), String> {
    daemon_until(config_path, || false)
}
pub(crate) fn daemon_until(config_path: &Path, stop: impl Fn() -> bool) -> Result<(), String> {
    let config: DaemonConfig = parse(&read_bounded(config_path, 65536)?)?;
    if config.port == 0
        || !config.directory.is_absolute()
        || !config.directory.is_dir()
        || config.streams.is_empty()
        || config.streams.len() > 128
        || !(16384..=64 * 1024 * 1024).contains(&config.max_bytes)
    {
        return Err(err("invalid witness daemon configuration"));
    }
    let _lock = exclusive(&config)?;
    let receipt = signing(&config.receipt_key)?;
    let token = secret(&config.token_file)?;
    if token.len() < 32 || token.len() > 128 {
        return Err(err("invalid witness token"));
    }
    let token = std::str::from_utf8(&token)
        .map_err(|_| err("invalid token"))?
        .trim()
        .to_owned();
    for (s, p) in &config.streams {
        if !valid_stream(s) {
            return Err(err("invalid stream"));
        }
        public(p)?;
        load_ledger(&config, s)?;
    }
    if let Some(m) = &config.maintenance {
        validate_maintenance(&config, m)?;
    }
    let server = Server::http(format!("127.0.0.1:{}", config.port))
        .map_err(|_| err("witness bind failed"))?;
    println!("UN0_WITNESS_READY {}", config.port);
    let mut last_maintenance: Option<Instant> = None;
    loop {
        if stop() { return Ok(()); }
        if let Some(m) = &config.maintenance {
            if last_maintenance
                .is_none_or(|last| last.elapsed() >= Duration::from_secs(m.interval_seconds))
            {
                // Serialized with requests under the daemon lifetime lock.
                maintenance_pass(&config, m);
                last_maintenance = Some(Instant::now());
            }
        }
        let mut req = match server
            .recv_timeout(Duration::from_secs(1))
            .map_err(|_| err("witness receive failed"))?
        {
            Some(request) => request,
            None => continue,
        };
        if req.url() == "/health" && req.method() == &Method::Get {
            respond(req, 200, serde_json::json!({"status":"ok"}));
            continue;
        }
        let auth = hdr(&req, "Authorization");
        if !bool::from(
            hash(auth.as_bytes())
                .as_bytes()
                .ct_eq(hash(format!("Bearer {token}").as_bytes()).as_bytes()),
        ) {
            respond(req, 401, serde_json::json!({"error":"unauthorized"}));
            continue;
        }
        let nonce = hdr(&req, "X-Witness-Nonce");
        let parts = req.url().split('/').map(str::to_owned).collect::<Vec<_>>();
        if !valid_hash(&nonce)
            || parts.len() != 5
            || parts[1] != "v1"
            || parts[2] != "witness"
            || !config.streams.contains_key(&parts[3])
        {
            respond(req, 404, serde_json::json!({"error":"not found"}));
            continue;
        }
        let stream = &parts[3];
        let route = &parts[4];
        let result = (|| -> Result<(u16, serde_json::Value), String> {
            let prior = load_ledger(&config, stream)?;
            match (req.method(), route.as_str()) {
                (&Method::Get, "head") => Ok(prior
                    .as_ref()
                    .map(|h| (200, head_json(stream, h)))
                    .unwrap_or((404, serde_json::json!({"error":"uninitialized"})))),
                (&Method::Get, "controls") => Ok((
                    200,
                    serde_json::json!({"stream":stream,"frozen":frozen(&config,stream)}),
                )),
                (&Method::Get, "status") => {
                    Ok((200, status_json(&config, stream, prior.as_ref())?))
                }
                (&Method::Post, "events") => {
                    if frozen(&config, stream) {
                        return Ok((423, serde_json::json!({"error":"frozen"})));
                    }
                    let size = req.body_length().ok_or("bounded content-length required")?;
                    if size == 0 || size > MAX_PACKET {
                        return Err(err("invalid event size"));
                    }
                    let mut data = Vec::new();
                    req.as_reader()
                        .take(MAX_PACKET as u64 + 1)
                        .read_to_end(&mut data)
                        .map_err(|_| err("event read"))?;
                    if data.len() != size {
                        return Err(err("event length"));
                    }
                    let e: Envelope = parse(&data)?;
                    let h = append(&config, stream, prior.as_ref(), e)?;
                    Ok((201, head_json(stream, &h)))
                }
                _ => Ok((404, serde_json::json!({"error":"not found"}))),
            }
        })();
        let (status, body) = result.unwrap_or_else(|e| {
            (
                if e.contains("capacity") { 507 } else { 409 },
                serde_json::json!({"error":e}),
            )
        });
        let value = Receipt {
            nonce,
            stream: stream.clone(),
            route: route.clone(),
            status,
            body,
        };
        let bytes = encode(&value)?;
        respond(
            req,
            status,
            serde_json::json!({"receipt":value,"signature":B64.encode(receipt.sign(&bytes).to_bytes())}),
        );
    }
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub mode: String,
    pub stream: String,
    pub endpoint: String,
    pub signer_key: PathBuf,
    pub token_file: PathBuf,
    pub receipt_public_key: Option<String>,
    #[serde(default)]
    pub tls_ca_file: Option<PathBuf>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    mode: String,
    bindings: BTreeMap<String, Binding>,
}
pub fn configured(path: &Path) -> Result<Option<Client>, String> {
    let Some(file) = std::env::var_os("UN0_WITNESS_POLICY") else {
        return Ok(None);
    };
    let file = PathBuf::from(file);
    if !file.is_absolute() {
        return Err(err("absolute witness policy required"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = fs::symlink_metadata(&file).map_err(|_| err("witness policy unavailable"))?;
        if m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(err(
                "witness policy must be root owned and non-writable by app",
            ));
        }
    }
    let policy: Policy = parse(&read_bounded(&file, 65536)?)?;
    #[cfg(feature = "preview-v09")]
    if policy.mode == "hardened" {
        return Err(err("remote Witness unavailable in v0.9 local Developer Preview"));
    }
    if policy.mode == "basic" {
        if !policy.bindings.is_empty() {
            return Err(err("invalid basic policy"));
        }
        return Ok(None);
    }
    if !matches!(policy.mode.as_str(), "standard" | "hardened") {
        return Err(err("unknown witness mode"));
    }
    let key = path.to_str().ok_or("invalid DB path")?;
    let binding = policy
        .bindings
        .get(key)
        .ok_or("protected policy missing DØS binding")?;
    if binding.mode != policy.mode {
        return Err(err("witness mode mismatch"));
    }
    Ok(Some(Client::new(binding.clone())?))
}
pub struct Client {
    binding: Binding,
    key: SigningKey,
    token: String,
    receipt: Option<VerifyingKey>,
    agent: ureq::Agent,
}
impl Client {
    pub fn new(binding: Binding) -> Result<Self, String> {
        if !valid_stream(&binding.stream)
            || binding.endpoint.ends_with('/')
            || binding.endpoint.contains('@')
            || binding.endpoint.contains('?')
            || binding.endpoint.contains('#')
        {
            return Err(err("invalid witness endpoint"));
        }
        let receipt = match binding.mode.as_str() {
            "standard" => {
                if binding.tls_ca_file.is_some() {
                    return Err(err("TLS trust roots only allowed in Hardened mode"));
                }
                let port = binding
                    .endpoint
                    .strip_prefix("http://127.0.0.1:")
                    .and_then(|s| s.parse::<u16>().ok())
                    .filter(|p| *p != 0);
                if port.is_none() {
                    return Err(err("standard requires loopback endpoint"));
                }
                Some(public(
                    binding
                        .receipt_public_key
                        .as_deref()
                        .ok_or("pinned receipt key required")?,
                )?)
            }
            "hardened" => {
                #[cfg(windows)]
                if cfg!(windows) {
                    return Err(err("Hardened TLS is not yet built for Windows"));
                }
                if !binding.endpoint.starts_with("https://") || binding.endpoint[8..].contains('/')
                {
                    return Err(err("hardened requires HTTPS origin"));
                }
                binding
                    .receipt_public_key
                    .as_deref()
                    .map(public)
                    .transpose()?
            }
            _ => return Err(err("invalid protection mode")),
        };
        let key = signing(&binding.signer_key)?;
        let token = String::from_utf8(secret(&binding.token_file)?)
            .map_err(|_| err("token encoding"))?
            .trim()
            .to_owned();
        if !(32..=128).contains(&token.len())
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(err("invalid token"));
        }
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(4)))
            .http_status_as_error(false)
            .max_redirects(0)
            .proxy(None);

        #[cfg(not(windows))]
        let config = if let Some(ca) = &binding.tls_ca_file {
            if !ca.is_absolute() {
                return Err(err("absolute TLS CA path required"));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let m = fs::symlink_metadata(ca).map_err(|_| err("TLS CA missing"))?;
                if m.uid() != 0 || m.mode() & 0o022 != 0 {
                    return Err(err("TLS CA must be root owned and non-writable by app"));
                }
            }
            let pem = read_bounded(ca, 65536)?;
            let cert = ureq::tls::Certificate::from_pem(&pem)
                .map_err(|_| err("invalid TLS CA certificate"))?;
            config.tls_config(
                ureq::tls::TlsConfig::builder()
                    .root_certs(ureq::tls::RootCerts::new_with_certs(&[cert]))
                    .build(),
            )
        } else {
            config
        };
        let agent = config.build().into();
        Ok(Self {
            binding,
            key,
            token,
            receipt,
            agent,
        })
    }
    fn request(
        &self,
        route: &str,
        event: Option<&Envelope>,
    ) -> Result<(u16, serde_json::Value), String> {
        let mut raw = [0u8; 32];
        OsRng.fill_bytes(&mut raw);
        let nonce = hex::encode(raw);
        let url = format!(
            "{}/v1/witness/{}/{}",
            self.binding.endpoint, self.binding.stream, route
        );
        let auth = format!("Bearer {}", self.token);
        let mut response = if let Some(e) = event {
            self.agent
                .post(&url)
                .header("Authorization", &auth)
                .header("X-Witness-Nonce", &nonce)
                .header("Content-Type", "application/json")
                .send(encode(e)?)
        } else {
            self.agent
                .get(&url)
                .header("Authorization", &auth)
                .header("X-Witness-Nonce", &nonce)
                .call()
        }
        .map_err(|_| err("witness unavailable"))?;
        let status = response.status().as_u16();
        let data = response
            .body_mut()
            .with_config()
            .limit(MAX_PACKET as u64)
            .read_to_vec()
            .map_err(|_| err("witness response invalid"))?;
        let value: serde_json::Value = parse(&data)?;
        if let Some(key) = &self.receipt {
            let receipt: Receipt = serde_json::from_value(
                value
                    .get("receipt")
                    .cloned()
                    .ok_or("missing witness receipt")?,
            )
            .map_err(|_| err("invalid receipt"))?;
            check_signature(
                key,
                &encode(&receipt)?,
                value
                    .get("signature")
                    .and_then(|v| v.as_str())
                    .ok_or("missing receipt signature")?,
            )?;
            if receipt.nonce != nonce
                || receipt.stream != self.binding.stream
                || receipt.route != route
                || receipt.status != status
            {
                return Err(err("witness receipt mismatch"));
            }
            return Ok((status, receipt.body));
        }
        Ok((status, value))
    }
    fn controls(&self) -> Result<(), String> {
        let (status, body) = self.request("controls", None)?;
        if status != 200
            || body.get("stream").and_then(|v| v.as_str()) != Some(self.binding.stream.as_str())
            || body.get("frozen").and_then(|v| v.as_bool()) != Some(false)
        {
            return Err(err("witness frozen or controls unavailable"));
        }
        Ok(())
    }
    fn parse_head(&self, status: u16, body: serde_json::Value) -> Result<Option<Head>, String> {
        if status == 404 {
            return Ok(None);
        }
        if !(status == 200 || status == 201)
            || body.get("stream").and_then(|v| v.as_str()) != Some(self.binding.stream.as_str())
        {
            return Err(err("witness refused"));
        }
        let mut obj = body.as_object().cloned().ok_or("invalid head")?;
        obj.remove("stream");
        let head: Head = serde_json::from_value(serde_json::Value::Object(obj))
            .map_err(|_| err("invalid head"))?;
        head.state.number()?;
        if !valid_hash(&head.head) {
            return Err(err("invalid head hash"));
        }
        if let Some(p) = &head.pending {
            p.before.number()?;
            p.after.number()?;
            if p.before != head.state
                || p.before.number()?.checked_add(1) != Some(p.after.number()?)
            {
                return Err(err("invalid pending transaction"));
            }
        }
        Ok(Some(head))
    }
    pub fn head(&self) -> Result<Option<Head>, String> {
        self.controls()?;
        let (status, b) = self.request("head", None)?;
        self.parse_head(status, b)
    }
    pub fn verify(&self, state: &State) -> Result<Head, String> {
        let h = self.head()?.ok_or("witness genesis required")?;
        if h.pending.is_some() || &h.state != state {
            return Err(err("witness divergence or pending transaction"));
        }
        Ok(h)
    }
    fn send(
        &self,
        h: Option<&Head>,
        kind: &str,
        before: Option<State>,
        after: State,
    ) -> Result<Head, String> {
        let e = create_event(&self.binding.stream, h, kind, before, after, &self.key)?;
        let expected = advance(h, &e.event, &self.binding.stream)?;
        let (status, b) = self.request("events", Some(&e))?;
        let actual = self
            .parse_head(status, b)?
            .ok_or("witness event rejected")?;
        if expected != actual {
            return Err(err("witness response divergence"));
        }
        Ok(actual)
    }
    pub fn enroll(&self, state: State) -> Result<(), String> {
        if self.head()?.is_some() {
            return Err(err("witness already enrolled"));
        }
        self.send(None, "genesis", None, state)?;
        Ok(())
    }
    pub fn prepare(&self, before: State, after: State) -> Result<Head, String> {
        let h = self.verify(&before)?;
        self.send(Some(&h), "prepare", Some(before), after)
    }
    pub fn commit(&self, head: &Head) -> Result<(), String> {
        let pending = head.pending.as_ref().ok_or("no pending prepare")?;
        self.send(
            Some(head),
            "commit",
            Some(pending.before.clone()),
            pending.after.clone(),
        )?;
        Ok(())
    }
    #[cfg(any(test,feature = "d0s-v4-lab"))]
    pub(crate) fn resolve_page_pending(&self, head: &Head, commit: bool) -> Result<(), String> {
        let pending=head.pending.as_ref().ok_or("no pending prepare")?;
        self.send(Some(head),if commit {"commit"} else {"abort"},Some(pending.before.clone()),pending.after.clone())?;
        Ok(())
    }
    pub fn recover(&self, actual: &State) -> Result<(), String> {
        let h = self.head()?.ok_or("missing witness head")?;
        let Some(p) = h.pending.as_ref() else {
            return if &h.state == actual {
                Ok(())
            } else {
                Err(err("unrecognized recovery state"))
            };
        };
        let kind = if actual == &p.after {
            "commit"
        } else if actual == &p.before {
            "abort"
        } else {
            return Err(err("unrecognized recovery state"));
        };
        self.send(Some(&h), kind, Some(p.before.clone()), p.after.clone())?;
        Ok(())
    }
    pub fn status(&self) -> Result<serde_json::Value, String> {
        // This status extension is authenticated by the native Witness receipt.
        if self.receipt.is_none() {
            return Err(err("native signed status requires pinned receipt key"));
        }
        let (status, value) = self.request("status", None)?;
        if status != 200
            || value.get("stream").and_then(|x| x.as_str()) != Some(self.binding.stream.as_str())
        {
            return Err(err("status rejected"));
        }
        Ok(value)
    }
    pub fn stream(&self) -> &str {
        &self.binding.stream
    }
}
// Operator-only checkpoint: signed current head + digest of complete retained journal.
// No pruning is performed. Witness and runtime must be stopped during maintenance.
pub fn checkpoint(config_path: &Path, stream: &str, out: &Path) -> Result<(), String> {
    let config: DaemonConfig = parse(&read_bounded(config_path, 65536)?)?;
    let _lock = exclusive(&config)?;
    let head = load_ledger(&config, stream)?.ok_or("stream uninitialized")?;
    if head.pending.is_some() {
        return Err(err("pending transaction cannot checkpoint"));
    }
    let log = read_bounded(&ledger_path(&config, stream), config.max_bytes as usize)?;
    let signer = config.streams.get(stream).ok_or("unknown stream")?;
    let payload = serde_json::json!({"format":"UN0_WITNESS_CHECKPOINT_V1","stream":stream,"head":head,"journal_sha256":hash(&log),"created_at":clock(),"frozen":frozen(&config,stream),"signer_public_key":signer});
    let key = signing(&config.receipt_key)?;
    let signed = serde_json::json!({"checkpoint":payload,"signature":B64.encode(key.sign(&encode(&payload)?).to_bytes())});
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(out)
        .map_err(|_| err("checkpoint output exists or unavailable"))?;
    f.write_all(&encode(&signed)?)
        .and_then(|_| f.sync_all())
        .map_err(|_| err("checkpoint write failed"))?;
    Ok(())
}
fn verified_checkpoint(
    value: &serde_json::Value,
    stream: &str,
    key: &VerifyingKey,
    signer: &VerifyingKey,
) -> Result<Head, String> {
    let object = value.as_object().ok_or("invalid checkpoint envelope")?;
    if object.len() != 2 {
        return Err(err("invalid checkpoint envelope"));
    }
    let payload = object.get("checkpoint").ok_or("checkpoint missing")?;
    check_signature(
        key,
        &encode(payload)?,
        object
            .get("signature")
            .and_then(|v| v.as_str())
            .ok_or("checkpoint signature missing")?,
    )?;
    if payload.get("format").and_then(|v| v.as_str()) != Some("UN0_WITNESS_CHECKPOINT_V1")
        || payload.get("stream").and_then(|v| v.as_str()) != Some(stream)
        || !payload
            .get("journal_sha256")
            .and_then(|v| v.as_str())
            .is_some_and(valid_hash)
        || payload.get("frozen").and_then(|v| v.as_bool()) != Some(false)
        || payload.get("created_at").and_then(|v| v.as_u64()).is_none()
    {
        return Err(err("invalid checkpoint payload"));
    }
    if payload.get("signer_public_key").and_then(|v| v.as_str())
        != Some(B64.encode(signer.to_bytes()).as_str())
    {
        return Err(err("checkpoint signer does not match configured signer"));
    }
    let h: Head = serde_json::from_value(
        payload
            .get("head")
            .cloned()
            .ok_or("checkpoint head missing")?,
    )
    .map_err(|_| err("invalid checkpoint head"))?;
    h.state.number()?;
    if h.pending.is_some() || !valid_hash(&h.head) || h.index > 9_007_199_254_740_991 {
        return Err(err("invalid checkpoint state"));
    }
    Ok(h)
}
fn sync_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut f = options
        .open(path)
        .map_err(|_| err("archive or staging file exists or unavailable"))?;
    f.write_all(bytes)
        .and_then(|_| f.sync_all())
        .map_err(|_| err("archive durable write failed"))?;
    #[cfg(unix)]
    {
        File::open(path.parent().ok_or("missing archive parent")?)
            .and_then(|f| f.sync_all())
            .map_err(|_| err("archive directory sync failed"))?;
    }
    Ok(())
}
/// Preserve the entire previous segment in a new external archive before
/// replacing the active journal atomically with a signed checkpoint.
/// Never prune automatically and never compact a frozen or pending stream.
pub fn compact(config_path: &Path, stream: &str, archive: &Path) -> Result<(), String> {
    let config: DaemonConfig = parse(&read_bounded(config_path, 65536)?)?;
    let _lock = exclusive(&config)?;
    if !archive.is_absolute() || frozen(&config, stream) {
        return Err(err("absolute archive path and unfrozen stream required"));
    }
    let root = fs::canonicalize(&config.directory).map_err(|_| err("invalid ledger directory"))?;
    let parent = fs::canonicalize(archive.parent().ok_or("missing archive parent")?)
        .map_err(|_| err("invalid archive parent"))?;
    if parent.starts_with(&root) {
        return Err(err("archive must be outside active ledger directory"));
    }
    let current = load_ledger(&config, stream)?.ok_or("stream uninitialized")?;
    if current.pending.is_some() {
        return Err(err("pending transaction cannot compact"));
    }
    let ledger = ledger_path(&config, stream);
    let original = read_bounded(&ledger, config.max_bytes as usize)?;
    let key = signing(&config.receipt_key)?;
    let signer = config.streams.get(stream).ok_or("unknown stream")?;
    let payload = serde_json::json!({"format":"UN0_WITNESS_CHECKPOINT_V1","stream":stream,"head":current,"journal_sha256":hash(&original),"created_at":clock(),"frozen":false,"signer_public_key":signer});
    let value = serde_json::json!({"checkpoint":payload,"signature":B64.encode(key.sign(&encode(&payload)?).to_bytes())});
    let mut replacement = encode(&value)?;
    replacement.push(b'\n');
    if replacement.len() >= original.len() {
        return Err(err("no compaction benefit"));
    }
    let pk = public(config.streams.get(stream).ok_or("unknown stream")?)?;
    if replay_journal(&config, stream, &pk, &replacement)?.as_ref() != Some(&current) {
        return Err(err("checkpoint self-verification failed"));
    }
    sync_new(archive, &original)?;
    let retained = read_bounded(archive, config.max_bytes as usize)?;
    if hash(&retained) != hash(&original)
        || replay_journal(&config, stream, &pk, &retained)?.as_ref() != Some(&current)
    {
        return Err(err("archive verification failed"));
    }
    let staged = config.directory.join(format!(
        "{stream}.checkpoint-{:016x}.tmp",
        rand::random::<u64>()
    ));
    sync_new(&staged, &replacement)?;
    fs::rename(&staged, &ledger)
        .map_err(|_| err("atomic checkpoint installation failed; archive retained"))?;
    #[cfg(unix)]
    {
        File::open(&config.directory)
            .and_then(|f| f.sync_all())
            .map_err(|_| err("checkpoint directory sync failed"))?;
    }
    if load_ledger(&config, stream)?.as_ref() != Some(&current) {
        return Err(err("post-compaction verification failed"));
    }
    Ok(())
}
/// Offline signer rotation: preserve the old journal, then install a receipt-
/// signed transition bound to the new signer. Old configuration fails closed.
/// The operator must install the matching trusted configuration before restart.
/// Retain recent detailed events; archive the original authenticated segment.
/// Only an entirely finalized prefix older than the cutoff may be replaced.
/// The caller stops writers and the daemon; no automatic deletion of archives.
pub fn retain(config_path: &Path, stream: &str, archive: &Path, days: u64) -> Result<bool, String> {
    if !(1..=3650).contains(&days) {
        return Err(err("invalid retention period"));
    }
    let config: DaemonConfig = parse(&read_bounded(config_path, 65536)?)?;
    let _lock = exclusive(&config)?;
    retain_locked(&config, stream, archive, days, None)
}
fn retain_locked(
    config: &DaemonConfig,
    stream: &str,
    archive: &Path,
    days: u64,
    archive_budget: Option<u64>,
) -> Result<bool, String> {
    archive_outside(config, archive)?;
    if frozen(config, stream) {
        return Err(err("frozen stream cannot retain"));
    }
    let head = load_ledger(&config, stream)?.ok_or("stream uninitialized")?;
    if head.pending.is_some() {
        return Err(err("pending stream cannot retain"));
    }
    let path = ledger_path(&config, stream);
    let original = read_bounded(&path, config.max_bytes as usize)?;
    let signer = config.streams.get(stream).ok_or("unknown stream")?;
    let pk = public(signer)?;
    let key = signing(&config.receipt_key)?;
    let cutoff = clock().saturating_sub(days * 86400);
    let mut cursor = 0usize;
    let mut boundary = 0usize;
    let mut previous = None::<Head>;
    let mut prefix = None::<Head>;
    for (i, line) in original.split_inclusive(|b| *b == b'\n').enumerate() {
        cursor += line.len();
        let value: serde_json::Value = parse(line)?;
        if i == 0 && value.get("checkpoint").is_some() {
            previous = Some(verified_checkpoint(
                &value,
                stream,
                &key.verifying_key(),
                &pk,
            )?);
            continue;
        }
        let entry: Entry = parse(line)?;
        // Stop at the first recent event; do not cross it even with clock skew.
        if entry.received_at >= cutoff {
            break;
        }
        check_signature(
            &pk,
            &encode(&entry.envelope.event)?,
            &entry.envelope.signature,
        )?;
        previous = Some(advance(previous.as_ref(), &entry.envelope.event, stream)?);
        if previous.as_ref().is_some_and(|h| h.pending.is_none()) {
            boundary = cursor;
            prefix = previous.clone();
        }
    }
    let Some(prefix) = prefix else {
        return Ok(false);
    };
    let payload = serde_json::json!({"format":"UN0_WITNESS_CHECKPOINT_V1","stream":stream,"head":prefix,"journal_sha256":hash(&original),"archived_prefix_sha256":hash(&original[..boundary]),"retention_days":days,"created_at":clock(),"frozen":false,"signer_public_key":signer});
    let signed = serde_json::json!({"checkpoint":payload,"signature":B64.encode(key.sign(&encode(&payload)?).to_bytes())});
    let mut replacement = encode(&signed)?;
    replacement.push(b'\n');
    replacement.extend_from_slice(&original[boundary..]);
    if replacement.len() >= original.len() {
        return Ok(false);
    }
    if replay_with_keys(stream, &pk, &key.verifying_key(), &replacement)?.as_ref() != Some(&head) {
        return Err(err("retention checkpoint verification failed"));
    }
    if archive_budget.is_some_and(|remaining| original.len() as u64 > remaining) {
        return Err(err("archive quota reached; retain existing evidence"));
    }
    sync_new(archive, &original)?;
    let retained = read_bounded(archive, config.max_bytes as usize)?;
    if retained != original
        || replay_with_keys(stream, &pk, &key.verifying_key(), &retained)?.as_ref() != Some(&head)
    {
        return Err(err("retention archive verification failed"));
    }
    let staged = config.directory.join(format!(
        "{stream}.retention-{:016x}.tmp",
        rand::random::<u64>()
    ));
    sync_new(&staged, &replacement)?;
    fs::rename(&staged, &path)
        .map_err(|_| err("retention replacement failed; archive retained"))?;
    #[cfg(unix)]
    {
        File::open(&config.directory)
            .and_then(|f| f.sync_all())
            .map_err(|_| err("retention directory sync failed"))?;
    }
    if load_ledger(&config, stream)?.as_ref() != Some(&head) {
        return Err(err("retention final verification failed"));
    }
    Ok(true)
}
fn validate_maintenance(config: &DaemonConfig, m: &Maintenance) -> Result<(), String> {
    if !(1..=3650).contains(&m.retention_days)
        || !(60..=86400).contains(&m.interval_seconds)
        || !(16384..=1_099_511_627_776).contains(&m.archive_max_bytes)
    {
        return Err(err("invalid maintenance limits"));
    }
    let meta = fs::symlink_metadata(&m.archive_directory)
        .map_err(|_| err("archive directory unavailable"))?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(err("unsafe archive directory"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
            return Err(err("archive directory must be private and Witness owned"));
        }
    }
    archive_outside(config, &m.archive_directory.join("archive-check.jsonl"))
}
fn archive_usage(m: &Maintenance) -> Result<u64, String> {
    let mut total = 0u64;
    for item in
        fs::read_dir(&m.archive_directory).map_err(|_| err("archive directory read failed"))?
    {
        let entry = item.map_err(|_| err("archive entry read failed"))?;
        let meta =
            fs::symlink_metadata(entry.path()).map_err(|_| err("archive metadata failed"))?;
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Err(err("unexpected archive entry; manual review required"));
        }
        total = total
            .checked_add(meta.len())
            .ok_or("archive usage overflow")?;
    }
    Ok(total)
}
fn maintenance_pass(config: &DaemonConfig, m: &Maintenance) {
    for stream in config.streams.keys() {
        let result = (|| -> Result<(), String> {
            let head = load_ledger(config, stream)?;
            let status = status_json(config, stream, head.as_ref())?;
            let used = archive_usage(m)?;
            let remaining = m.archive_max_bytes.saturating_sub(used);
            let mut report = serde_json::json!({"event":"witness_maintenance","stream":stream,"journal":status,"archive_used_bytes":used,"archive_max_bytes":m.archive_max_bytes,"retention_days":m.retention_days});
            let due = status
                .get("oldest_detail_age_days")
                .and_then(|x| x.as_u64())
                .is_some_and(|a| a >= m.retention_days);
            if due && !frozen(config, stream) && head.as_ref().is_some_and(|h| h.pending.is_none())
            {
                let file = m.archive_directory.join(format!(
                    "{stream}-{}-{:016x}.jsonl",
                    clock(),
                    rand::random::<u64>()
                ));
                match retain_locked(config, stream, &file, m.retention_days, Some(remaining)) {
                    Ok(changed) => {
                        report["action"] = serde_json::json!(if changed {
                            "archived"
                        } else {
                            "no_benefit_or_recent_transaction"
                        })
                    }
                    Err(e) => {
                        report["action"] = serde_json::json!("retention_refused");
                        report["error"] = serde_json::json!(e);
                    }
                }
            } else {
                report["action"] = serde_json::json!("monitor_only");
            }
            if used >= m.archive_max_bytes {
                report["archive_warning"] = serde_json::json!("quota_reached");
            } else if used.saturating_mul(100) / m.archive_max_bytes >= 80 {
                report["archive_warning"] = serde_json::json!("capacity_warning");
            }
            eprintln!("{}", report);
            Ok(())
        })();
        if let Err(e) = result {
            eprintln!(
                "{}",
                serde_json::json!({"event":"witness_maintenance_error","stream":stream,"error":e})
            );
        }
    }
}
pub fn rotate(
    config_path: &Path,
    stream: &str,
    new_public: &str,
    archive: &Path,
    reason: &str,
) -> Result<(), String> {
    let config: DaemonConfig = parse(&read_bounded(config_path, 65536)?)?;
    let _lock = exclusive(&config)?;
    let old = config.streams.get(stream).ok_or("unknown stream")?;
    let new_key = public(new_public)?;
    if B64.encode(new_key.to_bytes()) != new_public
        || old == new_public
        || !archive.is_absolute()
        || frozen(&config, stream)
        || reason.is_empty()
        || reason.len() > 160
        || reason.chars().any(|c| c.is_control())
    {
        return Err(err("invalid rotation request"));
    }
    let root = fs::canonicalize(&config.directory).map_err(|_| err("invalid ledger directory"))?;
    let parent = fs::canonicalize(archive.parent().ok_or("missing archive parent")?)
        .map_err(|_| err("invalid archive parent"))?;
    if parent.starts_with(&root) {
        return Err(err("archive must be outside active ledger directory"));
    }
    let head = load_ledger(&config, stream)?.ok_or("stream uninitialized")?;
    if head.pending.is_some() {
        return Err(err("pending transaction cannot rotate"));
    }
    let ledger = ledger_path(&config, stream);
    let original = read_bounded(&ledger, config.max_bytes as usize)?;
    let receipt = signing(&config.receipt_key)?;
    let payload = serde_json::json!({"format":"UN0_WITNESS_CHECKPOINT_V1","stream":stream,"head":head,"journal_sha256":hash(&original),"created_at":clock(),"frozen":false,"signer_public_key":new_public,"previous_signer_public_key":old,"rotation_reason":reason});
    let signed = serde_json::json!({"checkpoint":payload,"signature":B64.encode(receipt.sign(&encode(&payload)?).to_bytes())});
    let mut replacement = encode(&signed)?;
    replacement.push(b'\n');
    if replay_journal(&config, stream, &new_key, &replacement)?.as_ref() != Some(&head) {
        return Err(err("new checkpoint verification failed"));
    }
    sync_new(archive, &original)?;
    let retained = read_bounded(archive, config.max_bytes as usize)?;
    if retained != original
        || replay_journal(&config, stream, &public(old)?, &retained)?.as_ref() != Some(&head)
    {
        return Err(err("rotation archive verification failed"));
    }
    let staged = config.directory.join(format!(
        "{stream}.rotation-{:016x}.tmp",
        rand::random::<u64>()
    ));
    sync_new(&staged, &replacement)?;
    fs::rename(&staged, &ledger)
        .map_err(|_| err("rotation checkpoint installation failed; archive retained"))?;
    #[cfg(unix)]
    {
        File::open(&config.directory)
            .and_then(|f| f.sync_all())
            .map_err(|_| err("rotation directory sync failed"))?;
    }
    println!("ROTATION_STAGED: install matching new signer configuration before restart");
    Ok(())
}
/// Offline, explicit, durable emergency freeze. No automatic thaw.
pub fn freeze(config_path: &Path, stream: &str, reason: &str) -> Result<(), String> {
    let config: DaemonConfig = parse(&read_bounded(config_path, 65536)?)?;
    let _lock = exclusive(&config)?;
    let head = load_ledger(&config, stream)?.ok_or("stream uninitialized")?;
    if reason.is_empty() || reason.len() > 160 || reason.chars().any(|c| c.is_control()) {
        return Err(err("invalid freeze reason"));
    }
    let record = serde_json::json!({"format":"UN0_WITNESS_FREEZE_V1","stream":stream,"head":head,"reason":reason,"time":clock()});
    let key = signing(&config.receipt_key)?;
    let signed = serde_json::json!({"freeze":record,"signature":B64.encode(key.sign(&encode(&record)?).to_bytes())});
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(config.directory.join(format!("{stream}.frozen")))
        .map_err(|_| err("already frozen or freeze unavailable"))?;
    f.write_all(&encode(&signed)?)
        .and_then(|_| f.sync_all())
        .map_err(|_| err("freeze write failed"))?;
    #[cfg(unix)]
    {
        File::open(&config.directory)
            .and_then(|f| f.sync_all())
            .map_err(|_| err("freeze directory sync"))?;
    }
    Ok(())
}
/// Offline thaw requires exact committed state from an independently authenticated DB inspection.
/// The operator controls the Witness account and must stop all application writers.
/// Keep the signed freeze/thaw pair before removing the freeze flag.
pub fn thaw(config_path: &Path, stream: &str, observed: State, reason: &str) -> Result<(), String> {
    let config: DaemonConfig = parse(&read_bounded(config_path, 65536)?)?;
    let _lock = exclusive(&config)?;
    observed.number()?;
    if retired(&config, stream) {
        return Err(err("transferred stream permanently retired"));
    }
    if reason.is_empty() || reason.len() > 160 || reason.chars().any(|c| c.is_control()) {
        return Err(err("invalid thaw reason"));
    }
    let head = load_ledger(&config, stream)?.ok_or("stream uninitialized")?;
    if head.pending.is_some() || head.state != observed {
        return Err(err(
            "thaw requires exact committed DB state without pending transaction",
        ));
    }
    let path = config.directory.join(format!("{stream}.frozen"));
    let bytes = read_bounded(&path, MAX_PACKET)?;
    let envelope: serde_json::Value = parse(&bytes)?;
    let payload = envelope.get("freeze").ok_or("missing freeze record")?;
    let key = signing(&config.receipt_key)?;
    check_signature(
        &key.verifying_key(),
        &encode(payload)?,
        envelope
            .get("signature")
            .and_then(|x| x.as_str())
            .ok_or("freeze signature missing")?,
    )?;
    if payload.get("format").and_then(|x| x.as_str()) != Some("UN0_WITNESS_FREEZE_V1")
        || payload.get("stream").and_then(|x| x.as_str()) != Some(stream)
        || payload.get("head")
            != Some(&serde_json::to_value(&head).map_err(|_| err("head serialization"))?)
    {
        return Err(err("freeze record does not match ledger"));
    }
    let thaw = serde_json::json!({"format":"UN0_WITNESS_THAW_V1","stream":stream,"head":head,"freeze_sha256":hash(&bytes),"reason":reason,"time":clock()});
    let record = serde_json::json!({"freeze_record":envelope,"thaw":thaw,"signature":B64.encode(key.sign(&encode(&thaw)?).to_bytes())});
    let audit = config
        .directory
        .join(format!("{stream}.thaw-{:016x}.json", rand::random::<u64>()));
    sync_new(&audit, &encode(&record)?)?;
    fs::remove_file(&path).map_err(|_| err("freeze remains active; audit retained"))?;
    #[cfg(unix)]
    {
        File::open(&config.directory)
            .and_then(|f| f.sync_all())
            .map_err(|_| err("thaw directory sync failed"))?;
    }
    Ok(())
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Transfer {
    format: String,
    stream: String,
    head: Head,
    journal_sha256: String,
    source_receipt: String,
    source_signer: String,
    target_receipt: String,
    target_signer: String,
    reason: String,
    created_at: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TransferProof {
    transfer: Transfer,
    signature: String,
}
fn archive_outside(config: &DaemonConfig, path: &Path) -> Result<(), String> {
    if !path.is_absolute() {
        return Err(err("absolute export path required"));
    }
    let root = fs::canonicalize(&config.directory).map_err(|_| err("invalid ledger directory"))?;
    let parent = fs::canonicalize(path.parent().ok_or("missing parent")?)
        .map_err(|_| err("invalid export parent"))?;
    if parent.starts_with(&root) {
        return Err(err("export must be outside ledger directory"));
    }
    Ok(())
}
/// Offline transfer to a particular new Witness receipt key. Source is permanently
/// retired before the transferable proof is emitted. No secret keys are exported.
pub fn export_stream(
    config_path: &Path,
    stream: &str,
    target_receipt: &str,
    target_signer: &str,
    archive: &Path,
    proof: &Path,
    reason: &str,
) -> Result<(), String> {
    let config: DaemonConfig = parse(&read_bounded(config_path, 65536)?)?;
    let _lock = exclusive(&config)?;
    archive_outside(&config, archive)?;
    archive_outside(&config, proof)?;
    let key = signing(&config.receipt_key)?;
    let source = B64.encode(key.verifying_key().to_bytes());
    let source_signer = config.streams.get(stream).ok_or("unknown stream")?;
    if source == target_receipt
        || B64.encode(public(target_receipt)?.to_bytes()) != target_receipt
        || B64.encode(public(target_signer)?.to_bytes()) != target_signer
        || frozen(&config, stream)
        || reason.is_empty()
        || reason.len() > 160
        || reason.chars().any(|c| c.is_control())
    {
        return Err(err("invalid transfer destination or stream state"));
    }
    let head = load_ledger(&config, stream)?.ok_or("stream uninitialized")?;
    if head.pending.is_some() {
        return Err(err("pending transaction cannot transfer"));
    }
    let log = read_bounded(&ledger_path(&config, stream), config.max_bytes as usize)?;
    let transfer = Transfer {
        format: "UN0_WITNESS_TRANSFER_V1".into(),
        stream: stream.into(),
        head,
        journal_sha256: hash(&log),
        source_receipt: source,
        source_signer: source_signer.clone(),
        target_receipt: target_receipt.into(),
        target_signer: target_signer.into(),
        reason: reason.into(),
        created_at: clock(),
    };
    let signature = B64.encode(key.sign(&encode(&transfer)?).to_bytes());
    let signed = encode(&TransferProof {
        transfer,
        signature,
    })?;
    sync_new(archive, &log)?;
    if read_bounded(archive, config.max_bytes as usize)? != log {
        return Err(err("transfer archive verification failed"));
    }
    // Persist irreversible source retirement before making a usable proof available.
    sync_new(&config.directory.join(format!("{stream}.retired")), &signed)?;
    sync_new(proof, &signed)?;
    Ok(())
}
/// Import to an empty stream. Caller independently pins the old Witness public
/// key and an authenticated DØS state. The old journal and proof remain archived.
pub fn import_stream(
    config_path: &Path,
    stream: &str,
    source_receipt: &str,
    archive: &Path,
    proof: &Path,
    observed: State,
) -> Result<(), String> {
    let config: DaemonConfig = parse(&read_bounded(config_path, 65536)?)?;
    let _lock = exclusive(&config)?;
    observed.number()?;
    if !valid_stream(stream) || frozen(&config, stream) || load_ledger(&config, stream)?.is_some() {
        return Err(err("empty destination stream required"));
    }
    let key = signing(&config.receipt_key)?;
    let target_signer = config.streams.get(stream).ok_or("unknown target stream")?;
    let raw = read_bounded(proof, MAX_PACKET)?;
    let signed: TransferProof = parse(&raw)?;
    let t = &signed.transfer;
    let pinned = public(source_receipt)?;
    check_signature(&pinned, &encode(t)?, &signed.signature)?;
    if t.format != "UN0_WITNESS_TRANSFER_V1"
        || t.stream != stream
        || t.source_receipt != source_receipt
        || t.target_receipt != B64.encode(key.verifying_key().to_bytes())
        || &t.target_signer != target_signer
        || t.head.pending.is_some()
        || t.head.state != observed
        || t.source_receipt == t.target_receipt
    {
        return Err(err("transfer proof or observed state mismatch"));
    }
    let log = read_bounded(archive, 64 * 1024 * 1024)?;
    if hash(&log) != t.journal_sha256
        || replay_with_keys(stream, &public(&t.source_signer)?, &pinned, &log)?.as_ref()
            != Some(&t.head)
    {
        return Err(err("source journal proof mismatch"));
    }
    let payload = serde_json::json!({"format":"UN0_WITNESS_CHECKPOINT_V1","stream":stream,"head":t.head,"journal_sha256":t.journal_sha256,"created_at":clock(),"frozen":false,"signer_public_key":target_signer,"transfer_proof_sha256":hash(&raw),"source_receipt":source_receipt});
    let value = serde_json::json!({"checkpoint":payload,"signature":B64.encode(key.sign(&encode(&payload)?).to_bytes())});
    let mut replacement = encode(&value)?;
    replacement.push(b'\n');
    if replay_with_keys(
        stream,
        &public(target_signer)?,
        &key.verifying_key(),
        &replacement,
    )?
    .as_ref()
        != Some(&t.head)
    {
        return Err(err("destination checkpoint verification failed"));
    }
    sync_new(
        &config
            .directory
            .join(format!("{stream}.transfer-source.jsonl")),
        &log,
    )?;
    sync_new(
        &config
            .directory
            .join(format!("{stream}.transfer-proof.json")),
        &raw,
    )?;
    sync_new(&enrollment_path(&config, stream), b"enrolled by transfer\n")?;
    sync_new(&ledger_path(&config, stream), &replacement)?;
    if load_ledger(&config, stream)?.as_ref() != Some(&t.head) {
        return Err(err("destination verification failed"));
    }
    Ok(())
}
// DR exports contain evidence only; private receipt key and token are separate.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DisasterManifest {
    format: String,
    config_sha256: String,
    receipt_public_key: String,
    created_at: u64,
    heads: BTreeMap<String, Option<Head>>,
    ledger: BTreeMap<String, String>,
    archives: BTreeMap<String, String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DisasterBundle {
    manifest: DisasterManifest,
    signature: String,
}
const DR_FILE_LIMIT: usize = 64 * 1024 * 1024;
const DR_TOTAL_LIMIT: u64 = 2 * 1024 * 1024 * 1024;
fn dr_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 180
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
        && !name.starts_with('.')
        && !name.ends_with('.')
}
fn dr_ledger_name(config: &DaemonConfig, name: &str) -> bool {
    config.streams.keys().any(|stream| {
        name.strip_prefix(&format!("{stream}."))
            .is_some_and(|suffix| {
                matches!(
                    suffix,
                    "jsonl"
                        | "enrolled"
                        | "frozen"
                        | "retired"
                        | "transfer-source.jsonl"
                        | "transfer-proof.json"
                ) || (suffix.starts_with("thaw-") && suffix.ends_with(".json"))
            })
    })
}
fn dr_scan(
    config: &DaemonConfig,
    source: &Path,
    target: Option<&Path>,
    ledger: bool,
    total: &mut u64,
) -> Result<BTreeMap<String, String>, String> {
    crate::instance_backup::real_dir(source)?;
    let mut files = BTreeMap::new();
    for item in fs::read_dir(source).map_err(|_| err("backup directory read failed"))? {
        let item = item.map_err(|_| err("backup entry unavailable"))?;
        let name = item
            .file_name()
            .into_string()
            .map_err(|_| err("invalid evidence filename"))?;
        if ledger && name == "witness.lock" {
            continue;
        }
        if !dr_name(&name)
            || if ledger {
                !dr_ledger_name(config, &name)
            } else {
                !name.ends_with(".jsonl")
            }
        {
            return Err(err("unexpected evidence filename; manual review required"));
        }
        if files.len() >= 4096 {
            return Err(err("evidence file count limit"));
        }
        let bytes = read_bounded(&item.path(), DR_FILE_LIMIT)?;
        *total = total
            .checked_add(bytes.len() as u64)
            .ok_or("DR size overflow")?;
        if *total > DR_TOTAL_LIMIT {
            return Err(err("DR backup size limit"));
        }
        if let Some(dest) = target {
            sync_new(&dest.join(&name), &bytes)?;
        }
        files.insert(name, hash(&bytes));
    }
    Ok(files)
}
fn dr_heads(config: &DaemonConfig) -> Result<BTreeMap<String, Option<Head>>, String> {
    if config.streams.is_empty()
        || config.streams.len() > 128
        || !(16384..=DR_FILE_LIMIT as u64).contains(&config.max_bytes)
    {
        return Err(err("invalid DR configuration"));
    }
    let mut heads = BTreeMap::new();
    for (stream, pk) in &config.streams {
        if !valid_stream(stream) {
            return Err(err("invalid stream"));
        }
        public(pk)?;
        let head = load_ledger(config, stream)?;
        if head.as_ref().is_some_and(|h| h.pending.is_some()) {
            return Err(err(
                "pending transaction must be recovered before DR backup",
            ));
        }
        if head.is_none() && frozen(config, stream) {
            return Err(err("orphaned control marker"));
        }
        heads.insert(stream.clone(), head);
    }
    Ok(heads)
}
fn dr_separate(source: &Path, dest: &Path) -> Result<(), String> {
    if !source.is_absolute()
        || !dest.is_absolute()
        || source == dest
        || source.starts_with(dest)
        || dest.starts_with(source)
    {
        return Err(err("separate absolute DR paths required"));
    }
    Ok(())
}
pub fn disaster_backup(config_path: &Path, out: &Path) -> Result<String, String> {
    let raw = read_bounded(config_path, 65536)?;
    let config: DaemonConfig = parse(&raw)?;
    dr_separate(&config.directory, out)?;
    if let Some(m) = &config.maintenance {
        validate_maintenance(&config, m)?;
        dr_separate(&m.archive_directory, out)?;
    }
    let _lock = exclusive(&config)?;
    let key = signing(&config.receipt_key)?;
    let heads = dr_heads(&config)?;
    let stage = crate::instance_backup::stage(out)?;
    let ledger = stage.join("ledger");
    let archives = stage.join("archives");
    crate::instance_backup::private_dir(&ledger)?;
    crate::instance_backup::private_dir(&archives)?;
    let mut total = 0;
    let files = dr_scan(&config, &config.directory, Some(&ledger), true, &mut total)?;
    let archived = if let Some(m) = &config.maintenance {
        dr_scan(
            &config,
            &m.archive_directory,
            Some(&archives),
            false,
            &mut total,
        )?
    } else {
        BTreeMap::new()
    };
    if dr_heads(&config)? != heads {
        return Err(err("Witness changed during backup"));
    }
    let manifest = DisasterManifest {
        format: "UN0_WITNESS_DR_V1".into(),
        config_sha256: hash(&raw),
        receipt_public_key: B64.encode(key.verifying_key().to_bytes()),
        created_at: clock(),
        heads,
        ledger: files,
        archives: archived,
    };
    let signature = B64.encode(key.sign(&encode(&manifest)?).to_bytes());
    let bytes = encode(&DisasterBundle {
        manifest,
        signature,
    })?;
    sync_new(&stage.join("manifest.json"), &bytes)?;
    crate::instance_backup::sync_dir(&ledger)?;
    crate::instance_backup::sync_dir(&archives)?;
    crate::instance_backup::sync_dir(&stage)?;
    crate::instance_backup::publish(&stage, out)?;
    Ok(hash(&bytes))
}
/// Trusted operator supplies independently retained latest manifest digest and receipt public key.
/// Restored configuration and signing key must be identical to those at backup time.
pub fn disaster_restore(
    config_path: &Path,
    backup: &Path,
    pin: &str,
    pinned_receipt: &str,
) -> Result<(), String> {
    if !valid_hash(pin) {
        return Err(err("external latest manifest SHA256 required"));
    }
    let raw = read_bounded(config_path, 65536)?;
    let mut config: DaemonConfig = parse(&raw)?;
    dr_separate(&config.directory, backup)?;
    crate::instance_backup::real_dir(backup)?;
    crate::instance_backup::absent(&config.directory)?;
    let bytes = read_bounded(&backup.join("manifest.json"), 4 * 1024 * 1024)?;
    if hash(&bytes) != pin {
        return Err(err("DR manifest does not match external latest pin"));
    }
    let bundle: DisasterBundle = parse(&bytes)?;
    let m = bundle.manifest;
    let receipt = public(pinned_receipt)?;
    check_signature(&receipt, &encode(&m)?, &bundle.signature)?;
    if m.format != "UN0_WITNESS_DR_V1"
        || m.config_sha256 != hash(&raw)
        || m.receipt_public_key != pinned_receipt
        || signing(&config.receipt_key)?.verifying_key() != receipt
    {
        return Err(err("DR configuration or receipt key mismatch"));
    }
    let mut total = 0;
    if dr_scan(&config, &backup.join("ledger"), None, true, &mut total)? != m.ledger
        || dr_scan(&config, &backup.join("archives"), None, false, &mut total)? != m.archives
    {
        return Err(err("DR evidence inventory mismatch"));
    }
    let original = config.directory.clone();
    let stage = crate::instance_backup::stage(&original)?;
    let mut copied = 0;
    if dr_scan(
        &config,
        &backup.join("ledger"),
        Some(&stage),
        true,
        &mut copied,
    )? != m.ledger
    {
        return Err(err("DR staged ledger mismatch"));
    }
    config.directory = stage.clone();
    if dr_heads(&config)? != m.heads {
        return Err(err("DR staged head mismatch"));
    }
    // Archive recovery precedes publication of the active ledger. Existing archive
    // is accepted only when its exact inventory matches. No overwrite or pruning.
    if let Some(maintenance) = &config.maintenance {
        let archive = &maintenance.archive_directory;
        dr_separate(archive, backup)?;
        dr_separate(archive, &original)?;
        if archive.exists() {
            let mut size = 0;
            if dr_scan(&config, archive, None, false, &mut size)? != m.archives {
                return Err(err("existing archive differs from backup"));
            }
        } else {
            let a = crate::instance_backup::stage(archive)?;
            if dr_scan(
                &config,
                &backup.join("archives"),
                Some(&a),
                false,
                &mut copied,
            )? != m.archives
            {
                return Err(err("DR staged archive mismatch"));
            }
            crate::instance_backup::sync_dir(&a)?;
            crate::instance_backup::publish(&a, archive)?;
        }
    } else if !m.archives.is_empty() {
        return Err(err("archive configuration missing"));
    }
    crate::instance_backup::sync_dir(&stage)?;
    crate::instance_backup::publish(&stage, &original)?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn capacity_preserves_finalization_and_rejects_new_prepare() {
        let root =
            std::env::temp_dir().join(format!("un0-witness-quota-{:016x}", rand::random::<u64>()));
        fs::create_dir(&root).unwrap();
        let signer = SigningKey::generate(&mut OsRng);
        let key = root.join("receipt.key");
        keygen(&key).unwrap();
        let mut config = DaemonConfig {
            port: 1,
            directory: root.clone(),
            receipt_key: key,
            token_file: root.join("token"),
            max_bytes: 16384,
            maintenance: None,
            streams: BTreeMap::from([(
                "stream1".into(),
                B64.encode(signer.verifying_key().to_bytes()),
            )]),
        };
        let initial = State::new(0, "a".repeat(64));
        let g = create_event("stream1", None, "genesis", None, initial, &signer).unwrap();
        let mut head = append(&config, "stream1", None, g).unwrap();
        let mut stopped = false;
        for n in 1..=100u64 {
            let after = State::new(n, hash(&n.to_le_bytes()));
            let prep = create_event(
                "stream1",
                Some(&head),
                "prepare",
                Some(head.state.clone()),
                after.clone(),
                &signer,
            )
            .unwrap();
            let original = fs::read(ledger_path(&config, "stream1")).unwrap();
            match append(&config, "stream1", Some(&head), prep) {
                Ok(pending) => {
                    let final_event = create_event(
                        "stream1",
                        Some(&pending),
                        "commit",
                        Some(head.state.clone()),
                        after,
                        &signer,
                    )
                    .unwrap();
                    head = append(&config, "stream1", Some(&pending), final_event)
                        .expect("commit reservation must hold");
                }
                Err(e) => {
                    assert!(e.contains("capacity"));
                    assert_eq!(fs::read(ledger_path(&config, "stream1")).unwrap(), original);
                    assert_eq!(load_ledger(&config, "stream1").unwrap().unwrap(), head);
                    assert!(head.pending.is_none());
                    stopped = true;
                    break;
                }
            }
        }
        assert!(stopped, "quota must eventually reject prepare");
        config.max_bytes = 65536;
        assert_eq!(load_ledger(&config, "stream1").unwrap().unwrap(), head);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn retention_preserves_recent_events_and_complete_transaction_boundaries() {
        let root = std::env::temp_dir().join(format!("un0-retain-{:016x}", rand::random::<u64>()));
        fs::create_dir(&root).unwrap();
        let ledger = root.join("ledger");
        fs::create_dir(&ledger).unwrap();
        let signer = SigningKey::generate(&mut OsRng);
        let receipt = root.join("receipt.key");
        keygen(&receipt).unwrap();
        let config = DaemonConfig {
            port: 1,
            directory: ledger.clone(),
            receipt_key: receipt.clone(),
            token_file: root.join("token"),
            max_bytes: 65536,
            maintenance: None,
            streams: BTreeMap::from([(
                "stream1".into(),
                B64.encode(signer.verifying_key().to_bytes()),
            )]),
        };
        let path = root.join("config.json");
        fs::write(&path,serde_json::to_vec(&serde_json::json!({"port":config.port,"directory":ledger,"receipt_key":receipt,"token_file":config.token_file,"max_bytes":config.max_bytes,"streams":config.streams})).unwrap()).unwrap();
        let initial = State::new(0, "a".repeat(64));
        let genesis = create_event("stream1", None, "genesis", None, initial, &signer).unwrap();
        let mut head = append(&config, "stream1", None, genesis).unwrap();
        for n in 1..=4u64 {
            let after = State::new(n, hash(&n.to_le_bytes()));
            let prep = create_event(
                "stream1",
                Some(&head),
                "prepare",
                Some(head.state.clone()),
                after.clone(),
                &signer,
            )
            .unwrap();
            let pending = append(&config, "stream1", Some(&head), prep).unwrap();
            let commit = create_event(
                "stream1",
                Some(&pending),
                "commit",
                Some(head.state.clone()),
                after,
                &signer,
            )
            .unwrap();
            head = append(&config, "stream1", Some(&pending), commit).unwrap();
        }
        let journal = ledger_path(&config, "stream1");
        let mut fixture = Vec::new();
        // Fixture: only the Witness clock metadata is adjusted; event signatures remain intact.
        for (i, line) in fs::read(&journal)
            .unwrap()
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .enumerate()
        {
            let mut entry: Entry = parse(line).unwrap();
            entry.received_at = if i < 6 {
                clock() - 40 * 86400
            } else {
                clock() - 86400
            };
            fixture.extend_from_slice(&encode(&entry).unwrap());
            fixture.push(b'\n');
        }
        fs::write(&journal, &fixture).unwrap();
        assert_eq!(
            status_json(&config, "stream1", Some(&head)).unwrap()["status"],
            "retention_due"
        );
        let archive = root.join("archive.jsonl");
        assert!(retain(&path, "stream1", &archive, 30).unwrap());
        assert_eq!(fs::read(&archive).unwrap(), fixture);
        let now = fs::read(&journal).unwrap();
        let original_lines = fixture.split(|b| *b == b'\n').collect::<Vec<_>>();
        let new_lines = now.split(|b| *b == b'\n').collect::<Vec<_>>();
        assert_eq!(&new_lines[1..], &original_lines[5..]); // old prepare paired with recent commit remains
        assert_eq!(load_ledger(&config, "stream1").unwrap().unwrap(), head);
        assert!(!retain(&path, "stream1", &root.join("second.jsonl"), 30).unwrap());
        assert!(!root.join("second.jsonl").exists());
        let after = State::new(5, hash(b"new"));
        let p = create_event(
            "stream1",
            Some(&head),
            "prepare",
            Some(head.state.clone()),
            after.clone(),
            &signer,
        )
        .unwrap();
        let pending = append(&config, "stream1", Some(&head), p).unwrap();
        assert!(retain(&path, "stream1", &root.join("pending.jsonl"), 30).is_err());
        let c = create_event(
            "stream1",
            Some(&pending),
            "commit",
            Some(head.state.clone()),
            after.clone(),
            &signer,
        )
        .unwrap();
        let committed = append(&config, "stream1", Some(&pending), c).unwrap();
        assert_eq!(committed.state, after);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn event_chain_and_fork_rejection() {
        let key = SigningKey::generate(&mut OsRng);
        let a = State::new(0, "a".repeat(64));
        let b = State::new(1, "b".repeat(64));
        let g = create_event("stream1", None, "genesis", None, a.clone(), &key).unwrap();
        check_signature(
            &key.verifying_key(),
            &encode(&g.event).unwrap(),
            &g.signature,
        )
        .unwrap();
        let h = advance(None, &g.event, "stream1").unwrap();
        let p = create_event(
            "stream1",
            Some(&h),
            "prepare",
            Some(a.clone()),
            b.clone(),
            &key,
        )
        .unwrap();
        let pending = advance(Some(&h), &p.event, "stream1").unwrap();
        assert!(advance(Some(&pending), &p.event, "stream1").is_err());
        let c = create_event(
            "stream1",
            Some(&pending),
            "commit",
            Some(a),
            b.clone(),
            &key,
        )
        .unwrap();
        assert_eq!(
            advance(Some(&pending), &c.event, "stream1").unwrap().state,
            b
        );
    }
}
