//! Independent Rust implementation of D0SENC02. No plaintext on disk.
//! Interoperable with dos-database/src/encrypted*.mjs.
//! Deliberately fails closed for DØS databases enrolled into a Witness:
//! a separate signed off-host verifier must accompany such access.
use crate::witness::{self, Client, State};
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce, Tag,
    aead::{AeadInPlace, Key},
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

const MAGIC: &[u8] = b"D0SENC02";
const FRAME: &[u8] = b"ENC2";
const MAX_FILE: usize = 64 * 1024 * 1024;
const MAX_FRAME: usize = 256 * 1024;
const MAX_KEYS: usize = 100000;
pub(crate) const CATALOG_BACKEND_MARKER:&str="sys/catalog_backend_v1";
const CACHE_MIN_HISTORY:usize=256*1024;
const CACHE_MAX_STATE:usize=4*1024*1024;
const CACHE_MAX_KEYS:usize=8192;

type Hmac256 = Hmac<Sha256>;
pub type Data = BTreeMap<String, String>;

fn hkdf_key(root: &[u8; 32], salt: &[u8], label: &[u8]) -> Result<[u8; 32], String> {
    let hk = Hkdf::<Sha256>::new(Some(salt), root);
    let mut bytes = [0u8; 32];
    hk.expand(label, &mut bytes)
        .map_err(|_| "HKDF expand".to_string())?;
    Ok(bytes)
}
fn valid_key(k: &str) -> bool {
    !k.is_empty()
        && k.len() <= 128
        && k.as_bytes()[0].is_ascii_alphanumeric()
        && k.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'/' | b':' | b'-'))
}
fn valid_value(v: &str) -> bool {
    v.len() <= 65536
}

#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct Operation {
    op: String,
    key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<String>,
}
pub enum Change {
    Put(String, String),
    Delete(String),
}
struct Replay {
    data: Data,
    sequence: u64,
    header: [u8; 56],
    previous_tag: [u8; 16],
    encryption: [u8; 32],
    len: usize,
    digest: Sha256,
}
pub struct Database {
    pub path: PathBuf,
    key: [u8; 32],
    witness: Option<Client>,
    // Process-local state derived only from verified replay/commit.
    checkpoint:Mutex<Option<Replay>>,
    #[cfg(test)]
    replayed_frames:std::sync::atomic::AtomicUsize,
}
struct Lock {
    path: PathBuf,
    retain: bool,
}
impl Drop for Lock {
    fn drop(&mut self) {
        if !self.retain {
            let _ = fs::remove_file(&self.path);
        }
    }
}
fn owned_lock(path: &Path) -> Result<Lock, String> {
    let lock = PathBuf::from(format!("{}.lock", path.display()));
    let mut fd = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&lock)
        .map_err(|e| format!("DØS locked/unavailable: {e}"))?;
    fd.write_all(b"{\"owner\":\"rust-native\"}\n")
        .and_then(|_| fd.sync_all())
        .map_err(|e| format!("DØS lock write: {e}"))?;
    Ok(Lock {
        path: lock,
        retain: false,
    })
}
impl Database {
    pub fn from_secret(path: PathBuf, secret: &[u8]) -> Result<Self, String> {
        if path.extension().and_then(|x| x.to_str()) != Some("d0s")
            || !path.is_absolute()
            || secret.len() != 32
        {
            return Err("invalid DØS path/key".into());
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(secret);
        let witness = witness::configured(&path)?;
        Ok(Self { path, key, witness, checkpoint:Mutex::new(None), #[cfg(test)] replayed_frames:std::sync::atomic::AtomicUsize::new(0) })
    }
    #[cfg(all(test,feature="d0s-v4-lab"))]
    pub(crate) fn fixture_with_witness(path:PathBuf,key:&[u8;32],binding:witness::Binding)->Result<Self,String>{
        let mut db=Self::from_secret(path,key)?;
        db.witness=Some(Client::new(binding)?);
        Ok(db)
    }
    pub fn init(path: &Path, key: &[u8; 32]) -> Result<(), String> {
        if !path.is_absolute() || path.extension().and_then(|x| x.to_str()) != Some("d0s") {
            return Err("invalid DØS init path".into());
        }
        let _guard = owned_lock(path)?;
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let mut header = Vec::from(MAGIC);
        header.extend_from_slice(&salt);
        let mut mac =
            <Hmac256 as Mac>::new_from_slice(&hkdf_key(key, &salt, b"D0S/v2/header-hmac")?)
                .map_err(|_| "DØS MAC failure")?;
        mac.update(&header);
        header.extend_from_slice(&mac.finalize().into_bytes());
        let mut fd = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path)
            .map_err(|e| format!("DØS create: {e}"))?;
        fd.write_all(&header)
            .and_then(|_| fd.sync_all())
            .map_err(|e| format!("DØS create sync: {e}"))?;
        Ok(())
    }
    fn open_ciphertext(path: &Path) -> Result<(File,usize), String> {
        let metadata = fs::symlink_metadata(path).map_err(|e| format!("DØS metadata: {e}"))?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return Err("DØS regular file required".into());
        }
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let fd = opts.open(path).map_err(|e| format!("DØS read: {e}"))?;
        let meta = fd.metadata().map_err(|e| e.to_string())?;
        if !meta.is_file() || meta.len() < 56 || meta.len() > MAX_FILE as u64 {
            return Err("DØS file invalid".into());
        }
        Ok((fd,meta.len() as usize))
    }
    // Backup/restore still capture exact ciphertext; ordinary replay streams.
    fn read_ciphertext(path: &Path) -> Result<Vec<u8>, String> {
        let (fd,len)=Self::open_ciphertext(path)?;
        let mut bytes = Vec::with_capacity(len);
        fd.take(MAX_FILE as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        if bytes.len() != len || !bytes.starts_with(MAGIC) {
            return Err("DØS truncated/format".into());
        }
        Ok(bytes)
    }
    fn load(&self) -> Result<Replay, String> {
        let (fd,len)=Self::open_ciphertext(&self.path)?;
        self.replay_reader(std::io::BufReader::with_capacity(64*1024,fd),len)
    }
    fn replay_bytes(&self, bytes: &[u8]) -> Result<Replay, String> {
        self.replay_reader(bytes,bytes.len())
    }
    /// Verify every frame and hash exact ciphertext as it is consumed.
    /// Length is pinned before parsing; a trailing byte or short read fails closed.
    fn replay_reader<R:Read>(&self,mut reader:R,len:usize)->Result<Replay,String>{
        if !(56..=MAX_FILE).contains(&len){return Err("invalid DØS ciphertext".into());}
        let mut header=[0u8;56];
        reader.read_exact(&mut header).map_err(|_|"DØS truncated header")?;
        if !header.starts_with(MAGIC){return Err("invalid DØS ciphertext".into());}
        let mut digest=Sha256::new();
        digest.update(header);
        let salt = &header[8..24];
        let mut hkey = hkdf_key(&self.key, salt, b"D0S/v2/header-hmac")?;
        let mut mac = <Hmac256 as Mac>::new_from_slice(&hkey).map_err(|_| "MAC init")?;
        mac.update(&header[..24]);
        let expected = mac.finalize().into_bytes();
        hkey.zeroize();
        if expected.as_slice().ct_eq(&header[24..]).unwrap_u8() != 1 {
            return Err("DØS header authentication rejected".into());
        }
        let encryption = hkdf_key(&self.key, salt, b"D0S/v2/aes256gcm")?;
        let state=Replay{data:Data::new(),sequence:0,header,previous_tag:[0u8;16],encryption,len:56,digest};
        self.replay_tail(reader,len,state)
    }
    // Reader is positioned at the authenticated prefix boundary.
    fn replay_tail<R:Read>(&self,mut reader:R,len:usize,state:Replay)->Result<Replay,String>{
        let Replay{mut data,mut sequence,header,mut previous_tag,encryption,len:mut cursor,mut digest}=state;
        if len<cursor||len>MAX_FILE{return Err("Invalid DØS replay boundary".into());}
        let cipher=Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&encryption));
        let mut frame=[0u8;44];
        let mut plaintext=zeroize::Zeroizing::new(Vec::new());
        while cursor < len {
            if len-cursor<44{return Err("DØS invalid frame header".into());}
            reader.read_exact(&mut frame).map_err(|_|"DØS truncated frame header")?;
            if &frame[..4]!=FRAME{return Err("DØS invalid frame header".into());}
            let length=u32::from_le_bytes(frame[4..8].try_into().unwrap()) as usize;
            let seq=u64::from_le_bytes(frame[8..16].try_into().unwrap());
            if length < 4
                || length > MAX_FRAME
                || len - cursor < 44 + length
                || seq != sequence.checked_add(1).ok_or("DØS sequence overflow")?
            {
                return Err("DØS invalid frame length/sequence".into());
            }
            let nonce=Nonce::from_slice(&frame[16..28]);
            let tag=Tag::from_slice(&frame[28..44]);
            plaintext.resize(length,0);
            reader.read_exact(&mut plaintext[..]).map_err(|_|"DØS truncated frame payload")?;
            digest.update(frame);
            digest.update(&plaintext[..]);
            let mut aad=Vec::with_capacity(100);
            aad.extend_from_slice(&header);
            aad.extend_from_slice(&frame[..28]);
            aad.extend_from_slice(&previous_tag);
            cipher
                .decrypt_in_place_detached(nonce, &aad, &mut plaintext, tag)
                .map_err(|_| "DØS GCM authentication failed".to_string())?;
            #[cfg(test)]
            self.replayed_frames.fetch_add(1,std::sync::atomic::Ordering::Relaxed);
            let ops: Vec<Operation> =
                serde_json::from_slice(&plaintext).map_err(|_| "DØS invalid transaction JSON")?;
            plaintext.zeroize();
            if ops.is_empty() || ops.len() > 64 {
                return Err("DØS invalid transaction count".into());
            }
            let mut used = BTreeSet::new();
            for op in ops {
                if !valid_key(&op.key) || !used.insert(op.key.clone()) {
                    return Err("DØS invalid transaction key".into());
                }
                match (op.op.as_str(), op.value) {
                    ("put", Some(value)) if valid_value(&value) => {
                        data.insert(op.key, value);
                    }
                    ("delete", None) => {
                        if data.remove(&op.key).is_none() {
                            return Err("DØS delete missing key".into());
                        }
                    }
                    _ => return Err("DØS invalid transaction operation".into()),
                };
                if data.len() > MAX_KEYS {
                    return Err("DØS key limit".into());
                }
            }
            previous_tag.copy_from_slice(tag);
            sequence = seq;
            cursor += 44 + length;
        }
        let mut extra=[0u8;1];
        if reader.read(&mut extra).map_err(|_|"DØS trailing read failed")?!=0{
            return Err("DØS file grew during replay".into());
        }
        // A Witness-enrolled database must never be read without an independently
        // verified remote anchor. Do not silently disable rollback protection.
        if data.contains_key("sys/mandatory_anchor_v1") {
            return Err("DØS independently anchored database requires Witness verification".into());
        }
        if let Some(marker) = data.get("sys/native_witness_v1") {
            if self.witness.as_ref().map(Client::stream) != Some(marker.as_str()) {
                return Err("DØS native Witness binding required".into());
            }
        }
        Ok(Replay {
            data,
            sequence,
            header,
            previous_tag,
            encryption,
            len,
            digest,
        })
    }
    fn cacheable(&self,state:&Replay)->bool{
        // Do not retain identity or registry plaintext in a long-lived cache.
        self.path.file_name().and_then(|s|s.to_str())==Some("app.d0s") &&
        state.len>=CACHE_MIN_HISTORY && state.data.len()<=CACHE_MAX_KEYS &&
        state.data.iter().map(|(k,v)|k.len()+v.len()+128).sum::<usize>()<=CACHE_MAX_STATE
    }
    fn remember(&self,state:Replay){
        // An optimization must not turn a successful durable commit into an error.
        if let Ok(mut slot)=self.checkpoint.lock(){
            *slot=if self.cacheable(&state){Some(state)}else{None};
        }
    }
    /// Exact prefix verification is mandatory even on a cache hit. A cached
    /// plaintext state is never loaded from disk or trusted by file metadata.
    fn load_verified(&self)->Result<Replay,String>{
        let cached=self.checkpoint.lock().map_err(|_|"DØS checkpoint lock poisoned")?.take();
        let (fd,len)=Self::open_ciphertext(&self.path)?;
        let mut reader=std::io::BufReader::with_capacity(64*1024,fd);
        let state=if let Some(state)=cached{
            if len>=state.len{
                let mut digest=Sha256::new();
                let mut remaining=state.len;
                let mut chunk=vec![0u8;64*1024];
                while remaining>0{
                    let n=remaining.min(chunk.len());
                    reader.read_exact(&mut chunk[..n]).map_err(|_|"DØS checkpoint prefix truncated")?;
                    digest.update(&chunk[..n]);
                    remaining-=n;
                }
                if digest.finalize().as_slice().ct_eq(state.digest.clone().finalize().as_slice()).unwrap_u8()==1{
                    self.replay_tail(reader,len,state)?
                }else{
                    reader.seek(SeekFrom::Start(0)).map_err(|_|"DØS checkpoint rewind failed")?;
                    self.replay_reader(reader,len)?
                }
            }else{self.replay_reader(reader,len)?}
        }else{self.replay_reader(reader,len)?};
        self.verify_witness(&state)?;
        Ok(state)
    }

    #[cfg(feature="d0s-v4-lab")]
    pub(crate) fn require_unused_application(&self)->Result<(),String>{
        let data=self.snapshot()?;
        if data.keys().any(|k|k!="sys/native_witness_v1"&&k!=CATALOG_BACKEND_MARKER){
            return Err("catalog requires unused legacy application database".into());
        }
        Ok(())
    }
    #[cfg(feature="d0s-v4-lab")]
    pub(crate) fn claim_catalog_backend(&self,binding:&str)->Result<(),String>{
        self.require_unused_application()?;
        if let Some(old)=self.snapshot()?.get(CATALOG_BACKEND_MARKER){
            return if old==binding{Ok(())}else{Err("catalog backend binding mismatch".into())};
        }
        // The same native lock and signed Witness commit used for ordinary
        // transactions establish the irreversible intent before catalog writes.
        self.transact_if(|data|{
            if data.keys().any(|k|k!="sys/native_witness_v1"){
                return Err("catalog requires unused legacy application database".into());
            }
            Ok(vec![Change::Put(CATALOG_BACKEND_MARKER.into(),binding.into())])
        })
    }
    #[cfg(feature="d0s-v4-lab")]
    pub(crate) fn require_catalog_backend(&self,binding:&str)->Result<(),String>{
        self.require_unused_application()?;
        if self.snapshot()?.get(CATALOG_BACKEND_MARKER).map(String::as_str)!=Some(binding){
            return Err("authenticated catalog backend binding required".into());
        }
        Ok(())
    }
    #[cfg(feature="d0s-v4-lab")]
    fn legacy_freeze_marker(expected:&State, destination:&str)->Result<String,String>{
        let valid_hash=|s:&str|s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b));
        let seq=expected.sequence.parse::<u64>().map_err(|_|"invalid migration source sequence")?;
        if seq.to_string()!=expected.sequence||seq==u64::MAX||!valid_hash(&expected.sha256)||!valid_hash(destination){
            return Err("invalid migration source or destination binding".into());
        }
        Ok(format!("import-v1:{destination}:{}:{}",expected.sequence,expected.sha256))
    }
    #[cfg(feature="d0s-v4-lab")]
    pub(crate) fn freeze_legacy_source(&self,expected:&State,destination:&str)->Result<State,String>{
        let marker=Self::legacy_freeze_marker(expected,destination)?;
        let (data,_,witnessed)=self.migration_snapshot()?;
        if !witnessed{return Err("signed enrolled legacy source required".into());}
        if !data.contains_key(CATALOG_BACKEND_MARKER){
            self.transact_if_at(Some(expected),|data|{
                if !data.contains_key("sys/native_witness_v1"){return Err("enrolled legacy source required".into());}
                Ok(vec![Change::Put(CATALOG_BACKEND_MARKER.into(),marker)])
            })?;
        }
        let (_,head,_)=self.frozen_migration_snapshot(expected,destination)?;
        Ok(head)
    }
    #[cfg(feature="d0s-v4-lab")]
    pub(crate) fn frozen_migration_snapshot(&self,expected:&State,destination:&str)->Result<(Data,State,bool),String>{
        let marker=Self::legacy_freeze_marker(expected,destination)?;
        let(data,head,witnessed)=self.migration_snapshot()?;
        let next=expected.sequence.parse::<u64>().map_err(|_|"invalid source sequence")?+1;
        if !witnessed||head.sequence!=next.to_string()||data.get(CATALOG_BACKEND_MARKER)!=Some(&marker){
            return Err("exact signed legacy migration freeze required".into());
        }
        Ok((data,head,witnessed))
    }
    pub(crate) fn legacy_snapshot(&self)->Result<Data,String>{
        let data=self.snapshot()?;
        if data.contains_key(CATALOG_BACKEND_MARKER){return Err("catalog backend fenced; legacy read blocked".into());}
        Ok(data)
    }
    pub(crate) fn require_unclaimed_backend(&self)->Result<(),String>{
        if self.snapshot()?.contains_key(CATALOG_BACKEND_MARKER){
            return Err("authenticated catalog backend fence; legacy access blocked".into());
        }
        Ok(())
    }
    pub fn snapshot(&self) -> Result<Data, String> {
        let _lock = owned_lock(&self.path)?;
        let replay=self.load_verified()?;
        if self.cacheable(&replay){
            let result=replay.data.clone();
            self.remember(replay);
            Ok(result)
        }else{Ok(replay.data)}
    }
    #[cfg(any(test,feature = "d0s-v4-lab"))]
    pub(crate) fn migration_snapshot(&self) -> Result<(Data,State,bool),String> {
        let _lock=owned_lock(&self.path)?;
        let replay=self.load_verified()?;
        let head=Self::observed(&replay);
        let witnessed=self.witness.is_some();
        if witnessed && !replay.data.contains_key("sys/native_witness_v1"){return Err("enrolled migration source required".into());}
        Ok((replay.data,head,witnessed))
    }
    fn observed(state: &Replay) -> State {
        State::new(state.sequence, hex::encode(state.digest.clone().finalize()))
    }
    fn verify_witness(&self, state: &Replay) -> Result<(), String> {
        if let Some(w) = &self.witness {
            w.verify(&Self::observed(state))?;
        }
        Ok(())
    }
    pub fn enroll_witness(&self) -> Result<(), String> {
        let w = self.witness.as_ref().ok_or("protected policy required")?;
        {
            let _lock = owned_lock(&self.path)?;
            let state = self.load()?;
            if state.data.contains_key("sys/native_witness_v1") {
                return Err("already protected".into());
            }
            w.enroll(Self::observed(&state))?;
        }
        self.transact(vec![Change::Put(
            "sys/native_witness_v1".into(),
            w.stream().into(),
        )])
    }
    /// Offline operator diagnostic: authenticate the entire DØS file and return only its state.
    /// Does not authorize application access or change the Witness.
    pub fn inspect_witness_state(&self) -> Result<State, String> {
        let _lock = owned_lock(&self.path)?;
        let state = self.load()?;
        if self.witness.is_none() || !state.data.contains_key("sys/native_witness_v1") {
            return Err("enrolled protected DB required".into());
        }
        Ok(Self::observed(&state))
    }
    /// Capture exact authenticated ciphertext, with no plaintext or key export.
    /// A protected backup must match the current committed Witness head.
    pub fn backup(&self, out: &Path) -> Result<State, String> {
        if !out.is_absolute() || out.extension().and_then(|x| x.to_str()) != Some("d0s") {
            return Err("absolute new .d0s backup path required".into());
        }
        let _lock = owned_lock(&self.path)?;
        let bytes = Self::read_ciphertext(&self.path)?;
        let state = self.replay_bytes(&bytes)?;
        self.verify_witness(&state)?;
        Self::write_new_ciphertext(out, &bytes)?;
        Ok(Self::observed(&state))
    }
    pub(crate) fn verify_backup(
        &self,
        backup: &Path,
        protected: bool,
    ) -> Result<(Data, State), String> {
        let bytes = Self::read_ciphertext(backup)?;
        let replay = self.replay_bytes(&bytes)?;
        if protected
            && (self.witness.is_none() || !replay.data.contains_key("sys/native_witness_v1"))
        {
            return Err("protected backup and trusted Witness required".into());
        }
        self.verify_witness(&replay)?;
        let state = Self::observed(&replay);
        Ok((replay.data, state))
    }
    pub(crate) fn copy_verified_backup(
        &self,
        backup: &Path,
        destination: &Path,
    ) -> Result<State, String> {
        let bytes = Self::read_ciphertext(backup)?;
        let replay = self.replay_bytes(&bytes)?;
        if self.witness.is_none() || !replay.data.contains_key("sys/native_witness_v1") {
            return Err("protected backup required".into());
        }
        self.verify_witness(&replay)?;
        Self::write_new_ciphertext(destination, &bytes)?;
        Ok(Self::observed(&replay))
    }
    fn write_new_ciphertext(out: &Path, bytes: &[u8]) -> Result<(), String> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut fd = opts.open(out).map_err(|_| "new output file required")?;
        fd.write_all(bytes)
            .and_then(|_| fd.sync_all())
            .map_err(|_| "ciphertext backup write failed")?;
        #[cfg(unix)]
        {
            File::open(out.parent().ok_or("missing output parent")?)
                .and_then(|f| f.sync_all())
                .map_err(|_| "ciphertext directory sync failed")?;
        }
        Ok(())
    }
    /// Restore only a missing protected database from an exact current backup.
    /// Never overwrite a damaged file, rewind a Witness or create a new genesis.
    pub fn restore_missing(&self, backup: &Path) -> Result<State, String> {
        if !backup.is_absolute() || self.witness.is_none() {
            return Err("absolute backup and protected policy required".into());
        }
        let _lock = owned_lock(&self.path)?;
        match fs::symlink_metadata(&self.path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => {
                return Err(
                    "restore target must be missing; preserve existing evidence separately".into(),
                );
            }
        }
        let bytes = Self::read_ciphertext(backup)?;
        let state = self.replay_bytes(&bytes)?;
        if !state.data.contains_key("sys/native_witness_v1") {
            return Err("enrolled backup required".into());
        }
        self.verify_witness(&state)?;
        let parent = self.path.parent().ok_or("missing target parent")?;
        let staged = parent.join(format!(".un0-restore-{:016x}.d0s", rand::random::<u64>()));
        Self::write_new_ciphertext(&staged, &bytes)?;
        // hard_link is an atomic create-if-absent; no existing target is replaced.
        let result = (|| -> Result<(), String> {
            let verified = self.replay_bytes(&Self::read_ciphertext(&staged)?)?;
            if Self::observed(&verified) != Self::observed(&state) {
                return Err("staging verification mismatch".into());
            }
            self.verify_witness(&verified)?;
            fs::hard_link(&staged, &self.path)
                .map_err(|_| "restore publication failed; target not replaced")?;
            #[cfg(unix)]
            {
                File::open(parent)
                    .and_then(|f| f.sync_all())
                    .map_err(|_| "restore directory sync failed")?;
            }
            self.verify_witness(&self.load()?)?;
            Ok(())
        })();
        let _ = fs::remove_file(&staged);
        result?;
        Ok(Self::observed(&state))
    }
    pub fn recover_witness(&self) -> Result<(), String> {
        let _lock = owned_lock(&self.path)?;
        let state = self.load()?;
        let w = self.witness.as_ref().ok_or("protected policy required")?;
        w.recover(&Self::observed(&state))
    }
    pub fn transact(&self, changes: Vec<Change>) -> Result<(), String> {
        self.transact_if(|_| Ok(changes))
    }
    pub fn transact_if<F>(&self, build: F) -> Result<(), String>
    where
        F: FnOnce(&Data) -> Result<Vec<Change>, String>,
    {
        self.transact_if_at(None,build)
    }
    fn transact_if_at<F>(&self,expected:Option<&State>,build:F)->Result<(),String>
    where F:FnOnce(&Data)->Result<Vec<Change>,String>{
        let mut guard = owned_lock(&self.path)?;
        let state = self.load_verified()?;
        if expected.is_some_and(|head|head!=&Self::observed(&state)){return Err("migration source head changed".into());}
        if state.data.contains_key(CATALOG_BACKEND_MARKER){return Err("catalog backend fenced; legacy transaction blocked".into());}
        let changes = build(&state.data)?;
        if changes.is_empty() || changes.len() > 64 {
            return Err("DØS invalid operation count".into());
        }
        let before = Self::observed(&state);
        let mut current = state.data;
        let mut used = BTreeSet::new();
        let mut ops = Vec::<Operation>::new();
        for change in changes {
            let operation = match change {
                Change::Put(key, value) => {
                    if !valid_key(&key) || !valid_value(&value) {
                        return Err("DØS invalid put".into());
                    }
                    current.insert(key.clone(), value.clone());
                    Operation {
                        op: "put".into(),
                        key,
                        value: Some(value),
                    }
                }
                Change::Delete(key) => {
                    if !valid_key(&key) || current.remove(&key).is_none() {
                        return Err("DØS missing record".into());
                    }
                    Operation {
                        op: "delete".into(),
                        key,
                        value: None,
                    }
                }
            };
            if !used.insert(operation.key.clone()) {
                return Err("DØS duplicate operation".into());
            }
            ops.push(operation);
        }
        if current.len() > MAX_KEYS {
            return Err("DØS key limit".into());
        }
        let mut plaintext = serde_json::to_vec(&ops).map_err(|_| "DØS JSON encoding failed")?;
        if plaintext.len() < 4 || plaintext.len() > MAX_FRAME {
            return Err("DØS frame size".into());
        }
        let seq = state
            .sequence
            .checked_add(1)
            .ok_or("DØS sequence overflow")?;
        let mut prefix = Vec::with_capacity(28);
        prefix.extend_from_slice(FRAME);
        prefix.extend_from_slice(&(plaintext.len() as u32).to_le_bytes());
        prefix.extend_from_slice(&seq.to_le_bytes());
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        prefix.extend_from_slice(&nonce_bytes);
        let mut aad = Vec::with_capacity(100);
        aad.extend_from_slice(&state.header);
        aad.extend_from_slice(&prefix);
        aad.extend_from_slice(&state.previous_tag);
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&state.encryption));
        let tag = cipher
            .encrypt_in_place_detached(Nonce::from_slice(&nonce_bytes), &aad, &mut plaintext)
            .map_err(|_| "DØS GCM encrypt failed")?;
        let frame_len = prefix.len() + tag.len() + plaintext.len();
        if state.len + frame_len > MAX_FILE {
            return Err("DØS file quota".into());
        }
        let mut fd = OpenOptions::new()
            .read(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| format!("DØS append open: {e}"))?;
        if fd.metadata().map_err(|e| e.to_string())?.len() != state.len as u64 {
            return Err("DØS concurrent writer detected".into());
        }
        let mut frame = prefix;
        frame.extend_from_slice(tag.as_slice());
        frame.extend_from_slice(&plaintext);
        plaintext.zeroize();
        let mut digest=state.digest;
        digest.update(&frame);
        let prepared = if let Some(w) = &self.witness {
            Some(w.prepare(before, State::new(seq, hex::encode(digest.clone().finalize())))?)
        } else {
            None
        };
        // Retain .lock on partial write or fsync errors for manual recovery.
        guard.retain = true;
        fd.seek(SeekFrom::End(0)).map_err(|e| e.to_string())?;
        fd.write_all(&frame)
            .and_then(|_| fd.sync_all())
            .map_err(|e| format!("DØS durable append failed: {e}"))?;
        guard.retain = false;
        if let (Some(w), Some(head)) = (&self.witness, prepared) {
            w.commit(&head)?;
        }
        let mut previous_tag=[0u8;16];
        previous_tag.copy_from_slice(&tag);
        // Publish only after durable append and Witness commit. A failed
        // prepare/append/commit leaves no cached candidate state.
        self.remember(Replay{data:current,sequence:seq,header:state.header,previous_tag,encryption:state.encryption,len:state.len+frame_len,digest});
        Ok(())
    }
}
impl Drop for Database {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

#[cfg(all(test,feature="d0s-v4-lab"))]
pub(crate) fn signed_legacy_freeze_probe(root:&Path,binding:witness::Binding)->Result<(),String>{
    let path=root.join("legacy.d0s");
    let key=[47;32];
    Database::init(&path,&key)?;
    let mut db=Database::from_secret(path.clone(),&key)?;
    let(_,unsigned_head,_)=db.migration_snapshot()?;
    let dest="a".repeat(64);
    assert!(db.freeze_legacy_source(&unsigned_head,&dest).is_err());
    db.witness=Some(Client::new(binding.clone())?);
    db.enroll_witness()?;
    db.transact(vec![Change::Put("inventory/record/1".into(),"original".into())])?;
    let(_,stale,_)=db.migration_snapshot()?;
    db.transact(vec![Change::Put("orders/record/2".into(),"other".into())])?;
    let(before,head,_)=db.migration_snapshot()?;
    let original=fs::read(&path).map_err(|e|e.to_string())?;
    assert!(db.freeze_legacy_source(&stale,&dest).is_err());
    assert_eq!(fs::read(&path).unwrap(),original);
    let frozen=db.freeze_legacy_source(&head,&dest)?;
    assert_ne!(head,frozen);
    let(data,actual,_)=db.frozen_migration_snapshot(&head,&dest)?;
    assert_eq!(actual,frozen);
    let mut logical=data;
    logical.remove(CATALOG_BACKEND_MARKER);
    assert_eq!(logical,before);
    assert_eq!(db.freeze_legacy_source(&head,&dest)?,frozen);
    assert!(db.freeze_legacy_source(&head,&"b".repeat(64)).is_err());
    assert!(db.transact(vec![Change::Put("orders/record/2".into(),"changed".into())]).is_err());
    assert!(db.transact(vec![Change::Delete(CATALOG_BACKEND_MARKER.into())]).is_err());
    assert!(db.legacy_snapshot().is_err());
    let current=fs::read(&path).map_err(|e|e.to_string())?;
    drop(db);
    let mut reopened=Database::from_secret(path.clone(),&key)?;
    reopened.witness=Some(Client::new(binding)?);
    assert_eq!(reopened.freeze_legacy_source(&head,&dest)?,frozen);
    fs::write(&path,&original).map_err(|e|e.to_string())?;
    assert!(reopened.migration_snapshot().is_err());
    fs::write(&path,&current).map_err(|e|e.to_string())?;
    assert_eq!(reopened.frozen_migration_snapshot(&head,&dest)?.1,frozen);
    println!("D0S_SIGNED_LEGACY_FREEZE_EXACT_HEAD_RESTART_ROLLBACK_PASS");
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature="d0s-v4-lab")]
    #[test]
    fn authenticated_catalog_fence_blocks_legacy_after_layout_loss(){
        let base=std::env::temp_dir().join(format!("un0fence-{:016x}",rand::random::<u64>()));
        crate::registry::Root::create(&base).unwrap();
        let root=crate::registry::Root::open(&base).unwrap();
        root.create_tenant("lab").unwrap();
        let tenant=root.tenant("lab").unwrap();
        let lab=tenant.base.join("d0s-v4-lab");
        fs::create_dir(&lab).unwrap();
        let config=lab.join("catalog.json");
        fs::write(&config,b"synthetic config binding").unwrap();
        let binding=tenant.catalog_binding(false).unwrap();
        let old=fs::read(&tenant.data.path).unwrap();
        tenant.data.claim_catalog_backend(&binding).unwrap();
        tenant.data.claim_catalog_backend(&binding).unwrap();
        tenant.data.require_catalog_backend(&binding).unwrap();
        assert!(tenant.data.claim_catalog_backend("wrong").is_err());
        assert!(tenant.data.transact(vec![Change::Put("items/new".into(),"x".into())]).is_err());
        assert!(tenant.data.transact(vec![Change::Delete(CATALOG_BACKEND_MARKER.into())]).is_err());
        fs::write(&config,b"changed config").unwrap();
        assert!(tenant.data.require_catalog_backend(&tenant.catalog_binding(false).unwrap()).is_err());
        fs::remove_dir_all(&lab).unwrap();
        assert!(root.tenant("lab").unwrap().require_legacy_backend().is_err());
        assert_ne!(fs::read(&tenant.data.path).unwrap(),old);
        root.create_tenant("busy").unwrap();
        let busy=root.tenant("busy").unwrap();
        busy.data.transact(vec![Change::Put("items/row".into(),"present".into())]).unwrap();
        assert!(busy.data.claim_catalog_backend(&binding).is_err());
        assert_eq!(busy.data.snapshot().unwrap()["items/row"],"present");
        drop(busy);drop(tenant);drop(root);
        fs::remove_dir_all(base).unwrap();
        println!("AUTHENTICATED_CATALOG_FENCE_LAYOUT_LOSS_AND_WRITE_REJECTION_PASS");
    }
    #[test]
    fn verified_memory_checkpoint_replays_only_suffix_and_rejects_corruption(){
        use std::sync::atomic::Ordering::Relaxed;
        let base=std::env::temp_dir().join(format!("un0cache-{:016x}",rand::random::<u64>()));
        fs::create_dir(&base).unwrap();
        let path=base.join("app.d0s");
        let key=[23u8;32];
        Database::init(&path,&key).unwrap();
        let db=Database::from_secret(path.clone(),&key).unwrap();
        let other=Database::from_secret(path.clone(),&key).unwrap();
        for i in 0..5{
            other.transact(vec![Change::Put("items/history".into(),format!("{i}").repeat(65536))]).unwrap();
        }
        assert!(fs::metadata(&path).unwrap().len()>CACHE_MIN_HISTORY as u64);
        let original=fs::read(&path).unwrap();
        let cold=db.snapshot().unwrap();
        assert_eq!(db.replayed_frames.load(Relaxed),5);
        assert_eq!(db.snapshot().unwrap(),cold);
        assert_eq!(db.replayed_frames.load(Relaxed),5);
        other.transact(vec![Change::Put("items/new".into(),"external".into())]).unwrap();
        assert_eq!(db.snapshot().unwrap()["items/new"],"external");
        assert_eq!(db.replayed_frames.load(Relaxed),6);
        db.transact(vec![Change::Put("items/own".into(),"committed".into())]).unwrap();
        assert_eq!(db.snapshot().unwrap()["items/own"],"committed");
        assert_eq!(db.replayed_frames.load(Relaxed),6);
        let committed=fs::read(&path).unwrap();
        let full=db.load().unwrap();
        assert_eq!(full.sequence,7);
        assert_eq!(full.digest.clone().finalize().as_slice(),Sha256::digest(&committed).as_slice());
        {
            let guard=db.checkpoint.lock().unwrap();
            let cached=guard.as_ref().unwrap();
            assert_eq!(Database::observed(cached),Database::observed(&full));
            assert_eq!(cached.data,full.data);
        }
        // A failed plan cannot leave a candidate checkpoint behind.
        drop(full);
        drop(other);
        drop(db);
        let db=Database::from_secret(path.clone(),&key).unwrap();
        db.snapshot().unwrap();
        assert!(db.transact_if(|_|Err("reject".into())).is_err());
        assert!(db.checkpoint.lock().unwrap().is_none());
        assert_eq!(fs::read(&path).unwrap(),committed);
        db.snapshot().unwrap();
        let mut bad=committed.clone();bad[56+44]^=1;
        fs::write(&path,&bad).unwrap();
        assert!(db.snapshot().is_err());
        assert!(db.checkpoint.lock().unwrap().is_none());
        fs::write(&path,&committed).unwrap();
        assert_eq!(db.snapshot().unwrap()["items/own"],"committed");
        fs::write(&path,&original).unwrap();
        // Basic mode still accepts a valid historical file; it has no rollback anchor.
        let old=db.snapshot().unwrap();
        assert_eq!(old,cold);
        assert!(!old.contains_key("items/own"));
        fs::write(&path,&committed).unwrap();
        assert_eq!(db.snapshot().unwrap()["items/new"],"external");
        let mut bad=committed.clone();bad.push(0);
        fs::write(&path,&bad).unwrap();
        assert!(db.snapshot().is_err());
        assert!(db.checkpoint.lock().unwrap().is_none());
        drop(db);fs::remove_dir_all(base).unwrap();
        println!("VERIFIED_MEMORY_CHECKPOINT_PREFIX_SUFFIX_CACHE_CORRUPTION_PASS");
    }
    #[test]
    fn streaming_replay_preserves_exact_digest_and_bounds_reads() {
        // Synthetic authenticated history, not a production DB or key.
        let base=std::env::temp_dir().join(format!("un0stream-{:016x}",rand::random::<u64>()));
        fs::create_dir(&base).unwrap();
        let path=base.join("history.d0s");
        let key=[11u8;32];
        Database::init(&path,&key).unwrap();
        let db=Database::from_secret(path.clone(),&key).unwrap();
        let mut bytes=fs::read(&path).unwrap();
        let header=bytes.clone();
        let cipher=Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&hkdf_key(&key,&header[8..24],b"D0S/v2/aes256gcm").unwrap()));
        let mut previous=[0u8;16];
        // 128 frames, each with a 64KiB value, updating one key.
        for seq in 1u64..=128 {
            let mut payload=serde_json::to_vec(&vec![Operation{op:"put".into(),key:"history/item".into(),value:Some(format!("{seq:03}").repeat(21845))}]).unwrap();
            let mut prefix=Vec::from(FRAME);
            prefix.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            prefix.extend_from_slice(&seq.to_le_bytes());
            let mut nonce=[0u8;12];
            OsRng.fill_bytes(&mut nonce);
            prefix.extend_from_slice(&nonce);
            let mut aad=header.clone();
            aad.extend_from_slice(&prefix);
            aad.extend_from_slice(&previous);
            let tag=cipher.encrypt_in_place_detached(Nonce::from_slice(&nonce),&aad,&mut payload).unwrap();
            previous.copy_from_slice(&tag);
            bytes.extend_from_slice(&prefix);
            bytes.extend_from_slice(&tag);
            bytes.extend_from_slice(&payload);
        }
        assert!(bytes.len()>8*1024*1024);
        fs::write(&path,&bytes).unwrap();
        struct Bounded<'a>{bytes:&'a [u8],max:usize}
        impl Read for Bounded<'_>{
            fn read(&mut self,out:&mut [u8])->std::io::Result<usize>{
                assert!(out.len()<=MAX_FRAME);
                self.max=self.max.max(out.len());
                self.bytes.read(out)
            }
        }
        let mut reader=Bounded{bytes:&bytes,max:0};
        let state=db.replay_reader(&mut reader,bytes.len()).unwrap();
        assert!(reader.max<MAX_FRAME);
        assert_eq!(state.sequence,128);
        assert_eq!(state.data.len(),1);
        assert_eq!(state.data["history/item"],"128".repeat(21845));
        assert_eq!(state.digest.clone().finalize().as_slice(),Sha256::digest(&bytes).as_slice());
        assert_eq!(Database::observed(&state),Database::observed(&db.load().unwrap()));
        assert_eq!(Database::observed(&state),Database::observed(&db.replay_bytes(&bytes).unwrap()));
        // Length pinning rejects truncated data and unconsumed trailing bytes.
        assert!(db.replay_reader(&bytes[..55],bytes.len()).is_err());
        assert!(db.replay_reader(&bytes[..bytes.len()-1],bytes.len()).is_err());
        assert!(db.replay_reader(&bytes[..],56).is_err());
        let mut wrong=bytes.clone();wrong[56+4..56+8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(db.replay_bytes(&wrong).is_err());
        wrong=bytes.clone();wrong[56+8]^=1;
        assert!(db.replay_bytes(&wrong).is_err());
        wrong=bytes.clone();wrong[56+28]^=1;
        assert!(db.replay_bytes(&wrong).is_err());
        db.transact(vec![Change::Put("history/next".into(),"ok".into())]).unwrap();
        let new=db.load().unwrap();
        assert_eq!(new.sequence,129);
        assert_eq!(new.data["history/next"],"ok");
        assert_eq!(new.digest.finalize().as_slice(),Sha256::digest(fs::read(&path).unwrap()).as_slice());
        println!("STREAM_REPLAY_8MIB_128_FRAMES_EXACT_DIGEST_BOUNDED_READ_PASS");
        drop(db);
        fs::remove_dir_all(base).unwrap();
    }
    #[test]
    fn native_roundtrip_detects_corruption_and_markers() {
        let base = std::env::temp_dir().join(format!("un0native-{:016x}", rand::random::<u64>()));
        fs::create_dir(&base).unwrap();
        let path = base.join("fresh.d0s");
        let key = [7u8; 32];
        Database::init(&path, &key).unwrap();
        let db = Database::from_secret(path.clone(), &key).unwrap();
        db.transact(vec![Change::Put("items/record/1".into(), "hello".into())])
            .unwrap();
        assert_eq!(
            db.snapshot().unwrap().get("items/record/1").unwrap(),
            "hello"
        );
        db.transact(vec![Change::Put("items/record/1".into(), "updated".into())])
            .unwrap();
        assert_eq!(
            db.snapshot().unwrap().get("items/record/1").unwrap(),
            "updated"
        );
        let mut bytes = fs::read(&path).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        fs::write(&path, bytes).unwrap();
        assert!(db.snapshot().is_err());
        drop(db);
        fs::remove_dir_all(base).unwrap();
    }
}
