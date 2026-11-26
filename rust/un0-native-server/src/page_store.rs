//! Isolated D0S page-store prototype. No runtime/CLI or Witness integration.
//! The caller MUST supply an independently authenticated manifest pin.
//! Immutable objects are staged, never made current by this module.
use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::AeadInPlace};
use hkdf::Hkdf;
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};
#[cfg(unix)]
use std::fs::File;
use zeroize::Zeroizing;

const PAGE_MAGIC: &[u8; 8] = b"D0SPG001";
const MANIFEST_FORMAT: &str = "D0S_PAGE_MANIFEST_V1";
const PAGE_LIMIT: usize = 256 * 1024;
const MANIFEST_LIMIT: usize = 64 * 1024;
const HEADER: usize = 45; // magic, store ID, generation, bucket, nonce
type Result<T> = std::result::Result<T, String>;
type Rows = BTreeMap<String, String>;

fn hash(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn valid_hash(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
fn bucket(key: &str) -> u8 {
    Sha256::digest(key.as_bytes())[0]
}
fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 256
        && key
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"/_-. ".contains(&c))
}
fn valid_value(value: &str) -> bool {
    value.len() <= 65536
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PageRef {
    digest: String,
    generation: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: String,
    store: String,
    generation: u64,
    previous: Option<String>,
    pages: BTreeMap<u8, PageRef>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Pin {
    pub generation: u64,
    pub digest: String,
}
pub(crate) enum Mutation {
    Put(String, String),
    Delete(String),
}

pub(crate) struct PageStore {
    root: PathBuf,
    store: [u8; 16],
    key: Zeroizing<[u8; 32]>,
    objects_read: std::sync::atomic::AtomicUsize,
    bytes_read: std::sync::atomic::AtomicUsize,
}
impl PageStore {
    /// Root is a dedicated, trusted directory. No untrusted path components.
    pub(crate) fn open(root: &Path, store: [u8; 16], master: &[u8; 32]) -> Result<Self> {
        let meta = fs::symlink_metadata(root).map_err(|_| "page directory missing")?;
        if !root.is_absolute() || !meta.is_dir() || meta.file_type().is_symlink() {
            return Err("invalid page directory".into());
        }
        let mut key = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(Some(&store), master)
            .expand(b"D0S/pages/v1/aes256gcm", &mut *key)
            .map_err(|_| "page key derivation")?;
        Ok(Self {
            root: root.to_path_buf(),
            store,
            key,
            objects_read: std::sync::atomic::AtomicUsize::new(0),
            bytes_read: std::sync::atomic::AtomicUsize::new(0),
        })
    }
    fn object(&self, digest: &str) -> Result<PathBuf> {
        if !valid_hash(digest) {
            return Err("invalid object hash".into());
        }
        Ok(self.root.join(digest))
    }
    fn read_object(&self, digest: &str, limit: usize) -> Result<Vec<u8>> {
        let path = self.object(digest)?;
        let meta = fs::symlink_metadata(&path).map_err(|_| "object missing")?;
        if !meta.is_file()
            || meta.file_type().is_symlink()
            || meta.len() == 0
            || meta.len() > limit as u64
        {
            return Err("invalid object metadata".into());
        }
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = options.open(path).map_err(|_| "object open failed")?;
        let opened = file.metadata().map_err(|_| "object metadata failed")?;
        if !opened.is_file() || opened.len() != meta.len() {
            return Err("object changed".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if opened.dev() != meta.dev() || opened.ino() != meta.ino() {
                return Err("object replaced".into());
            }
        }
        let mut bytes = Vec::new();
        file.take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| "object read failed")?;
        if bytes.len() != meta.len() as usize || hash(&bytes) != digest {
            return Err("object digest mismatch".into());
        }
        self.objects_read
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.bytes_read
            .fetch_add(bytes.len(), std::sync::atomic::Ordering::Relaxed);
        Ok(bytes)
    }
    fn sync_directory(&self) -> Result<()> {
        #[cfg(unix)]
        File::open(&self.root)
            .and_then(|f| f.sync_all())
            .map_err(|_| "object directory sync failed")?;
        // Windows directory durability is not established by this prototype.
        Ok(())
    }
    fn stage_object(&self, bytes: &[u8], limit: usize) -> Result<String> {
        if bytes.is_empty() || bytes.len() > limit {
            return Err("object size quota".into());
        }
        let digest = hash(bytes);
        let path = self.object(&digest)?;
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        match opts.open(path) {
            Ok(mut f) => {
                f.write_all(bytes)
                    .and_then(|_| f.sync_all())
                    .map_err(|_| "object staging failed")?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if self.read_object(&digest, limit)? != bytes {
                    return Err("object collision".into());
                }
                // Existing immutable object might have been staged by another writer.
                // Verify it and flush before returning a candidate pin.
                let f = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(self.object(&digest)?)
                    .map_err(|_| "existing object open failed")?;
                f.sync_all().map_err(|_| "existing object sync failed")?;
            }
            Err(_) => return Err("object create failed".into()),
        }
        self.sync_directory()?;
        Ok(digest)
    }
    fn stage_manifest(&self, m: &Manifest) -> Result<Pin> {
        let bytes = serde_json::to_vec(m).map_err(|_| "manifest encode")?;
        Ok(Pin {
            generation: m.generation,
            digest: self.stage_object(&bytes, MANIFEST_LIMIT)?,
        })
    }
    fn manifest(&self, pin: &Pin) -> Result<Manifest> {
        let bytes = self.read_object(&pin.digest, MANIFEST_LIMIT)?;
        let m: Manifest = serde_json::from_slice(&bytes).map_err(|_| "manifest decode")?;
        if serde_json::to_vec(&m).map_err(|_| "manifest encode")? != bytes
            || m.format != MANIFEST_FORMAT
            || m.store != hex::encode(self.store)
            || m.generation != pin.generation
            || (m.generation == 0 && (m.previous.is_some() || !m.pages.is_empty()))
            || (m.generation > 0 && !m.previous.as_deref().is_some_and(valid_hash))
            || m.pages
                .values()
                .any(|p| p.generation == 0 || p.generation > m.generation || !valid_hash(&p.digest))
        {
            return Err("invalid manifest".into());
        }
        Ok(m)
    }
    pub(crate) fn genesis(&self) -> Result<Pin> {
        self.stage_manifest(&Manifest {
            format: MANIFEST_FORMAT.into(),
            store: hex::encode(self.store),
            generation: 0,
            previous: None,
            pages: BTreeMap::new(),
        })
    }
    fn read_page(&self, b: u8, r: &PageRef) -> Result<Rows> {
        let bytes = self.read_object(&r.digest, PAGE_LIMIT + HEADER + 16)?;
        if bytes.len() <= HEADER + 16
            || &bytes[..8] != PAGE_MAGIC
            || bytes[8..24] != self.store
            || bytes[24..32] != r.generation.to_le_bytes()
            || bytes[32] != b
        {
            return Err("page identity mismatch".into());
        }
        let mut plain = Zeroizing::new(bytes[HEADER..bytes.len() - 16].to_vec());
        let cipher = Aes256Gcm::new_from_slice(&*self.key).map_err(|_| "page key")?;
        cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&bytes[33..45]),
                &bytes[..HEADER],
                &mut *plain,
                aes_gcm::Tag::from_slice(&bytes[bytes.len() - 16..]),
            )
            .map_err(|_| "page authentication failed")?;
        let rows: Rows = serde_json::from_slice(&plain).map_err(|_| "page decode")?;
        let canonical = Zeroizing::new(serde_json::to_vec(&rows).map_err(|_| "page encode")?);
        if canonical.as_slice() != plain.as_slice()
            || rows.is_empty()
            || rows
                .iter()
                .any(|(k, v)| !valid_key(k) || !valid_value(v) || bucket(k) != b)
        {
            return Err("invalid page content".into());
        }
        Ok(rows)
    }
    fn stage_page(&self, b: u8, generation: u64, rows: &Rows) -> Result<PageRef> {
        if rows.is_empty()
            || rows
                .iter()
                .any(|(k, v)| !valid_key(k) || !valid_value(v) || bucket(k) != b)
        {
            return Err("invalid page data".into());
        }
        let mut payload = Zeroizing::new(serde_json::to_vec(rows).map_err(|_| "page encode")?);
        if payload.len() > PAGE_LIMIT {
            return Err("page payload quota".into());
        }
        let mut header = Vec::with_capacity(HEADER);
        header.extend_from_slice(PAGE_MAGIC);
        header.extend_from_slice(&self.store);
        header.extend_from_slice(&generation.to_le_bytes());
        header.push(b);
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        header.extend_from_slice(&nonce);
        let cipher = Aes256Gcm::new_from_slice(&*self.key).map_err(|_| "page key")?;
        let tag = cipher
            .encrypt_in_place_detached(Nonce::from_slice(&nonce), &header, &mut *payload)
            .map_err(|_| "page encrypt")?;
        header.extend_from_slice(&payload);
        header.extend_from_slice(&tag);
        Ok(PageRef {
            digest: self.stage_object(&header, PAGE_LIMIT + HEADER + 16)?,
            generation,
        })
    }
    /// Read one page via the externally pinned manifest. Absent buckets require no page I/O.
    pub(crate) fn get(&self, pin: &Pin, key: &str) -> Result<Option<String>> {
        if !valid_key(key) {
            return Err("invalid key".into());
        }
        let m = self.manifest(pin)?;
        let b = bucket(key);
        match m.pages.get(&b) {
            Some(r) => Ok(self.read_page(b, r)?.remove(key)),
            None => Ok(None),
        }
    }
    /// Stage a candidate, not a commit. All touched buckets are independently
    /// authenticated and rewritten; untouched references are carried forward.
    /// Caller must authenticate current pin and perform external compare-and-swap.
    pub(crate) fn stage(&self, pin: &Pin, changes: Vec<Mutation>) -> Result<Pin> {
        if changes.is_empty() || changes.len() > 64 {
            return Err("mutation quota".into());
        }
        let mut m = self.manifest(pin)?;
        let generation = m.generation.checked_add(1).ok_or("generation overflow")?;
        let mut touched: BTreeMap<u8, Rows> = BTreeMap::new();
        let mut keys = BTreeSet::new();
        for change in changes {
            let key = match &change {
                Mutation::Put(k, _) | Mutation::Delete(k) => k,
            };
            if !valid_key(key) || !keys.insert(key.clone()) {
                return Err("invalid or duplicate mutation key".into());
            }
            let b = bucket(key);
            if !touched.contains_key(&b) {
                touched.insert(
                    b,
                    match m.pages.get(&b) {
                        Some(r) => self.read_page(b, r)?,
                        None => Rows::new(),
                    },
                );
            }
            let rows = touched.get_mut(&b).ok_or("missing touched page")?;
            match change {
                Mutation::Put(k, v) => {
                    if !valid_value(&v) {
                        return Err("value quota".into());
                    }
                    rows.insert(k, v);
                }
                Mutation::Delete(k) => {
                    if rows.remove(&k).is_none() {
                        return Err("missing delete key".into());
                    }
                }
            }
        }
        // Validate all sizes before staging; failures leave only unreachable immutable objects.
        for rows in touched.values() {
            if serde_json::to_vec(rows).map_err(|_| "page encode")?.len() > PAGE_LIMIT {
                return Err("page payload quota".into());
            }
        }
        for (b, rows) in touched {
            if rows.is_empty() {
                m.pages.remove(&b);
            } else {
                m.pages.insert(b, self.stage_page(b, generation, &rows)?);
            }
        }
        m.generation = generation;
        m.previous = Some(pin.digest.clone());
        self.stage_manifest(&m)
    }
    /// Full integrity scan for offline validation/backup; not required for point reads.
    pub(crate) fn verify_all(&self, pin: &Pin) -> Result<usize> {
        let m = self.manifest(pin)?;
        let mut count = 0;
        for (b, r) in &m.pages {
            count += self.read_page(*b, r)?.len();
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("un0-pages-{:016x}", rand::random::<u64>()));
            fs::create_dir(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn different(k: &str) -> String {
        (0..10000)
            .map(|i| format!("items/{i}"))
            .find(|x| bucket(x) != bucket(k))
            .unwrap()
    }
    #[test]
    fn immutable_page_point_reads_and_staged_generations() {
        let f = Fixture::new();
        let store = PageStore::open(&f.0, [1; 16], &[7; 32]).unwrap();
        let a = "items/a";
        let b = different(a);
        let p0 = store.genesis().unwrap();
        let p1 = store
            .stage(
                &p0,
                vec![
                    Mutation::Put(a.into(), "alpha secret".into()),
                    Mutation::Put(b.clone(), "beta".into()),
                ],
            )
            .unwrap();
        assert_eq!(store.get(&p0, a).unwrap(), None);
        assert_eq!(store.get(&p1, a).unwrap().as_deref(), Some("alpha secret"));
        assert_eq!(store.verify_all(&p1).unwrap(), 2);
        let m1 = store.manifest(&p1).unwrap();
        let p2 = store
            .stage(&p1, vec![Mutation::Put(a.into(), "new value".into())])
            .unwrap();
        let m2 = store.manifest(&p2).unwrap();
        assert_eq!(m2.previous, Some(p1.digest.clone()));
        assert_eq!(m1.pages[&bucket(&b)], m2.pages[&bucket(&b)]);
        assert_ne!(m1.pages[&bucket(a)], m2.pages[&bucket(a)]);
        assert_eq!(store.get(&p1, a).unwrap().as_deref(), Some("alpha secret"));
        assert_eq!(store.get(&p2, a).unwrap().as_deref(), Some("new value"));
        let raw = fs::read(store.object(&m1.pages[&bucket(a)].digest).unwrap()).unwrap();
        assert!(
            !raw.windows(b"alpha secret".len())
                .any(|w| w == b"alpha secret")
        );
        // Remove an unrelated page: point read succeeds, full scan fails.
        let unrelated = store.object(&m2.pages[&bucket(&b)].digest).unwrap();
        let saved = fs::read(&unrelated).unwrap();
        fs::remove_file(&unrelated).unwrap();
        assert_eq!(store.get(&p2, a).unwrap().as_deref(), Some("new value"));
        assert!(store.get(&p2, &b).is_err());
        assert!(store.verify_all(&p2).is_err());
        fs::write(&unrelated, saved).unwrap();
        let p3 = store
            .stage(
                &p2,
                vec![Mutation::Delete(a.into()), Mutation::Delete(b.clone())],
            )
            .unwrap();
        assert_eq!(store.verify_all(&p3).unwrap(), 0);
        drop(store);
        let reopened = PageStore::open(&f.0, [1; 16], &[7; 32]).unwrap();
        assert_eq!(reopened.get(&p2, &b).unwrap().as_deref(), Some("beta"));
        assert_eq!(reopened.verify_all(&p3).unwrap(), 0);
        println!("D0S_PAGE_COW_POINT_READ_REOPEN_PASS");
    }
    #[test]
    fn pinned_manifest_page_identity_and_tamper_fail_closed() {
        let f = Fixture::new();
        let s = PageStore::open(&f.0, [2; 16], &[8; 32]).unwrap();
        let a = "x/a";
        let b = different(a);
        let p0 = s.genesis().unwrap();
        let p1 = s
            .stage(
                &p0,
                vec![
                    Mutation::Put(a.into(), "a".into()),
                    Mutation::Put(b.clone(), "b".into()),
                ],
            )
            .unwrap();
        let m = s.manifest(&p1).unwrap();
        let ref_a = &m.pages[&bucket(a)];
        let path = s.object(&ref_a.digest).unwrap();
        let raw = fs::read(&path).unwrap();
        let mut bad = raw.clone();
        bad[HEADER] ^= 1;
        fs::write(&path, &bad).unwrap();
        assert!(s.get(&p1, a).is_err());
        fs::write(&path, &raw).unwrap();
        // Even a new hash referring to a wrong bucket cannot authenticate a substituted page.
        let mut altered = m.clone();
        altered
            .pages
            .insert(bucket(a), m.pages[&bucket(&b)].clone());
        let wrong = s.stage_manifest(&altered).unwrap();
        assert!(s.get(&wrong, a).is_err());
        let other = PageStore::open(&f.0, [3; 16], &[8; 32]).unwrap();
        assert!(other.get(&p1, a).is_err());
        let wrong_key = PageStore::open(&f.0, [2; 16], &[9; 32]).unwrap();
        assert!(wrong_key.get(&p1, a).is_err());
        assert!(
            s.get(
                &Pin {
                    generation: 1,
                    digest: p0.digest.clone()
                },
                a
            )
            .is_err()
        );
        assert!(
            s.get(
                &Pin {
                    generation: 1,
                    digest: "../evil".into()
                },
                a
            )
            .is_err()
        );
        let manifest_path = s.object(&p1.digest).unwrap();
        let bytes = fs::read(&manifest_path).unwrap();
        let mut corrupt = bytes.clone();
        corrupt[0] ^= 1;
        fs::write(&manifest_path, corrupt).unwrap();
        assert!(s.get(&p1, a).is_err());
        fs::write(&manifest_path, bytes).unwrap();
        assert_eq!(s.verify_all(&p1).unwrap(), 2);
        // A historical pin is still valid if explicitly supplied: caller must enforce freshness.
        assert_eq!(s.verify_all(&p0).unwrap(), 0);
        println!("D0S_PAGE_PIN_IDENTITY_TAMPER_PASS");
    }
    #[test]
    fn page_store_1024_records_bounded_point_io() {
        use std::sync::atomic::Ordering::Relaxed;
        let f = Fixture::new();
        let s = PageStore::open(&f.0, [5; 16], &[10; 32]).unwrap();
        let mut pin = s.genesis().unwrap();
        for batch in 0..16 {
            let changes = (batch * 64..(batch + 1) * 64)
                .map(|i| {
                    Mutation::Put(
                        format!("inventory/{i:05}"),
                        format!("{i:05}:{}", "v".repeat(250)),
                    )
                })
                .collect();
            pin = s.stage(&pin, changes).unwrap();
        }
        drop(s);
        let s = PageStore::open(&f.0, [5; 16], &[10; 32]).unwrap();
        let wanted = "inventory/00512";
        assert_eq!(
            s.get(&pin, wanted).unwrap().unwrap(),
            format!("00512:{}", "v".repeat(250))
        );
        let point_objects = s.objects_read.swap(0, Relaxed);
        let point_bytes = s.bytes_read.swap(0, Relaxed);
        assert_eq!(point_objects, 2);
        assert_eq!(s.verify_all(&pin).unwrap(), 1024);
        let full_objects = s.objects_read.swap(0, Relaxed);
        let full_bytes = s.bytes_read.swap(0, Relaxed);
        assert!(point_bytes < full_bytes / 4);
        let old = s.manifest(&pin).unwrap();
        let next = s
            .stage(&pin, vec![Mutation::Put(wanted.into(), "updated".into())])
            .unwrap();
        let new = s.manifest(&next).unwrap();
        assert_eq!(old.pages.len(), new.pages.len());
        assert_eq!(
            old.pages
                .iter()
                .filter(|(b, r)| new.pages.get(b) != Some(*r))
                .count(),
            1
        );
        assert_eq!(s.verify_all(&next).unwrap(), 1024);
        assert_eq!(s.get(&next, wanted).unwrap().as_deref(), Some("updated"));
        println!(
            "D0S_PAGE_1024_IO records=1024 point_objects={point_objects} point_bytes={point_bytes} full_objects={full_objects} full_bytes={full_bytes} changed_pages=1"
        );
    }
    #[test]
    fn staged_failure_and_page_quota_preserve_previous_pin() {
        let f = Fixture::new();
        let s = PageStore::open(&f.0, [4; 16], &[9; 32]).unwrap();
        let p0 = s.genesis().unwrap();
        let p1 = s
            .stage(&p0, vec![Mutation::Put("items/a".into(), "old".into())])
            .unwrap();
        assert!(
            s.stage(
                &p1,
                vec![
                    Mutation::Put("items/a".into(), "new".into()),
                    Mutation::Delete("missing".into())
                ]
            )
            .is_err()
        );
        assert!(
            s.stage(
                &p1,
                vec![
                    Mutation::Put("items/a".into(), "new".into()),
                    Mutation::Delete("items/a".into())
                ]
            )
            .is_err()
        );
        let b = bucket("items/a");
        let many = (0..100000)
            .map(|i| format!("large/{i}"))
            .filter(|k| bucket(k) == b)
            .take(5)
            .map(|k| Mutation::Put(k, "x".repeat(65536)))
            .collect();
        assert!(s.stage(&p1, many).is_err());
        assert_eq!(s.get(&p1, "items/a").unwrap().as_deref(), Some("old"));
        assert_eq!(s.verify_all(&p1).unwrap(), 1);
        // Simulate losing a staged manifest before an external commit.
        let candidate = s
            .stage(
                &p1,
                vec![Mutation::Put("items/a".into(), "candidate".into())],
            )
            .unwrap();
        fs::remove_file(s.object(&candidate.digest).unwrap()).unwrap();
        assert!(s.get(&candidate, "items/a").is_err());
        assert_eq!(s.get(&p1, "items/a").unwrap().as_deref(), Some("old"));
        println!("D0S_PAGE_STAGING_FAILURE_QUOTA_PASS");
    }
}

// Test-only integration: the signed Witness head is the sole current pointer.
// Dedicated pg1 stream, never reuse a legacy database stream.
use crate::witness::{Binding, Client, Head, State};

#[path = "page_btree.rs"]
mod page_btree;
#[cfg(test)]
#[path = "page_ordered.rs"]
mod page_ordered;
#[cfg(test)]
#[path = "page_tree.rs"]
mod page_tree;
trait WitnessStore {
    fn id(&self) -> [u8; 16];
    fn prefix(&self) -> &str;
    fn genesis(&self) -> Result<Pin>;
    fn previous(&self, p: &Pin) -> Result<Option<String>>;
    fn stage(&self, p: &Pin, c: Vec<Mutation>) -> Result<Pin>;
    fn get(&self, p: &Pin, k: &str) -> Result<Option<String>>;
    fn verify_all(&self, p: &Pin) -> Result<usize>;
    fn verify_shadow(&self, _before: &Pin, _after: &Pin, _phase: &str) -> Result<()> {
        Err("shadow verification unsupported".into())
    }
}
impl WitnessStore for PageStore {
    fn id(&self) -> [u8; 16] {
        self.store
    }
    fn prefix(&self) -> &str {
        "pg1-"
    }
    fn genesis(&self) -> Result<Pin> {
        PageStore::genesis(self)
    }
    fn previous(&self, p: &Pin) -> Result<Option<String>> {
        Ok(self.manifest(p)?.previous)
    }
    fn stage(&self, p: &Pin, c: Vec<Mutation>) -> Result<Pin> {
        PageStore::stage(self, p, c)
    }
    fn get(&self, p: &Pin, k: &str) -> Result<Option<String>> {
        PageStore::get(self, p, k)
    }
    fn verify_all(&self, p: &Pin) -> Result<usize> {
        PageStore::verify_all(self, p)
    }
}
fn stream_name(prefix: &str, id: &[u8; 16]) -> String {
    format!(
        "{prefix}{}",
        data_encoding::BASE32_NOPAD.encode(id).to_ascii_lowercase()
    )
}
struct WitnessedPages<S: WitnessStore> {
    store: S,
    witness: Client,
}
impl<S: WitnessStore> WitnessedPages<S> {
    fn open(store: S, binding: Binding) -> Result<Self> {
        if binding.stream != stream_name(store.prefix(), &store.id())
            || binding.receipt_public_key.is_none()
        {
            return Err("page stream or signed receipt binding invalid".into());
        }
        Ok(Self {
            store,
            witness: Client::new(binding)?,
        })
    }
    fn state(pin: &Pin) -> State {
        State::new(pin.generation, pin.digest.clone())
    }
    fn pin(state: &State) -> Result<Pin> {
        let generation = state
            .sequence
            .parse::<u64>()
            .map_err(|_| "invalid page generation")?;
        if generation.to_string() != state.sequence || !valid_hash(&state.sha256) {
            return Err("invalid page head".into());
        }
        Ok(Pin {
            generation,
            digest: state.sha256.clone(),
        })
    }
    pub(crate) fn enroll(&self) -> Result<Pin> {
        let p = self.store.genesis()?;
        self.witness.enroll(Self::state(&p))?;
        self.current()
    }
    pub(crate) fn current(&self) -> Result<Pin> {
        let head = self.witness.head()?.ok_or("page witness not enrolled")?;
        if head.pending.is_some() {
            return Err("page transaction pending".into());
        }
        let p = Self::pin(&head.state)?;
        self.store.previous(&p)?;
        Ok(p)
    }
    pub(crate) fn get(&self, key: &str) -> Result<Option<String>> {
        let p = self.current()?;
        let value = self.store.get(&p, key)?;
        // Reject a read if the current head changed while obtaining the page.
        self.witness.verify(&Self::state(&p))?;
        Ok(value)
    }
    fn prepare(&self, expected: &Pin, changes: Vec<Mutation>) -> Result<Head> {
        self.prepare_mode(expected,changes,false)
    }
    fn prepare_mode(&self, expected: &Pin, changes: Vec<Mutation>, shadow:bool) -> Result<Head> {
        if self.current()? != *expected {
            return Err("stale page root".into());
        }
        let candidate = self.store.stage(expected, changes)?;
        // Conservative prototype: verify all referenced objects, even those
        // carried forward unchanged, before recording the durable prepare.
        if shadow {self.store.verify_shadow(expected,&candidate,"prepare")?;}
        let started=std::time::Instant::now();
        self.store.verify_all(&candidate)?;
        if shadow {println!("D0S_SHADOW_FULL phase=prepare generation={} us={}",candidate.generation,started.elapsed().as_micros());}
        self.witness
            .prepare(Self::state(expected), Self::state(&candidate))
    }
    pub(crate) fn transact(&self, expected: &Pin, changes: Vec<Mutation>) -> Result<Pin> {
        let pending = self.prepare(expected, changes)?;
        // Same lineage, complete candidate validation and exact-head CAS as
        // recovery; a missing page after prepare leaves an unresolved pending.
        self.resolve(&pending, true)
    }
    /// Operator selects commit or abort, bound to exact signed pending head.
    /// A missing/corrupt candidate cannot be committed; abort requires old root.
    pub(crate) fn resolve(&self, expected: &Head, commit: bool) -> Result<Pin> {
        self.resolve_mode(expected,commit,false)
    }
    fn resolve_mode(&self, expected: &Head, commit: bool, shadow:bool) -> Result<Pin> {
        let head = self.witness.head()?.ok_or("missing page head")?;
        if &head != expected {
            return Err("stale pending head".into());
        }
        let pending = head.pending.as_ref().ok_or("no page prepare")?;
        let before = Self::pin(&pending.before)?;
        let after = Self::pin(&pending.after)?;
        let chosen = if commit {
            let previous = self.store.previous(&after)?;
            if after.generation
                != before
                    .generation
                    .checked_add(1)
                    .ok_or("generation overflow")?
                || previous.as_deref() != Some(before.digest.as_str())
            {
                return Err("invalid candidate lineage".into());
            }
            if shadow {self.store.verify_shadow(&before,&after,"commit")?;}
            let started=std::time::Instant::now();
            self.store.verify_all(&after)?;
            if shadow {println!("D0S_SHADOW_FULL phase=commit generation={} us={}",after.generation,started.elapsed().as_micros());}
            after
        } else {
            self.store.verify_all(&before)?;
            before
        };
        self.witness.resolve_page_pending(&head, commit)?;
        self.witness.verify(&Self::state(&chosen))?;
        Ok(chosen)
    }
}

#[cfg(test)]
mod witnessed_tests {
    use super::*;
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        thread,
        time::{Duration, Instant},
    };
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let p = std::env::temp_dir()
                .join(format!("un0-page-witness-{:016x}", rand::random::<u64>()));
            fs::create_dir(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    struct Daemon {
        stop: Arc<AtomicBool>,
        job: Option<thread::JoinHandle<Result<()>>>,
    }
    impl Daemon {
        fn start(path: PathBuf, port: u16) -> Self {
            let stop = Arc::new(AtomicBool::new(false));
            let flag = stop.clone();
            let job = thread::spawn(move || {
                crate::witness::daemon_until(&path, || flag.load(Ordering::Relaxed))
            });
            let d = Self {
                stop,
                job: Some(job),
            };
            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline {
                if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                    return d;
                }
                if d.job.as_ref().unwrap().is_finished() {
                    break;
                }
                thread::sleep(Duration::from_millis(30));
            }
            panic!("isolated witness startup failed");
        }
        fn stop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(j) = self.job.take() {
                j.join().unwrap().unwrap();
            }
        }
    }
    impl Drop for Daemon {
        fn drop(&mut self) {
            self.stop();
        }
    }

    #[test]
    fn tenant_atomic_catalog_signed_isolated(){
        let f=Fixture::new();
        let ledger=f.0.join("ledger");let root=f.0.join("tenant");
        fs::create_dir(&ledger).unwrap();fs::create_dir(&root).unwrap();
        let stream=stream_name("pg4-",&[188;16]);
        let signer=f.0.join("signer.key");let receipt=f.0.join("receipt.key");
        let public=crate::witness::keygen(&signer).unwrap();
        let receipt_public=crate::witness::keygen(&receipt).unwrap();
        let token=f.0.join("token");
        let mut opts=OpenOptions::new();opts.write(true).create_new(true);
        #[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;opts.mode(0o600);}
        let mut random=[0u8;32];OsRng.fill_bytes(&mut random);
        opts.open(&token).unwrap().write_all(hex::encode(random).as_bytes()).unwrap();
        let port=std::net::TcpListener::bind(("127.0.0.1",0)).unwrap().local_addr().unwrap().port();
        let config=f.0.join("witness.json");
        fs::write(&config,serde_json::to_vec(&serde_json::json!({"port":port,"directory":ledger,"receipt_key":receipt,"token_file":token,"max_bytes":65536,"streams":{(stream.clone()):public}})).unwrap()).unwrap();
        let binding=Binding{mode:"standard".into(),stream,endpoint:format!("http://127.0.0.1:{port}"),signer_key:signer,token_file:token,receipt_public_key:Some(receipt_public),tls_ca_file:None};
        let _daemon=Daemon::start(config,port);
        page_btree::tenant_tx_probe(&root,binding).unwrap();
    }


    #[cfg(feature="d0s-v4-lab")]
    #[test]
    fn legacy_source_freeze_signed_isolated(){
        let f=Fixture::new();
        let ledger=f.0.join("ledger");let root=f.0.join("tenant");
        fs::create_dir(&ledger).unwrap();fs::create_dir(&root).unwrap();
        let stream=stream_name("pg4-",&[188;16]);
        let signer=f.0.join("signer.key");let receipt=f.0.join("receipt.key");
        let public=crate::witness::keygen(&signer).unwrap();
        let receipt_public=crate::witness::keygen(&receipt).unwrap();
        let token=f.0.join("token");
        let mut opts=OpenOptions::new();opts.write(true).create_new(true);
        #[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;opts.mode(0o600);}
        let mut random=[0u8;32];OsRng.fill_bytes(&mut random);
        opts.open(&token).unwrap().write_all(hex::encode(random).as_bytes()).unwrap();
        let port=std::net::TcpListener::bind(("127.0.0.1",0)).unwrap().local_addr().unwrap().port();
        let config=f.0.join("witness.json");
        fs::write(&config,serde_json::to_vec(&serde_json::json!({"port":port,"directory":ledger,"receipt_key":receipt,"token_file":token,"max_bytes":65536,"streams":{(stream.clone()):public}})).unwrap()).unwrap();
        let binding=Binding{mode:"standard".into(),stream,endpoint:format!("http://127.0.0.1:{port}"),signer_key:signer,token_file:token,receipt_public_key:Some(receipt_public),tls_ca_file:None};
        let _daemon=Daemon::start(config,port);
        crate::dos::signed_legacy_freeze_probe(&root,binding).unwrap();
    }


    #[cfg(feature="d0s-v4-lab")]
    #[test]
    fn legacy_import_set_signed_isolated(){
        let f=Fixture::new();
        let ledger=f.0.join("ledger");let root=f.0.join("tenant");
        fs::create_dir(&ledger).unwrap();fs::create_dir(&root).unwrap();
        let receipt=f.0.join("receipt.key");let receipt_public=crate::witness::keygen(&receipt).unwrap();
        let token=f.0.join("token");
        let mut opts=OpenOptions::new();opts.write(true).create_new(true);
        #[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;opts.mode(0o600);}
        let mut random=[0u8;32];OsRng.fill_bytes(&mut random);
        opts.open(&token).unwrap().write_all(hex::encode(random).as_bytes()).unwrap();
        let port=std::net::TcpListener::bind(("127.0.0.1",0)).unwrap().local_addr().unwrap().port();
        let mut streams=BTreeMap::new();
        let mut bindings=vec![];
        for id in [188u8,186,187,185]{
            let stream=stream_name(if id==185{"db-"}else{"pg4-"},&[id;16]);
            let signer=f.0.join(format!("signer-{id}.key"));
            streams.insert(stream.clone(),crate::witness::keygen(&signer).unwrap());
            bindings.push(Binding{mode:"standard".into(),stream,endpoint:format!("http://127.0.0.1:{port}"),signer_key:signer,token_file:token.clone(),receipt_public_key:Some(receipt_public.clone()),tls_ca_file:None});
        }
        let config=f.0.join("witness.json");
        fs::write(&config,serde_json::to_vec(&serde_json::json!({"port":port,"directory":ledger,"receipt_key":receipt,"token_file":token,"max_bytes":65536,"streams":streams})).unwrap()).unwrap();
        let _daemon=Daemon::start(config,port);
        page_btree::signed_import_set_probe(&root,bindings[0].clone(),bindings[1].clone(),bindings[2].clone(),bindings[3].clone()).unwrap();
    }


    #[cfg(feature="d0s-v4-lab")]
    #[test]
    fn reverse_archive_signed_isolated(){
        let f=Fixture::new();
        let ledger=f.0.join("ledger");let root=f.0.join("tenant");
        fs::create_dir(&ledger).unwrap();fs::create_dir(&root).unwrap();
        let stream=stream_name("pg4-",&[188;16]);
        let signer=f.0.join("signer.key");let receipt=f.0.join("receipt.key");
        let public=crate::witness::keygen(&signer).unwrap();
        let receipt_public=crate::witness::keygen(&receipt).unwrap();
        let token=f.0.join("token");
        let mut opts=OpenOptions::new();opts.write(true).create_new(true);
        #[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;opts.mode(0o600);}
        let mut random=[0u8;32];OsRng.fill_bytes(&mut random);
        opts.open(&token).unwrap().write_all(hex::encode(random).as_bytes()).unwrap();
        let port=std::net::TcpListener::bind(("127.0.0.1",0)).unwrap().local_addr().unwrap().port();
        let config=f.0.join("witness.json");
        fs::write(&config,serde_json::to_vec(&serde_json::json!({"port":port,"directory":ledger,"receipt_key":receipt,"token_file":token,"max_bytes":65536,"streams":{(stream.clone()):public}})).unwrap()).unwrap();
        let binding=Binding{mode:"standard".into(),stream,endpoint:format!("http://127.0.0.1:{port}"),signer_key:signer,token_file:token,receipt_public_key:Some(receipt_public),tls_ca_file:None};
        let _daemon=Daemon::start(config,port);
        page_btree::reverse_archive_probe(&root,binding).unwrap();
    }


    #[cfg(feature="d0s-v4-lab")]
    #[test]
    fn catalog_fresh_install_signed_isolated(){
        let f=Fixture::new();
        let root=f.0.join("instance");crate::registry::Root::create(&root).unwrap();
        let registry=crate::registry::Root::open(&root).unwrap();registry.create_tenant("lab").unwrap();
        let tenant=registry.tenant("lab").unwrap();
        let lab=tenant.base.join("d0s-v4-lab");
        for d in [&lab,&lab.join("authority"),&lab.join("table-inventory"),&lab.join("table-inventory/data")]{crate::instance_backup::private_dir(d).unwrap();}
        let aid=[201u8;16];let sid=[202u8;16];
        let stream=stream_name("pg4-",&aid);
        let signer=lab.join("signer.key");let receipt=f.0.join("receipt.key");
        let public=crate::witness::keygen(&signer).unwrap();let receipt_public=crate::witness::keygen(&receipt).unwrap();
        let token=lab.join("token");
        let write=|p:&Path,v:&[u8]|{let mut o=OpenOptions::new();o.create_new(true).write(true);#[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;o.mode(0o600);}o.open(p).unwrap().write_all(v).unwrap();};
        let mut random=[0u8;32];OsRng.fill_bytes(&mut random);write(&token,hex::encode(random).as_bytes());
        write(&lab.join("authority.key"),&[203;32]);write(&lab.join("table-inventory/data.key"),&[204;32]);
        let ledger=f.0.join("ledger");fs::create_dir(&ledger).unwrap();
        let port=std::net::TcpListener::bind(("127.0.0.1",0)).unwrap().local_addr().unwrap().port();
        let config=f.0.join("witness.json");
        fs::write(&config,serde_json::to_vec(&serde_json::json!({"port":port,"directory":ledger,"receipt_key":receipt,"token_file":token,"max_bytes":65536,"streams":{(stream.clone()):public}})).unwrap()).unwrap();
        let source=r#"table inventory = recordset("quantity:int") {
  page "Inventory"
  route "/inventory"
  permit "read" "viewer"
  permit "write" "editor"
  permit "delete" "owner"
}"#;
        fs::write(lab.join("app.un0"),source).unwrap();
        fs::write(lab.join("catalog.json"),serde_json::to_vec(&serde_json::json!({"tenant":"lab","authority_store":hex::encode(aid),"witness":{"mode":"standard","stream":stream,"endpoint":format!("http://127.0.0.1:{port}"),"signer_key":signer,"token_file":token,"receipt_public_key":receipt_public,"tls_ca_file":null},"tables":{"inventory":{"store":hex::encode(sid),"indexes":["quantity"]}}})).unwrap()).unwrap();
        let _daemon=Daemon::start(config,port);
        assert!(tenant.require_legacy_backend().is_err());
        assert!(TenantRuntime::open_lab(&tenant.base,"lab").is_err());
        let (raw,runtime)=TenantRuntime::initialize_lab(&tenant.base,"lab").unwrap();
        assert_eq!(raw,source);assert!(runtime.current_ticket().unwrap().starts_with("1:"));
        assert!(TenantRuntime::initialize_lab(&tenant.base,"lab").is_err());
        drop(runtime);
        let (raw,runtime)=TenantRuntime::open_lab(&tenant.base,"lab").unwrap();
        let apps=crate::app::Applications::new_tenant_catalog(raw,tenant.data,runtime).unwrap();
        let app=apps.route("/inventory").unwrap();
        assert!(apps.read_view(app,"alice","viewer","").unwrap().0.is_empty());
        let ticket=format!("{}:{}",apps.catalog_ticket().unwrap().unwrap(),"c".repeat(64));
        assert_eq!(apps.change_ticket(app,"alice","owner","create",0,0,vec![un0_core::Value::Int(5)],Some(&ticket)).unwrap(),1);
        let rows=apps.read_view(app,"alice","viewer","").unwrap().0;
        assert_eq!(rows[0].id,1);assert_eq!(rows[0].values,vec![un0_core::Value::Int(5)]);
        println!("D0S_FRESH_CATALOG_INSTALL_SINGLE_TABLE_PASS");
    }
    #[cfg(feature="d0s-v4-lab")]
    #[test]
    fn tenant_transfer_signed_isolated(){
        let f=Fixture::new();
        let ledger=f.0.join("ledger");let root=f.0.join("transfer");
        fs::create_dir(&ledger).unwrap();fs::create_dir(&root).unwrap();
        let receipt=f.0.join("receipt.key");
        let receipt_public=crate::witness::keygen(&receipt).unwrap();
        let token=f.0.join("token");
        let mut opts=OpenOptions::new();opts.write(true).create_new(true);
        #[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;opts.mode(0o600);}
        let mut random=[0u8;32];OsRng.fill_bytes(&mut random);
        opts.open(&token).unwrap().write_all(hex::encode(random).as_bytes()).unwrap();
        let port=std::net::TcpListener::bind(("127.0.0.1",0)).unwrap().local_addr().unwrap().port();
        let mut streams=BTreeMap::new();let mut bindings=vec![];
        for sid in [169u8,171,172,174,175]{
            let stream=stream_name("pg4-",&[sid;16]);
            let signer=f.0.join(format!("transfer-{sid}.key"));
            streams.insert(stream.clone(),crate::witness::keygen(&signer).unwrap());
            bindings.push(Binding{mode:"standard".into(),stream,endpoint:format!("http://127.0.0.1:{port}"),signer_key:signer,token_file:token.clone(),receipt_public_key:Some(receipt_public.clone()),tls_ca_file:None});
        }
        let config=f.0.join("witness.json");
        fs::write(&config,serde_json::to_vec(&serde_json::json!({"port":port,"directory":ledger,"receipt_key":receipt,"token_file":token,"max_bytes":65536,"streams":streams})).unwrap()).unwrap();
        let _daemon=Daemon::start(config,port);
        page_btree::multi_runtime_probe(&root,bindings).unwrap();
    }
    #[test]
    fn witnessed_page_root_cas_recovery_outage_and_restart() {
        let f = Fixture::new();
        let pages = f.0.join("pages");
        let ledger = f.0.join("ledger");
        fs::create_dir(&pages).unwrap();
        fs::create_dir(&ledger).unwrap();
        let id = [51; 16];
        let stream = stream_name("pg1-", &id);
        let tree_stream = stream_name("pg2-", &id);
        let tree_signer = f.0.join("tree-signer.key");
        let tree_public = crate::witness::keygen(&tree_signer).unwrap();
        let ordered_stream = stream_name("pg3-", &id);
        let ordered_signer = f.0.join("ordered-signer.key");
        let ordered_public = crate::witness::keygen(&ordered_signer).unwrap();
        let btree_stream = stream_name("pg4-", &id);
        let btree_signer = f.0.join("btree-signer.key");
        let btree_public = crate::witness::keygen(&btree_signer).unwrap();
        let indexed_id = [52; 16];
        let indexed_stream = stream_name("pg4-", &indexed_id);
        let indexed_signer = f.0.join("indexed-signer.key");
        let indexed_public = crate::witness::keygen(&indexed_signer).unwrap();
        let migration_id=[54;16];
        let migration_stream=stream_name("pg4-",&migration_id);
        let migration_signer=f.0.join("migration-signer.key");
        let migration_public=crate::witness::keygen(&migration_signer).unwrap();
        let evolution_id=[55;16];
        let evolution_stream=stream_name("pg4-",&evolution_id);
        let evolution_signer=f.0.join("evolution-signer.key");
        let evolution_public=crate::witness::keygen(&evolution_signer).unwrap();
        let rollback_stream=stream_name("pg4-",&[56;16]);
        let rollback_signer=f.0.join("rollback-signer.key");
        let rollback_public=crate::witness::keygen(&rollback_signer).unwrap();
        let live_stream=stream_name("pg4-",&[57;16]);
        let live_signer=f.0.join("live-signer.key");
        let live_public=crate::witness::keygen(&live_signer).unwrap();
        let history_source_stream=stream_name("pg4-",&[75;16]);
        let history_source_signer=f.0.join("history-source-signer.key");
        let history_source_public=crate::witness::keygen(&history_source_signer).unwrap();
        let history_cutover_stream=stream_name("pg4-",&[58;16]);
        let history_cutover_signer=f.0.join("history-cutover-signer.key");
        let history_cutover_public=crate::witness::keygen(&history_cutover_signer).unwrap();
        let mut multi_keys=Vec::new();
        for sid in [169u8,171,172,174,175]{
            let stream=stream_name("pg4-",&[sid;16]);
            let signer=f.0.join(format!("multi-{sid}.key"));
            let public=crate::witness::keygen(&signer).unwrap();
            multi_keys.push((stream,signer,public));
        }
        let tenant_stream=stream_name("pg4-",&[188;16]);
        let tenant_signer=f.0.join("tenant-tx-signer.key");
        let tenant_public=crate::witness::keygen(&tenant_signer).unwrap();
        let adapter_id = [53; 16];
        let adapter_stream = stream_name("pg4-", &adapter_id);
        let adapter_signer = f.0.join("adapter-signer.key");
        let adapter_public = crate::witness::keygen(&adapter_signer).unwrap();
        let signer = f.0.join("signer.key");
        let receipt = f.0.join("receipt.key");
        let public = crate::witness::keygen(&signer).unwrap();
        let receipt_public = crate::witness::keygen(&receipt).unwrap();
        let token = f.0.join("token");
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        // Synthetic isolated fixture; never read or print existing credentials.
        let mut random = [0u8; 32];
        OsRng.fill_bytes(&mut random);
        opts.open(&token)
            .unwrap()
            .write_all(hex::encode(random).as_bytes())
            .unwrap();
        let port = std::net::TcpListener::bind(("127.0.0.1", 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let config = f.0.join("witness.json");
        fs::write(
            &config,
            serde_json::to_vec(&serde_json::json!({
                "port":port,"directory":ledger,"receipt_key":receipt,"token_file":token,
                "max_bytes":65536,"streams":{(stream.clone()):public,(tree_stream.clone()):tree_public,(ordered_stream.clone()):ordered_public,(btree_stream.clone()):btree_public,(indexed_stream.clone()):indexed_public,(adapter_stream.clone()):adapter_public,(migration_stream.clone()):migration_public,(evolution_stream.clone()):evolution_public,(rollback_stream.clone()):rollback_public,(live_stream.clone()):live_public,(history_source_stream.clone()):history_source_public,(history_cutover_stream.clone()):history_cutover_public,(multi_keys[0].0.clone()):multi_keys[0].2.clone(),(multi_keys[1].0.clone()):multi_keys[1].2.clone(),(multi_keys[2].0.clone()):multi_keys[2].2.clone(),(multi_keys[3].0.clone()):multi_keys[3].2.clone(),(multi_keys[4].0.clone()):multi_keys[4].2.clone(),(tenant_stream.clone()):tenant_public}
            }))
            .unwrap(),
        )
        .unwrap();
        let binding = Binding {
            mode: "standard".into(),
            stream: stream.clone(),
            endpoint: format!("http://127.0.0.1:{port}"),
            signer_key: signer,
            token_file: token,
            receipt_public_key: Some(receipt_public),
            tls_ca_file: None,
        };
        let open = || {
            WitnessedPages::open(
                PageStore::open(&pages, id, &[61; 32]).unwrap(),
                binding.clone(),
            )
            .unwrap()
        };
        let tree_path = f.0.join("tree");
        fs::create_dir(&tree_path).unwrap();
        let tree_open = || {
            let mut b = binding.clone();
            b.stream = tree_stream.clone();
            b.signer_key = tree_signer.clone();
            WitnessedPages::open(
                page_tree::TreeStore::open(&tree_path, id, &[62; 32]).unwrap(),
                b,
            )
            .unwrap()
        };
        assert!(
            WitnessedPages::open(
                page_tree::TreeStore::open(&tree_path, id, &[62; 32]).unwrap(),
                binding.clone()
            )
            .is_err()
        );
        let ordered_path = f.0.join("ordered");
        fs::create_dir(&ordered_path).unwrap();
        let ordered_binding = {
            let mut b = binding.clone();
            b.stream = ordered_stream;
            b.signer_key = ordered_signer;
            b
        };
        assert!(
            WitnessedPages::open(
                page_ordered::OrderedStore::open(&ordered_path, id, &[63; 32]).unwrap(),
                binding.clone()
            )
            .is_err()
        );
        let btree_path = f.0.join("btree");
        fs::create_dir(&btree_path).unwrap();
        let btree_binding = {
            let mut b = binding.clone();
            b.stream = btree_stream;
            b.signer_key = btree_signer;
            b
        };
        assert!(
            WitnessedPages::open(
                page_btree::BTreeStore::open(&btree_path, id, &[64; 32]).unwrap(),
                binding.clone()
            )
            .is_err()
        );
        let mut d = Daemon::start(config.clone(), port);
        page_btree::witness_probe(&btree_path, id, btree_binding.clone()).unwrap();
        let indexed_path = f.0.join("indexed");
        fs::create_dir(&indexed_path).unwrap();
        let mut indexed_binding = binding.clone();
        indexed_binding.stream = indexed_stream;
        indexed_binding.signer_key = indexed_signer;
        page_btree::witness_index_probe(&indexed_path, indexed_id, indexed_binding).unwrap();
        let adapter_path = f.0.join("adapter");
        fs::create_dir(&adapter_path).unwrap();
        let mut adapter_binding = binding.clone();
        adapter_binding.stream = adapter_stream;
        adapter_binding.signer_key = adapter_signer;
        page_btree::witness_adapter_probe(&adapter_path, adapter_id, adapter_binding.clone()).unwrap();
        let mut evolution_binding=binding.clone();
        evolution_binding.stream=evolution_stream;
        evolution_binding.signer_key=evolution_signer;
        let mut rollback_binding=binding.clone();
        rollback_binding.stream=rollback_stream;
        rollback_binding.signer_key=rollback_signer;
        let mut live_binding=binding.clone();
        live_binding.stream=live_stream;
        live_binding.signer_key=live_signer;
        page_btree::witness_evolution_probe(&adapter_path,adapter_id,adapter_binding,evolution_id,evolution_binding,rollback_binding,live_binding).unwrap();
        #[cfg(feature="d0s-v4-lab")]
        {
            let path=f.0.join("multi-runtime");fs::create_dir(&path).unwrap();
            let bindings=multi_keys.into_iter().map(|(stream,signer,_)|{
                let mut b=binding.clone();b.stream=stream;b.signer_key=signer;b
            }).collect();
            page_btree::multi_runtime_probe(&path,bindings).unwrap();
        }

        let tenant_path=f.0.join("tenant-tx");fs::create_dir(&tenant_path).unwrap();
        let mut tenant_binding=binding.clone();tenant_binding.stream=tenant_stream;tenant_binding.signer_key=tenant_signer;
        page_btree::tenant_tx_probe(&tenant_path,tenant_binding).unwrap();
        let migration_path=f.0.join("migration");
        fs::create_dir(&migration_path).unwrap();
        let mut migration_binding=binding.clone();
        migration_binding.stream=migration_stream;
        migration_binding.signer_key=migration_signer;
        let mut history_source_binding=binding.clone();
        history_source_binding.stream=history_source_stream;
        history_source_binding.signer_key=history_source_signer;
        let mut history_cutover_binding=binding.clone();
        history_cutover_binding.stream=history_cutover_stream;
        history_cutover_binding.signer_key=history_cutover_signer;
        page_btree::witness_migration_probe(&migration_path,migration_id,migration_binding,history_source_binding,history_cutover_binding).unwrap();
        let order =
            page_ordered::witness_probe(&ordered_path, id, ordered_binding.clone()).unwrap();
        d.stop();
        assert!(order.range(None, None, 10, None).is_err());
        d = Daemon::start(config.clone(), port);
        let order = page_ordered::OrderedStore::open(&ordered_path, id, &[63; 32]).unwrap();
        let order = WitnessedPages::open(order, ordered_binding).unwrap();
        assert_eq!(order.range(None, None, 10, None).unwrap().rows.len(), 5);
        println!("D0S_ORDERED_WITNESS_RANGE_REOPEN_PASS");
        let bt = WitnessedPages::open(
            page_btree::BTreeStore::open(&btree_path, id, &[64; 32]).unwrap(),
            btree_binding,
        )
        .unwrap();
        assert_eq!(bt.get("bt/1").unwrap().as_deref(), Some("updated"));
        assert_eq!(bt.get("bt/0").unwrap(), None);
        println!("D0S_BTREE_WITNESS_REOPEN_PASS");
        let tree = tree_open();
        let t0 = tree.enroll().unwrap();
        let t1 = tree
            .transact(
                &t0,
                (0..8)
                    .map(|i| Mutation::Put(format!("tree/{i}"), "v".repeat(65536)))
                    .collect(),
            )
            .unwrap();
        assert_eq!(tree.store.verify_all(&t1).unwrap(), 8);
        let tp = tree
            .prepare(
                &t1,
                vec![
                    Mutation::Put("tree/0".into(), "changed".into()),
                    Mutation::Delete("tree/1".into()),
                ],
            )
            .unwrap();
        assert!(tree.get("tree/0").is_err());
        drop(tree);
        d.stop();
        d = Daemon::start(config.clone(), port);
        let tree = tree_open();
        let t2 = tree.resolve(&tp, true).unwrap();
        assert_eq!(tree.store.verify_all(&t2).unwrap(), 7);
        assert_eq!(tree.get("tree/0").unwrap().as_deref(), Some("changed"));
        assert_eq!(tree.get("tree/1").unwrap(), None);
        assert!(
            tree.transact(&t1, vec![Mutation::Delete("tree/0".into())])
                .is_err()
        );
        println!("D0S_TREE_WITNESS_SPLIT_RECOVERY_PASS");
        let s = open();
        assert!(s.current().is_err());
        let p0 = s.enroll().unwrap();
        assert_eq!(p0.generation, 0);
        assert!(s.enroll().is_err());
        let p1 = s
            .transact(&p0, vec![Mutation::Put("inventory/a".into(), "12".into())])
            .unwrap();
        assert_eq!(s.get("inventory/a").unwrap().as_deref(), Some("12"));
        let other = open();
        assert!(
            other
                .transact(
                    &p0,
                    vec![Mutation::Put("inventory/a".into(), "stale".into())]
                )
                .is_err()
        );
        let staged = s
            .prepare(
                &p1,
                vec![
                    Mutation::Put("inventory/a".into(), "9".into()),
                    Mutation::Put("orders/1".into(), "3".into()),
                ],
            )
            .unwrap();
        assert!(other.current().is_err());
        assert!(other.get("inventory/a").is_err());
        assert!(
            other
                .transact(&p1, vec![Mutation::Put("inventory/a".into(), "bad".into())])
                .is_err()
        );
        // Simulate process and Witness restart after durable prepare.
        drop(s);
        d.stop();
        assert!(other.get("inventory/a").is_err());
        d = Daemon::start(config.clone(), port);
        let s = open();
        assert!(s.current().is_err());
        let p2 = s.resolve(&staged, true).unwrap();
        assert_eq!(p2.generation, 2);
        assert_eq!(s.get("inventory/a").unwrap().as_deref(), Some("9"));
        assert_eq!(s.get("orders/1").unwrap().as_deref(), Some("3"));
        assert!(s.resolve(&staged, true).is_err());
        // Damaged candidate cannot commit. Abort is explicit and verifies old data.
        let staged = s
            .prepare(&p2, vec![Mutation::Put("inventory/a".into(), "6".into())])
            .unwrap();
        let candidate =
            WitnessedPages::<PageStore>::pin(&staged.pending.as_ref().unwrap().after).unwrap();
        let m = s.store.manifest(&candidate).unwrap();
        let path = s
            .store
            .object(&m.pages[&bucket("inventory/a")].digest)
            .unwrap();
        fs::remove_file(path).unwrap();
        assert!(s.resolve(&staged, true).is_err());
        assert!(s.get("inventory/a").is_err());
        let p = s.resolve(&staged, false).unwrap();
        assert_eq!(p, p2);
        assert_eq!(s.get("inventory/a").unwrap().as_deref(), Some("9"));
        // Same generation can be staged again, but stale pending event cannot resolve it.
        let fresh = s
            .prepare(&p2, vec![Mutation::Put("inventory/a".into(), "7".into())])
            .unwrap();
        assert!(s.resolve(&staged, false).is_err());
        let p3 = s.resolve(&fresh, true).unwrap();
        assert_eq!(p3.generation, 3);
        let m = s.store.manifest(&p3).unwrap();
        let other_key = (0..1000)
            .map(|i| format!("probe/{i}"))
            .find(|k| !m.pages.contains_key(&bucket(k)))
            .unwrap();
        let p4 = s
            .transact(
                &p3,
                vec![Mutation::Put(other_key.clone(), "independent".into())],
            )
            .unwrap();
        let m4 = s.store.manifest(&p4).unwrap();
        let unrelated = s
            .store
            .object(&m4.pages[&bucket(&other_key)].digest)
            .unwrap();
        let original = fs::read(&unrelated).unwrap();
        fs::remove_file(&unrelated).unwrap();
        // A targeted read need not open the missing unrelated page, but no
        // update may carry it forward into a newly witnessed root.
        assert_eq!(s.get("inventory/a").unwrap().as_deref(), Some("7"));
        assert!(
            s.transact(&p4, vec![Mutation::Put("inventory/a".into(), "6".into())])
                .is_err()
        );
        assert_eq!(s.current().unwrap(), p4);
        fs::write(&unrelated, original).unwrap();
        assert_eq!(s.get(&other_key).unwrap().as_deref(), Some("independent"));
        let p3 = p4;
        assert_eq!(other.get("inventory/a").unwrap().as_deref(), Some("7"));
        assert!(
            other
                .transact(&p2, vec![Mutation::Delete("orders/1".into())])
                .is_err()
        );
        d.stop();
        assert!(s.get("inventory/a").is_err());
        assert!(
            s.transact(&p3, vec![Mutation::Put("inventory/a".into(), "0".into())])
                .is_err()
        );
        d = Daemon::start(config, port);
        let reopened = open();
        assert_eq!(reopened.current().unwrap(), p3);
        assert_eq!(reopened.get("orders/1").unwrap().as_deref(), Some("3"));
        assert_eq!(reopened.get("inventory/a").unwrap().as_deref(), Some("7"));
        let current = reopened.store.manifest(&p3).unwrap();
        let object = reopened
            .store
            .object(&current.pages[&bucket("inventory/a")].digest)
            .unwrap();
        let mut raw = fs::read(&object).unwrap();
        raw[HEADER] ^= 1;
        fs::write(object, raw).unwrap();
        assert!(reopened.get("inventory/a").is_err());
        d.stop();
        println!("D0S_PAGE_WITNESS_SIGNED_CAS_PENDING_RECOVERY_OUTAGE_RESTART_PASS");
    }
}

#[cfg(feature = "d0s-v4-lab")]
pub(crate) use page_btree::runtime_check;

#[cfg(feature = "d0s-v4-lab")]
pub(crate) use page_btree::RuntimeBackend;

#[cfg(feature="d0s-v4-lab")]
pub(crate) use page_btree::TenantRuntime;
