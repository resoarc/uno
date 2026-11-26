//! Offline page-object backup. Keys/config/identity and Witness are retained separately.
//! Never rewinds Witness or overwrites an existing object.
use crate::{
    instance_backup as io,
    page_store::{RuntimeBackend, TenantRuntime},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};
type Result<T> = std::result::Result<T, String>;
const MAX_OBJECT: u64 = 256 * 1024 + 61;
const MAX_FILES: usize = 1_000_000;
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Store {
    count: usize,
    listing: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: String,
    lab: String,
    ticket: String,
    config_hash: String,
    stores: BTreeMap<String, Store>,
}
fn hash(v: &[u8]) -> String {
    hex::encode(Sha256::digest(v))
}
fn valid_hash(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn read(p: &Path, limit: u64) -> Result<Vec<u8>> {
    let m = fs::symlink_metadata(p).map_err(|_| "backup file missing")?;
    if !m.is_file() || m.file_type().is_symlink() || m.len() == 0 || m.len() > limit {
        return Err("backup file metadata".into());
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = opts.open(p).map_err(|_| "backup file open")?;
    let mut v = vec![];
    f.take(limit + 1)
        .read_to_end(&mut v)
        .map_err(|_| "backup file read")?;
    if v.len() as u64 != m.len() {
        return Err("backup file changed".into());
    }
    Ok(v)
}
fn write(p: &Path, v: &[u8]) -> Result<()> {
    let mut o = OpenOptions::new();
    o.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(p)
        .and_then(|mut f| {
            f.write_all(v)?;
            f.sync_all()
        })
        .map_err(|_| "backup object write".into())
}
fn checked_dir(root: &Path, p: &Path) -> Result<PathBuf> {
    io::real_dir(p)?;
    let c = fs::canonicalize(p).map_err(|_| "backup directory canonical")?;
    if c == root || !c.starts_with(root) {
        return Err("backup directory escapes root".into());
    }
    Ok(c)
}
fn layout(base: &Path) -> Result<(PathBuf, bool, Vec<String>, String)> {
    let base = fs::canonicalize(base).map_err(|_| "backup tenant base")?;
    let lab = checked_dir(&base, &base.join("d0s-v4-lab"))?;
    let transfer = match fs::symlink_metadata(lab.join("catalog-transfer.json")) {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        _ => return Err("backup transfer config".into()),
    };
    let cfg = if transfer {
        "catalog-transfer.json"
    } else {
        "catalog.json"
    };
    let raw = read(&lab.join("app.un0"), 65536)?;
    let source = std::str::from_utf8(&raw).map_err(|_| "backup source UTF8")?;
    let program = un0_core::parse(&crate::project::source_body(source, false)?)?;
    let mut names = BTreeSet::new();
    for st in program {
        match st {
            un0_core::Statement::Table(n, _, _) => {
                if n.is_empty()
                    || n.len() > 32
                    || !n.as_bytes()[0].is_ascii_lowercase()
                    || !n
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                    || !names.insert(n)
                {
                    return Err("backup table names".into());
                }
            }
            un0_core::Statement::Function(_) => {}
            _ => return Err("backup source declarations".into()),
        }
    }
    if names.is_empty() || names.len() > 8 {
        return Err("backup table quota".into());
    }
    let mut digest = Sha256::new();
    let mut stores = vec!["authority".into()];
    let mut add = |p: &Path, limit: u64| -> Result<()> {
        let v = read(p, limit)?;
        digest.update((v.len() as u64).to_be_bytes());
        digest.update(v);
        Ok(())
    };
    add(&lab.join("app.un0"), 65536)?;
    add(&lab.join(cfg), 32768)?;
    if transfer {
        add(&lab.join("transfer-plan.json"), 32768)?;
        for n in &names {
            let prefix = if names.len() == 1 {
                String::new()
            } else {
                format!("tables/{n}/")
            };
            add(&lab.join(format!("{prefix}runtime.json")), 32768)?;
            for s in ["source", "target", "coordinator"] {
                stores.push(format!("{prefix}{s}"));
            }
        }
    } else {
        for n in names {
            stores.push(format!("table-{n}/data"));
        }
    }
    for s in &stores {
        checked_dir(&lab, &lab.join(s))?;
    }
    Ok((lab, transfer, stores, hex::encode(digest.finalize())))
}
fn ticket(base: &Path, tenant: &str, transfer: bool) -> Result<String> {
    let (_, runtime) = if transfer {
        RuntimeBackend::open_transferred_catalog(base, tenant, false)?
    } else {
        TenantRuntime::open_lab(base, tenant)?
    };
    runtime.current_ticket()
}
fn listing(dir: &Path) -> Result<BTreeSet<String>> {
    let mut set = BTreeSet::new();
    for entry in fs::read_dir(dir).map_err(|_| "backup list")? {
        let name = entry
            .map_err(|_| "backup entry")?
            .file_name()
            .into_string()
            .map_err(|_| "backup object name")?;
        if !valid_hash(&name) || !set.insert(name) || set.len() > MAX_FILES {
            return Err("backup object list invalid or over quota".into());
        }
    }
    Ok(set)
}
fn info(names: &BTreeSet<String>) -> Store {
    let mut h = Sha256::new();
    for n in names {
        h.update(n.as_bytes());
    }
    Store {
        count: names.len(),
        listing: hex::encode(h.finalize()),
    }
}
fn object(dir: &Path, n: &str) -> Result<Vec<u8>> {
    let v = read(&dir.join(n), MAX_OBJECT)?;
    if hash(&v) != n {
        return Err("backup object digest mismatch".into());
    }
    Ok(v)
}
fn separate(lab: &Path, path: &Path) -> Result<()> {
    if !path.is_absolute() {
        return Err("absolute backup path required".into());
    }
    let p = fs::canonicalize(path.parent().ok_or("backup parent")?)
        .map_err(|_| "backup parent canonical")?;
    let target = p.join(path.file_name().ok_or("backup name")?);
    if target.starts_with(lab) || lab.starts_with(&target) {
        return Err("backup must be outside database layout".into());
    }
    Ok(())
}
pub(crate) fn backup(base: &Path, tenant: &str, out: &Path) -> Result<usize> {
    let (lab, transfer, stores, config_hash) = layout(base)?;
    separate(&lab, out)?;
    let before = ticket(base, tenant, transfer)?;
    let staged = io::stage(out)?;
    let mut inventory = BTreeMap::new();
    let mut total = 0usize;
    for s in &stores {
        let src = checked_dir(&lab, &lab.join(s))?;
        let dst = staged.join(s);
        fs::create_dir_all(&dst).map_err(|_| "backup directory create")?;
        let names = listing(&src)?;
        for n in &names {
            let bytes = object(&src, n)?;
            write(&dst.join(n), &bytes)?;
        }
        if listing(&src)? != names {
            return Err("backup object list changed".into());
        }
        io::sync_dir(&dst)?;
        inventory.insert(s.clone(), info(&names));
        total += names.len();
    }
    if ticket(base, tenant, transfer)? != before || layout(base)?.3 != config_hash {
        return Err("backup state changed".into());
    }
    let manifest = Manifest {
        format: "D0S_PAGE_BACKUP_V1".into(),
        lab: lab.to_str().ok_or("backup path UTF8")?.into(),
        ticket: before,
        config_hash,
        stores: inventory,
    };
    write(
        &staged.join("manifest.json"),
        &serde_json::to_vec(&manifest).map_err(|_| "backup manifest encode")?,
    )?;
    io::sync_dir(&staged)?;
    io::publish(&staged, out)?;
    Ok(total)
}
pub(crate) fn restore(base: &Path, tenant: &str, backup: &Path) -> Result<usize> {
    let (lab, transfer, stores, config_hash) = layout(base)?;
    separate(&lab, backup)?;
    io::real_dir(backup)?;
    let backup = fs::canonicalize(backup).map_err(|_| "backup canonical")?;
    let m: Manifest = serde_json::from_slice(&read(&backup.join("manifest.json"), 32768)?)
        .map_err(|_| "backup manifest decode")?;
    if m.format != "D0S_PAGE_BACKUP_V1"
        || Some(m.lab.as_str()) != lab.to_str()
        || m.config_hash != config_hash
        || m.stores.keys().cloned().collect::<BTreeSet<_>>() != stores.iter().cloned().collect()
    {
        return Err("backup manifest binding".into());
    }
    // Verify the entire archive and every existing colliding object before copying.
    for s in &stores {
        let src = checked_dir(&backup, &backup.join(s))?;
        let dst = checked_dir(&lab, &lab.join(s))?;
        let names = listing(&src)?;
        if info(&names) != m.stores[s] {
            return Err("backup listing mismatch".into());
        }
        for n in names {
            let v = object(&src, &n)?;
            match fs::symlink_metadata(dst.join(&n)) {
                Ok(_) => {
                    if object(&dst, &n)? != v {
                        return Err("restore existing object mismatch".into());
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                _ => return Err("restore object metadata".into()),
            }
        }
    }
    let mut count = 0;
    for s in &stores {
        let src = checked_dir(&backup, &backup.join(s))?;
        let dst = checked_dir(&lab, &lab.join(s))?;
        for n in listing(&src)? {
            match fs::symlink_metadata(dst.join(&n)) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    write(&dst.join(&n), &object(&src, &n)?)?;
                    count += 1;
                }
                Ok(_) => {
                    object(&dst, &n)?;
                }
                _ => return Err("restore object metadata".into()),
            }
        }
        io::sync_dir(&dst)?;
    }
    // An older backup may supply missing immutable objects, but cannot
    // publish a stale root. Never report recovery without live verification.
    if ticket(base, tenant, transfer)? != m.ticket {
        return Err("backup is not current signed state".into());
    }
    Ok(count)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryKit {
    format: String,
    lab: String,
    config_hash: String,
    files: BTreeMap<String, String>,
    bindings: BTreeMap<String, String>,
}
fn rel_path(s: &str) -> Result<PathBuf> {
    if s.is_empty()
        || s.contains('\\')
        || s.contains(':')
        || s.split('/').any(|n| n.is_empty() || n == "." || n == "..")
    {
        return Err("invalid recovery relative path".into());
    }
    let p = PathBuf::from(s);
    if p.components()
        .any(|c| !matches!(c, std::path::Component::Normal(_)))
    {
        return Err("invalid recovery path".into());
    }
    Ok(p)
}
fn private_copy(out: &Path, rel: &str, bytes: &[u8]) -> Result<()> {
    let p = out.join(rel_path(rel)?);
    let parent = p.parent().ok_or("recovery file parent")?;
    let mut at = out.to_path_buf();
    for c in parent
        .strip_prefix(out)
        .map_err(|_| "recovery parent escapes")?
        .components()
    {
        at.push(c);
        if !at.exists() {
            io::private_dir(&at)?;
        } else {
            io::real_dir(&at)?;
        }
    }
    write(&p, bytes)?;
    io::sync_dir(parent)
}
fn config_names(transfer: bool, stores: &[String]) -> Vec<String> {
    let mut names = vec![
        "app.un0".into(),
        if transfer {
            "catalog-transfer.json".into()
        } else {
            "catalog.json".into()
        },
    ];
    if transfer {
        names.push("transfer-plan.json".into());
        for s in stores {
            if let Some(prefix) = s.strip_suffix("coordinator") {
                names.push(format!("{prefix}runtime.json"));
            }
        }
    }
    names
}
fn store_keys(transfer: bool, stores: &[String]) -> Vec<String> {
    stores
        .iter()
        .map(|s| {
            if s == "authority" {
                "authority.key".into()
            } else if transfer {
                format!("{s}.key")
            } else {
                format!("{}.key", s)
            }
        })
        .collect()
}
fn visit_bindings(
    v: &mut serde_json::Value,
    visit: &mut impl FnMut(&mut serde_json::Value) -> Result<()>,
) -> Result<()> {
    for name in ["witness", "source_witness", "coordinator_witness"] {
        if let Some(b) = v.get_mut(name) {
            for key in ["signer_key", "token_file", "tls_ca_file"] {
                if let Some(p) = b.get_mut(key) {
                    if !p.is_null() {
                        visit(p)?;
                    }
                }
            }
        }
    }
    Ok(())
}
/// Explicitly separate, sensitive recovery material. Never write keys into page archive.
pub(crate) fn export_recovery(base: &Path, tenant: &str, out: &Path) -> Result<usize> {
    let (lab, transfer, stores, config_hash) = layout(base)?;
    separate(&lab, out)?;
    let before = ticket(base, tenant, transfer)?;
    let staged = io::stage(out)?;
    let mut files = BTreeMap::new();
    let mut bindings = BTreeMap::new();
    let mut capture = |rel: &str, limit: u64| -> Result<Vec<u8>> {
        let path = lab.join(rel_path(rel)?);
        let canonical = fs::canonicalize(&path).map_err(|_| "recovery file missing")?;
        if !canonical.starts_with(&lab) {
            return Err("recovery file escapes lab".into());
        }
        let bytes = read(&path, limit)?;
        if let Some(old) = files.get(rel) {
            if old != &hash(&bytes) {
                return Err("recovery file changed".into());
            }
        } else {
            private_copy(&staged, rel, &bytes)?;
            files.insert(rel.to_owned(), hash(&bytes));
        }
        Ok(bytes)
    };
    for name in config_names(transfer, &stores) {
        let raw = capture(&name, 65536)?;
        if name.ends_with("catalog.json")
            || name.ends_with("catalog-transfer.json")
            || name.ends_with("runtime.json")
        {
            let mut cfg: serde_json::Value =
                serde_json::from_slice(&raw).map_err(|_| "recovery config decode")?;
            visit_bindings(&mut cfg, &mut |v| {
                let raw = v.as_str().ok_or("recovery binding path")?;
                let path = PathBuf::from(raw);
                if !path.is_absolute() {
                    return Err("recovery absolute binding required".into());
                }
                let m = fs::symlink_metadata(&path).map_err(|_| "recovery binding missing")?;
                if !m.is_file() || m.file_type().is_symlink() {
                    return Err("recovery binding type".into());
                }
                let c = fs::canonicalize(&path).map_err(|_| "recovery binding canonical")?;
                let rel = c
                    .strip_prefix(&lab)
                    .map_err(|_| "recovery binding escapes lab")?
                    .components()
                    .map(|c| c.as_os_str().to_str().ok_or("recovery binding UTF8"))
                    .collect::<std::result::Result<Vec<_>, _>>()?
                    .join("/");
                let _credential = zeroize::Zeroizing::new(capture(&rel, 65536)?);
                if let Some(old) = bindings.insert(raw.to_owned(), rel.clone()) {
                    if old != rel {
                        return Err("recovery binding changed".into());
                    }
                }
                Ok(())
            })?;
        }
    }
    for k in store_keys(transfer, &stores) {
        let v = zeroize::Zeroizing::new(capture(&k, 32)?);
        if v.len() != 32 {
            return Err("recovery key length".into());
        }
    }
    if ticket(base, tenant, transfer)? != before || layout(base)?.3 != config_hash {
        return Err("recovery source changed".into());
    }
    let count = files.len();
    let kit = RecoveryKit {
        format: "D0S_PRIVATE_RECOVERY_V1".into(),
        lab: lab.to_str().ok_or("recovery path UTF8")?.into(),
        config_hash,
        files,
        bindings,
    };
    write(
        &staged.join("recovery.json"),
        &serde_json::to_vec(&kit).map_err(|_| "recovery manifest encode")?,
    )?;
    io::sync_dir(&staged)?;
    io::publish(&staged, out)?;
    Ok(count)
}
/// Recreate a missing lab under the original tenant. Validate the staged
/// objects against the live signed authority before publishing the directory.
pub(crate) fn restore_layout(
    base: &Path,
    tenant: &str,
    backup: &Path,
    private: &Path,
) -> Result<usize> {
    let base = fs::canonicalize(base).map_err(|_| "recovery tenant base")?;
    io::real_dir(&base)?;
    let dest = base.join("d0s-v4-lab");
    io::absent(&dest)?;
    separate(&dest, backup)?;
    separate(&dest, private)?;
    io::real_dir(backup)?;
    io::real_dir(private)?;
    let backup = fs::canonicalize(backup).map_err(|_| "archive canonical")?;
    let private = fs::canonicalize(private).map_err(|_| "kit canonical")?;
    if backup == private || backup.starts_with(&private) || private.starts_with(&backup) {
        return Err("separate recovery kit required".into());
    }
    let m: Manifest = serde_json::from_slice(&read(&backup.join("manifest.json"), 32768)?)
        .map_err(|_| "archive manifest")?;
    let k: RecoveryKit = serde_json::from_slice(&read(&private.join("recovery.json"), 131072)?)
        .map_err(|_| "recovery kit manifest")?;
    if m.format != "D0S_PAGE_BACKUP_V1"
        || k.format != "D0S_PRIVATE_RECOVERY_V1"
        || Some(m.lab.as_str()) != dest.to_str()
        || k.lab != m.lab
        || k.config_hash != m.config_hash
        || k.files.len() > 128
        || m.stores.len() > 25
    {
        return Err("recovery archive binding".into());
    }
    let stage = io::stage(&dest)?;
    let lab = stage.join("d0s-v4-lab");
    io::private_dir(&lab)?;
    for (rel, digest) in &k.files {
        let p = private.join(rel_path(rel)?);
        if !fs::canonicalize(&p)
            .map_err(|_| "kit file canonical")?
            .starts_with(&private)
        {
            return Err("kit file escapes".into());
        }
        let v = zeroize::Zeroizing::new(read(&p, 65536)?);
        if hash(&v) != *digest {
            return Err("recovery kit digest mismatch".into());
        }
        private_copy(&lab, rel, &v)?;
    }
    let mut count = 0;
    for (s, expected) in &m.stores {
        let src = checked_dir(&backup, &backup.join(rel_path(s)?))?;
        let dst = lab.join(rel_path(s)?);
        fs::create_dir_all(&dst).map_err(|_| "restore directory")?;
        let names = listing(&src)?;
        if info(&names) != *expected {
            return Err("recovery archive listing mismatch".into());
        }
        for n in names {
            write(&dst.join(&n), &object(&src, &n)?)?;
            count += 1;
        }
        io::sync_dir(&dst)?;
    }
    let (_, transfer, stores, fingerprint) = layout(&stage)?;
    if fingerprint != m.config_hash
        || stores.iter().cloned().collect::<BTreeSet<_>>() != m.stores.keys().cloned().collect()
    {
        return Err("recovery layout mismatch".into());
    }
    // Temporarily rebase only the known credential path fields for the
    // isolated validation. Keep the exact original config for publication.
    let mut originals = vec![];
    let mut expected_files: BTreeSet<String> = config_names(transfer, &stores)
        .into_iter()
        .chain(store_keys(transfer, &stores))
        .collect();
    let mut expected_bindings = BTreeSet::new();
    for n in config_names(transfer, &stores) {
        if !n.ends_with("catalog.json")
            && !n.ends_with("catalog-transfer.json")
            && !n.ends_with("runtime.json")
        {
            continue;
        }
        let path = lab.join(&n);
        let raw = read(&path, 32768)?;
        let mut cfg: serde_json::Value =
            serde_json::from_slice(&raw).map_err(|_| "recovery config")?;
        visit_bindings(&mut cfg, &mut |v| {
            let old = v.as_str().ok_or("recovery binding path")?;
            let rel = k.bindings.get(old).ok_or("recovery binding absent")?;
            if !k.files.contains_key(rel) {
                return Err("recovery credential absent".into());
            }
            let relative = rel_path(rel)?;
            let original = Path::new(old);
            let original_lab = original
                .ancestors()
                .find(|p| p.file_name().and_then(|n| n.to_str()) == Some("d0s-v4-lab"))
                .ok_or("recovery original binding root")?;
            if original
                .strip_prefix(original_lab)
                .map_err(|_| "recovery original binding")?
                != relative
                || fs::canonicalize(original_lab.parent().ok_or("recovery original parent")?)
                    .map_err(|_| "recovery original parent canonical")?
                    != base
            {
                return Err("recovery original binding mismatch".into());
            }
            expected_files.insert(rel.clone());
            expected_bindings.insert(old.to_owned());
            let path = lab.join(relative);
            *v = serde_json::Value::String(path.to_str().ok_or("stage path UTF8")?.into());
            Ok(())
        })?;
        fs::write(
            &path,
            serde_json::to_vec(&cfg).map_err(|_| "stage config encode")?,
        )
        .map_err(|_| "stage config write")?;
        originals.push((path, raw));
    }
    if expected_files != k.files.keys().cloned().collect()
        || expected_bindings != k.bindings.keys().cloned().collect()
    {
        return Err("unexpected recovery kit files or bindings".into());
    }
    for (s, expected) in &m.stores {
        if info(&listing(&lab.join(rel_path(s)?))?) != *expected {
            return Err("staged archive inventory mismatch".into());
        }
    }
    if ticket(&stage, tenant, transfer)? != m.ticket {
        return Err("recovery not current signed state".into());
    }
    for (path, raw) in originals {
        let mut f = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(path)
            .map_err(|_| "restore original config")?;
        f.write_all(&raw)
            .and_then(|_| f.sync_all())
            .map_err(|_| "restore original config sync")?;
    }
    if layout(&stage)?.3 != m.config_hash {
        return Err("recovery final config mismatch".into());
    }
    io::sync_dir(&lab)?;
    io::publish(&lab, &dest)?;
    if ticket(&base, tenant, transfer)? != m.ticket {
        return Err("published recovery verification failed; do not start".into());
    }
    Ok(count)
}
