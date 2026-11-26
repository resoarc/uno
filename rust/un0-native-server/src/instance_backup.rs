//! Offline instance-level ciphertext backup and restore. All writers must be stopped.
//! Witness remains independent and authoritative. Keys are supplied separately.
use crate::{dos::Database, identity::valid_name, registry::read_key, witness::State};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;
const MAX_TENANTS: usize = 128;
const MAX_MANIFEST: usize = 131072;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: String,
    root: String,
    databases: BTreeMap<String, State>,
    #[serde(default,skip_serializing_if="Vec::is_empty")]
    catalog_tenants:Vec<String>,
}
pub(crate) fn private_dir(p: &Path) -> Result<(), String> {
    let builder = fs::DirBuilder::new();
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder=builder;
        builder.mode(0o700);
        builder
    };
    builder
        .create(p)
        .map_err(|_| "new private directory required".into())
}
fn write_new(p: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(p)
        .and_then(|mut f| {
            f.write_all(bytes)?;
            f.sync_all()
        })
        .map_err(|_| "private output write failed".into())
}
pub(crate) fn sync_dir(p: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        File::open(p)
            .and_then(|f| f.sync_all())
            .map_err(|_| "directory sync failed")?;
    }
    #[cfg(not(unix))]
    let _ = p;
    Ok(())
}
pub(crate) fn absent(p: &Path) -> Result<(), String> {
    match fs::symlink_metadata(p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err("destination must not exist".into()),
    }
}
pub(crate) fn real_dir(p: &Path) -> Result<(), String> {
    let m = fs::symlink_metadata(p).map_err(|_| "directory unavailable")?;
    if !p.is_absolute() || !m.is_dir() || m.file_type().is_symlink() {
        return Err("absolute real directory required".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o022 != 0 {
            return Err("directory owner/permissions unsafe".into());
        }
    }
    Ok(())
}
pub(crate) fn publish(stage: &Path, out: &Path) -> Result<(), String> {
    absent(out)?;
    #[cfg(target_os = "linux")]
    {
        use std::{ffi::CString, os::unix::ffi::OsStrExt};
        let a = CString::new(stage.as_os_str().as_bytes()).map_err(|_| "invalid stage path")?;
        let b = CString::new(out.as_os_str().as_bytes()).map_err(|_| "invalid output path")?;
        if unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                a.as_ptr(),
                libc::AT_FDCWD,
                b.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        } != 0
        {
            return Err("atomic no-replace directory publication failed".into());
        }
    }
    #[cfg(windows)]
    {
        fs::rename(stage, out).map_err(|_| "directory publication failed")?;
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        return Err("atomic directory publication not supported on this OS".into());
    }
    sync_dir(out.parent().ok_or("missing parent")?)
}
pub(crate) fn stage(out: &Path) -> Result<PathBuf, String> {
    absent(out)?;
    let parent = out.parent().ok_or("missing output parent")?;
    real_dir(parent)?;
    let p = parent.join(format!(".un0-instance-{:016x}", rand::random::<u64>()));
    private_dir(&p)?;
    Ok(p)
}
fn members(data: &BTreeMap<String, String>) -> Result<BTreeMap<String, String>, String> {
    let mut files = BTreeMap::from([("registry.d0s".into(), "registry.key".into())]);
    let mut count = 0;
    for (k, v) in data {
        if let Some(t) = k.strip_prefix("tenant/") {
            if !valid_name(t) || !matches!(v.as_str(), "enabled" | "disabled") {
                return Err("invalid registry member".into());
            }
            count += 1;
            if count > MAX_TENANTS {
                return Err("tenant backup limit".into());
            }
            let (users, app) = crate::registry::tenant_key_names(data, t)?;
            files.insert(format!("tenants/{t}/users.d0s"), users);
            files.insert(format!("tenants/{t}/app.d0s"), app);
        } else if let Some(t) = k.strip_prefix("key-layout/") {
            if !valid_name(t) || v != "split-v1" || !data.contains_key(&format!("tenant/{t}")) {
                return Err("invalid key layout".into());
            }
        } else if k != "sys/native_witness_v1" {
            return Err("unexpected registry metadata".into());
        }
    }
    Ok(files)
}
fn database(root: &Path, keys: &Path, rel: &str, key: &str) -> Result<Database, String> {
    let k = Zeroizing::new(read_key(&keys.join(key))?);
    Database::from_secret(
        rel.split('/')
            .fold(root.to_path_buf(), |path, part| path.join(part)),
        &k[..],
    )
}
fn ensure_paths(root: &Path, out: &Path) -> Result<(), String> {
    if !root.is_absolute()
        || !out.is_absolute()
        || root == out
        || out.starts_with(root)
        || root.starts_with(out)
    {
        return Err("separate absolute paths required".into());
    }
    Ok(())
}
fn create_parents(root: &Path, rel: &str) -> Result<(), String> {
    let p = Path::new(rel).parent().ok_or("missing DB parent")?;
    let mut cur = root.to_path_buf();
    for c in p.components() {
        cur.push(c);
        if !cur.exists() {
            private_dir(&cur)?;
        }
    }
    Ok(())
}
fn manifest(p: &Path) -> Result<Manifest, String> {
    let m = fs::symlink_metadata(p).map_err(|_| "manifest missing")?;
    if !m.is_file() || m.file_type().is_symlink() || m.len() > MAX_MANIFEST as u64 {
        return Err("invalid manifest".into());
    }
    let mut b = Vec::new();
    File::open(p)
        .map_err(|_| "manifest open")?
        .take(MAX_MANIFEST as u64 + 1)
        .read_to_end(&mut b)
        .map_err(|_| "manifest read")?;
    if b.len() > MAX_MANIFEST {
        return Err("manifest too large".into());
    }
    serde_json::from_slice(&b).map_err(|_| "invalid manifest JSON".into())
}
pub fn backup(root: &Path, out: &Path) -> Result<usize, String> {backup_mode(root,out,false)}
#[cfg(feature="d0s-v4-lab")]
pub(crate) fn backup_metadata(root:&Path,out:&Path)->Result<usize,String>{backup_mode(root,out,true)}
fn backup_mode(root:&Path,out:&Path,metadata_only:bool)->Result<usize,String>{
    ensure_paths(root, out)?;
    real_dir(root)?;
    let keys = root.join("secrets");
    real_dir(&keys)?;
    let reg = database(root, &keys, "registry.d0s", "registry.key")?;
    let registry=reg.snapshot()?;
    let files=members(&registry)?;
    let mut catalog_tenants=vec![];
    for name in registry.keys().filter_map(|k|k.strip_prefix("tenant/")){
        match fs::symlink_metadata(root.join("tenants").join(name).join("catalog-recovery-required")){
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
            Ok(_) if metadata_only=>{},
            _=>return Err("catalog recovery required; legacy backup blocked".into()),
        }
        match fs::symlink_metadata(root.join("tenants").join(name).join("d0s-v4-lab")){
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
            Ok(m) if metadata_only&&m.is_dir()&&!m.file_type().is_symlink()=>catalog_tenants.push(name.to_owned()),
            _=>return Err("page-store tenant requires catalog-aware backup; legacy backup would omit data".into()),
        }
    }
    if metadata_only&&catalog_tenants.is_empty(){return Err("metadata backup requires catalog tenant".into());}
    let staged = stage(out)?;
    let result = (|| {
        private_dir(&staged.join("tenants"))?;
        let mut states = BTreeMap::new();
        for (rel, key) in &files {
            create_parents(&staged, rel)?;
            let db = database(root, &keys, rel, key)?;
            let state = db.backup(&staged.join(rel))?;
            states.insert(rel.clone(), state);
        }
        // Recheck all captured states against live Witness. Offline operator must stop
        // all writers; this is not a distributed snapshot under concurrent mutation.
        for (rel, key) in &files {
            let db = database(root, &keys, rel, key)?;
            let (data, state) = db.verify_backup(&staged.join(rel), true)?;
            if !metadata_only&&rel.ends_with("/app.d0s")&&data.contains_key(crate::dos::CATALOG_BACKEND_MARKER){return Err("catalog fence requires metadata backup".into());}
            if states.get(rel) != Some(&state) {
                return Err("backup changed during capture".into());
            }
        }
        let (registry, _) = reg.verify_backup(&staged.join("registry.d0s"), true)?;
        if members(&registry)? != files {
            return Err("registry changed during capture".into());
        }
        let m = Manifest {
            format: if metadata_only{"UN0_INSTANCE_METADATA_V1"}else{"UN0_INSTANCE_BACKUP_V1"}.into(),
            root: root.to_str().ok_or("invalid root")?.into(),
            databases: states,
            catalog_tenants,
        };
        write_new(
            &staged.join("manifest.json"),
            &serde_json::to_vec_pretty(&m).map_err(|_| "manifest encoding")?,
        )?;
        sync_dir(&staged.join("tenants"))?;
        sync_dir(&staged)?;
        publish(&staged, out)?;
        Ok(files.len())
    })();
    // Keep any incomplete private staging directory for operator investigation.
    result
}
pub fn restore(root: &Path, backup: &Path, keys: &Path) -> Result<usize, String> {restore_mode(root,backup,keys,false)}
#[cfg(feature="d0s-v4-lab")]
pub(crate) fn restore_metadata(root:&Path,backup:&Path,keys:&Path)->Result<usize,String>{restore_mode(root,backup,keys,true)}
fn restore_mode(root:&Path,backup:&Path,keys:&Path,metadata_only:bool)->Result<usize,String>{
    ensure_paths(root, backup)?;
    ensure_paths(root, keys)?;
    real_dir(backup)?;
    real_dir(keys)?;
    absent(root)?;
    let m = manifest(&backup.join("manifest.json"))?;
    if m.format != if metadata_only{"UN0_INSTANCE_METADATA_V1"}else{"UN0_INSTANCE_BACKUP_V1"} || Some(m.root.as_str()) != root.to_str() {
        return Err("backup belongs to another root; explicit rebind required".into());
    }
    let reg = database(root, keys, "registry.d0s", "registry.key")?;
    let (registry, _) = reg.verify_backup(&backup.join("registry.d0s"), true)?;
    let files = members(&registry)?;
    if metadata_only==m.catalog_tenants.is_empty()||m.catalog_tenants.windows(2).any(|w|w[0]>=w[1])||m.catalog_tenants.iter().any(|t|!valid_name(t)||!registry.contains_key(&format!("tenant/{t}"))){return Err("invalid catalog metadata manifest".into());}
    if m.databases.len() != files.len() || files.keys().any(|k| !m.databases.contains_key(k)) {
        return Err("incomplete or unexpected DB manifest".into());
    }
    // Validate all before creating the staged root.
    for (rel, key) in &files {
        let db = database(root, keys, rel, key)?;
        let (data, state) = db.verify_backup(&backup.join(rel), true)?;
        if !metadata_only&&rel.ends_with("/app.d0s")&&data.contains_key(crate::dos::CATALOG_BACKEND_MARKER){return Err("catalog fence requires metadata restore".into());}
        if m.databases.get(rel) != Some(&state) {
            return Err("backup manifest mismatch".into());
        }
    }
    let staged = stage(root)?;
    private_dir(&staged.join("tenants"))?;
    private_dir(&staged.join("secrets"))?;
    for (rel, key) in &files {
        create_parents(&staged, rel)?;
        let db = database(root, keys, rel, key)?;
        let state = db.copy_verified_backup(&backup.join(rel), &staged.join(rel))?;
        if m.databases.get(rel) != Some(&state) {
            return Err("staged state mismatch".into());
        }
        let destination = staged.join("secrets").join(key);
        if !destination.exists() {
            let bytes = Zeroizing::new(read_key(&keys.join(key))?);
            write_new(&destination, &bytes[..])?;
        }
    }
    // Revalidate staged ciphertext against exact final-path bindings and each
    // independently preserved DB key. No service is started by this command.
    for (rel, key) in &files {
        let db = database(root, &staged.join("secrets"), rel, key)?;
        let (_, state) = db.verify_backup(&staged.join(rel), true)?;
        if m.databases.get(rel) != Some(&state) {
            return Err("final restore verification failed".into());
        }
        sync_dir(staged.join(rel).parent().ok_or("missing staged parent")?)?;
    }
    if metadata_only{
        // Block every restored tenant from legacy serving until the operator
        // explicitly restores its intended layout. No trust in editable lists
        // to permit fallback; catalog tenants always remain fenced.
        for name in registry.keys().filter_map(|k|k.strip_prefix("tenant/")){
            let dir=staged.join("tenants").join(name);
            write_new(&dir.join("catalog-recovery-required"),b"offline catalog recovery required\n")?;
            sync_dir(&dir)?;
        }
    }
    sync_dir(&staged.join("tenants"))?;
    sync_dir(&staged.join("secrets"))?;
    sync_dir(&staged)?;
    publish(&staged, root)?;
    Ok(files.len())
}
