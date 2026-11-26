//! Managed native projects. Administrator-owned trust, no automatic downgrade.
//! Linux preview only: Windows requires equivalent ACL/reparse-point verification.
#[cfg(target_os = "linux")]
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    path::Path,
};
#[cfg(target_os = "linux")]
use std::{fs::{self, File, OpenOptions}, io::Read, path::PathBuf};
#[cfg(target_os = "linux")]
pub const LANGUAGE: &str = "1.0";
#[cfg(target_os = "linux")]
pub const DB_FORMAT: &str = "D0SENC02";
#[cfg(target_os = "linux")]
pub const WITNESS_PROTOCOL: &str = "D0S_OFFHOST_WITNESS_EVENT_V1";
#[cfg(target_os = "linux")]
const SOURCE_LIMIT: usize = 196608;

/// Strip only a leading, bounded declaration header before passing source to
/// the existing native parser. No permissions are granted by this header.
pub fn source_body(source: &str, managed: bool) -> Result<String, String> {
    if source.len() > un0_core::MAX_SOURCE_BYTES || source.encode_utf16().count() > un0_core::MAX_SOURCE_UTF16 {
        return Err("Source exceeds size limit".into());
    }
    let mut language = false;
    let mut database = false;
    let mut denied = BTreeSet::new();
    let mut body = String::new();
    let mut started = false;
    for line in source.lines() {
        let t = line.trim();
        if !started && (t.is_empty() || t.starts_with('#')) {
            body.push_str(line);
            body.push('\n');
            continue;
        }
        if !started {
            // Optional single terminator on a declaration only; never strip
            // semicolons from application code or string contents.
            let t = t.strip_suffix(';').map(str::trim_end).unwrap_or(t);
            if t.starts_with("language ") {
                if language || t != "language \"1.0\"" {
                    return Err("unsupported or duplicate language declaration".into());
                }
                language = true;
                body.push('\n');
                continue;
            }
            if t.starts_with("capability ") {
                if database || t != "capability database" {
                    return Err("unsupported or duplicate capability".into());
                }
                database = true;
                body.push('\n');
                continue;
            }
            if let Some(name) = t.strip_prefix("deny ") {
                if !matches!(
                    name,
                    "filesystem" | "network" | "process" | "environment" | "keys"
                ) || !denied.insert(name)
                {
                    return Err("invalid or duplicate capability denial".into());
                }
                body.push('\n');
                continue;
            }
            started = true;
        }
        body.push_str(line);
        body.push('\n');
    }
    if managed && (!language || !database) {
        return Err("managed source requires language and database capability declarations".into());
    }
    Ok(body)
}

#[cfg(target_os = "linux")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Project {
    name: String,
    engine: String,
    entry: PathBuf,
    data: PathBuf,
    tenant: String,
    port: u16,
    security: String,
}
#[cfg(target_os = "linux")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Trust {
    format: String,
    project: PathBuf,
    runtime_uid: u32,
    data: PathBuf,
    tenant: String,
    port: u16,
    minimum_security: String,
    witness_policy: Option<PathBuf>,
    engine_public_key: String,
    engine_manifest: PathBuf,
    allowed_capabilities: Vec<String>,
}
#[cfg(target_os = "linux")]
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Engine {
    format: String,
    version: String,
    path: PathBuf,
    sha256: String,
    language: String,
    db_format: String,
    witness_protocol: String,
}
#[cfg(target_os = "linux")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedEngine {
    engine: Engine,
    signature: String,
}
#[cfg(target_os = "linux")]
struct Checked {
    project: Project,
    entry: PathBuf,
    root: PathBuf,
    source: String,
    engine: Engine,
    witness: Option<PathBuf>,
}

#[cfg(target_os = "linux")]
fn trusted(path: &Path, dir: bool) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    if !path.is_absolute()
        || fs::canonicalize(path).map_err(|_| "trusted path unavailable")? != path
    {
        return Err("canonical absolute trusted path required".into());
    }
    for (i, p) in path.ancestors().enumerate() {
        let m = fs::symlink_metadata(p).map_err(|_| "trusted path metadata")?;
        if m.uid() != 0
            || m.mode() & 0o022 != 0
            || m.file_type().is_symlink()
            || (if i == 0 && !dir {
                !m.is_file()
            } else {
                !m.is_dir()
            })
        {
            return Err("untrusted owner, mode, or path type".into());
        }
    }
    Ok(())
}
#[cfg(target_os = "linux")]
fn trusted_open(path: &Path) -> Result<File, String> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    trusted(path, false)?;
    let expected = fs::symlink_metadata(path).map_err(|_| "trusted file metadata")?;
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| "trusted open failed")?;
    let m = f.metadata().map_err(|_| "opened trusted file metadata")?;
    if !m.is_file()
        || m.uid() != 0
        || m.mode() & 0o022 != 0
        || m.ino() != expected.ino()
        || m.dev() != expected.dev()
    {
        return Err("trusted file changed".into());
    }
    Ok(f)
}
#[cfg(target_os = "linux")]
fn read(path: &Path, max: usize) -> Result<Vec<u8>, String> {
    let f = trusted_open(path)?;
    if f.metadata().map_err(|_| "file metadata")?.len() > max as u64 {
        return Err("trusted file too large".into());
    }
    let mut v = Vec::new();
    f.take(max as u64 + 1)
        .read_to_end(&mut v)
        .map_err(|_| "trusted read failed")?;
    if v.len() > max {
        return Err("trusted file too large".into());
    }
    Ok(v)
}
#[cfg(target_os = "linux")]
fn parse<T: serde::de::DeserializeOwned>(path: &Path, max: usize) -> Result<T, String> {
    serde_json::from_slice(&read(path, max)?).map_err(|_| "invalid managed JSON".into())
}
#[cfg(target_os = "linux")]
fn digest_engine(path: &Path) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::MetadataExt;
    let mut f = trusted_open(path)?;
    let m = f.metadata().map_err(|_| "engine metadata")?;
    if m.mode() & 0o111 == 0
        || m.mode() & 0o6000 != 0
        || m.len() == 0
        || m.len() > 128 * 1024 * 1024
    {
        return Err("invalid engine executable".into());
    }
    let mut h = Sha256::new();
    let n = std::io::copy(&mut f.by_ref().take(128 * 1024 * 1024 + 1), &mut h)
        .map_err(|_| "engine hashing failed")?;
    if n != m.len() {
        return Err("engine size changed".into());
    }
    Ok(hex::encode(h.finalize()))
}
#[cfg(target_os = "linux")]
fn relative(path: &Path) -> Result<(), String> {
    use std::path::Component;
    if path.as_os_str().is_empty()
        || path
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err("relative project path without traversal required".into());
    }
    Ok(())
}
#[cfg(target_os = "linux")]
fn data_root(path: &Path, uid: u32) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    if !path.is_absolute() || fs::canonicalize(path).map_err(|_| "data root unavailable")? != path {
        return Err("canonical data root required".into());
    }
    for (i, p) in path.ancestors().enumerate() {
        let m = fs::symlink_metadata(p).map_err(|_| "data path metadata")?;
        if !m.is_dir()
            || m.file_type().is_symlink()
            || if i == 0 {
                m.uid() != uid || m.mode() & 0o077 != 0
            } else {
                !(m.uid() == 0 && m.mode() & 0o022 == 0 || m.uid() == uid && m.mode() & 0o077 == 0)
            }
        {
            return Err("unsafe data root ownership or permissions".into());
        }
    }
    Ok(())
}
#[cfg(target_os = "linux")]
fn security(s: &str) -> Result<u8, String> {
    match s {
        "basic" => Ok(1),
        "standard" => Ok(2),
        "hardened" => Ok(3),
        _ => Err("unknown security mode".into()),
    }
}
#[cfg(target_os = "linux")]
fn inspect(policy: &Path, project: &Path) -> Result<Checked, String> {
    use ed25519_dalek::{Signature, VerifyingKey};
    let trust: Trust = parse(policy, 65536)?;
    let uid = unsafe { libc::geteuid() };
    if uid == 0
        || uid != trust.runtime_uid
        || trust.format != "UN0_PROJECT_TRUST_V1"
        || trust.project != project
    {
        return Err("managed runtime identity or project mismatch".into());
    }
    if trust.allowed_capabilities != ["database"] {
        return Err("unsupported administrator capability policy".into());
    }
    let cfg: Project = parse(project, 16384)?;
    if !crate::identity::valid_name(&cfg.name)
        || !crate::identity::valid_name(&cfg.tenant)
        || cfg.tenant != trust.tenant
        || cfg.port == 0
        || cfg.port != trust.port
        || security(&cfg.security)? < security(&trust.minimum_security)?
    {
        return Err("project violates administrator policy".into());
    }
    relative(&cfg.entry)?;
    relative(&cfg.data)?;
    let parent = project.parent().ok_or("missing project parent")?;
    let entry = parent.join(&cfg.entry);
    let root = parent.join(&cfg.data);
    if entry.extension().and_then(|s| s.to_str()) != Some("un0") || root != trust.data {
        return Err("project path violates administrator policy".into());
    }
    data_root(&root, uid)?;
    let signed: SignedEngine = parse(&trust.engine_manifest, 16384)?;
    let e = signed.engine;
    let key: [u8; 32] = hex::decode(&trust.engine_public_key)
        .map_err(|_| "invalid engine public key")?
        .try_into()
        .map_err(|_| "invalid engine public key")?;
    let key = VerifyingKey::from_bytes(&key).map_err(|_| "invalid engine public key")?;
    let sig = Signature::from_slice(
        &hex::decode(&signed.signature).map_err(|_| "invalid engine signature")?,
    )
    .map_err(|_| "invalid engine signature")?;
    let bytes = serde_json::to_vec(&e).map_err(|_| "engine metadata encoding")?;
    key.verify_strict(&bytes, &sig)
        .map_err(|_| "engine manifest signature rejected")?;
    if e.format != "UN0_ENGINE_MANIFEST_V1"
        || e.version != cfg.engine
        || e.language != LANGUAGE
        || e.db_format != DB_FORMAT
        || e.witness_protocol != WITNESS_PROTOCOL
        || digest_engine(&e.path)? != e.sha256
    {
        return Err("engine identity, compatibility or SHA256 mismatch".into());
    }
    let source =
        String::from_utf8(read(&entry, SOURCE_LIMIT)?).map_err(|_| "invalid source UTF8")?;
    let body = source_body(&source, true)?;
    un0_core::parse(&body)?;
    let witness = match (&trust.witness_policy, cfg.security.as_str()) {
        (None, "basic") => None,
        (Some(path), "standard" | "hardened") => {
            let v: serde_json::Value = parse(path, 65536)?;
            if v.get("mode").and_then(|x| x.as_str()) != Some(cfg.security.as_str()) {
                return Err("Witness mode does not match project".into());
            }
            Some(path.clone())
        }
        _ => return Err("managed Witness configuration required or unexpected".into()),
    };
    Ok(Checked {
        project: cfg,
        entry,
        root,
        source,
        engine: e,
        witness,
    })
}
#[cfg(target_os = "linux")]
pub fn command(cmd: &str, policy: &Path, project: &Path) -> Result<(), String> {
    use std::os::unix::process::CommandExt;
    let c = inspect(policy, project)?;
    match cmd {
        "project-check" => {
            println!(
                "UN0_PROJECT_CHECK_OK engine={} language={} security={}",
                c.engine.version, LANGUAGE, c.project.security
            );
            Ok(())
        }
        "project-run" => {
            let mut child = std::process::Command::new(&c.engine.path);
            child
                .env_clear()
                .arg("project-serve")
                .arg(policy)
                .arg(project);
            if let Some(p) = c.witness {
                child.env("UN0_WITNESS_POLICY", p);
            }
            Err(format!("managed engine start failed: {}", child.exec()))
        }
        "project-serve" => {
            if c.engine.version != env!("CARGO_PKG_VERSION")
                || std::env::current_exe().map_err(|_| "current engine unavailable")?
                    != c.engine.path
            {
                return Err("running engine does not match signed engine".into());
            }
            if std::env::var_os("UN0_WITNESS_POLICY").map(PathBuf::from) != c.witness {
                return Err("unexpected Witness environment".into());
            }
            let root = crate::registry::Root::open(&c.root)?;
            let guard = root.authorization_fence()?;
            let tenant = root.tenant(&c.project.tenant)?;
            tenant.require_legacy_backend()?;
            tenant.identity.store.snapshot()?;
            tenant.data.snapshot()?;
            let app = crate::app::Applications::new(c.source, tenant.data)?;
            app.initialize()?;
            drop(guard);
            crate::http::serve(root, c.project.tenant, tenant.identity, app, c.project.port)
        }
        _ => Err("unknown managed project command".into()),
    }
}
#[cfg(not(target_os = "linux"))]
pub fn command(_cmd: &str, _policy: &Path, _project: &Path) -> Result<(), String> {
    Err("managed project mode requires Linux trusted path verification; Windows ACL acceptance pending".into())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn header_is_explicit_and_fail_closed() {
        assert_eq!(source_body("page \"x\"", false).unwrap(), "page \"x\"\n");
        let s = "language \"1.0\"\ncapability database\ndeny filesystem\npage \"x\"";
        assert!(un0_core::parse(&source_body(s, true).unwrap()).is_ok());
        let classic = "language \"1.0\";\ncapability database;\ndeny filesystem;\npage \"x\";";
        assert!(un0_core::parse(&source_body(classic, true).unwrap()).is_ok());
        assert!(source_body("language \"1.0\";;\ncapability database;",true).is_err());
        assert!(source_body(&format!("#{}\n{}", "x".repeat(65536),classic),true).is_err());
        for s in [
            "language \"2.0\"\ncapability database",
            "language \"1.0\"\ncapability network",
            "language \"1.0\"\ncapability database\ncapability database",
            "language \"1.0\"",
            "page \"x\"",
        ] {
            assert!(source_body(s, true).is_err());
        }
    }
}
