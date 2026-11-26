//! Per-tenant key isolation and persisted tenant registry.
//! Operator-controlled root: one encrypted registry, one independent 256-bit key per tenant.
use crate::{
    dos::{Change, Database},
    identity::{Identity, valid_name},
};
use fs2::FileExt;
use rand::{RngCore, rngs::OsRng};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;
pub struct Root {
    pub base: PathBuf,
    registry: Database,
}
pub struct Tenant {
    pub identity: Identity,
    pub data: Database,
    pub tenant: String,
    pub base: PathBuf,
}
fn private_dir(path: &Path) -> Result<(), String> {
    let builder = fs::DirBuilder::new();
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder=builder;
        builder.mode(0o700);
        builder
    };
    builder
        .create(path)
        .map_err(|e| format!("private directory creation failed: {e}"))?;
    Ok(())
}
fn new_key(path: &Path) -> Result<[u8; 32], String> {
    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut fd = opts
        .open(path)
        .map_err(|e| format!("secret key already exists or unsafe: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fd.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| e.to_string())?;
    }
    fd.write_all(&key)
        .and_then(|_| fd.sync_all())
        .map_err(|e| e.to_string())?;
    Ok(key)
}
pub(crate) fn read_key(path: &Path) -> Result<[u8; 32], String> {
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() != 32 {
        return Err("invalid tenant key metadata".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if meta.permissions().mode() & 0o077 != 0 || meta.uid() != unsafe { libc::geteuid() } {
            return Err("tenant key permissions or owner invalid".into());
        }
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let fd = options.open(path).map_err(|_| "key open failed")?;
    let opened = fd.metadata().map_err(|_| "key metadata failed")?;
    if !opened.is_file() || opened.len() != 32 {
        return Err("invalid opened key".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.uid() != unsafe { libc::geteuid() }
            || opened.mode() & 0o077 != 0
            || opened.ino() != meta.ino()
            || opened.dev() != meta.dev()
        {
            return Err("key changed or permissions unsafe".into());
        }
    }
    let mut bytes = Zeroizing::new(Vec::new());
    fd.take(33)
        .read_to_end(&mut bytes)
        .map_err(|_| "key read failed")?;
    if bytes.len() != 32 {
        return Err("invalid key length".into());
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(key)
}
pub(crate) fn tenant_key_names(
    data: &std::collections::BTreeMap<String, String>,
    tenant: &str,
) -> Result<(String, String), String> {
    match data
        .get(&format!("key-layout/{tenant}"))
        .map(String::as_str)
    {
        Some("split-v1") => Ok((format!("{tenant}.users.key"), format!("{tenant}.key"))),
        None => Ok((format!("{tenant}.key"), format!("{tenant}.key"))),
        _ => Err("unknown tenant key layout".into()),
    }
}
impl Root {
    /// Process-wide and cross-process authorization fence. Held until the
    /// protected application commit or administrator mutation has finished.
    /// All supported Runtime and CLI writers cooperate. Never remove lock file.
    pub fn authorization_fence(&self) -> Result<File, String> {
        let path = self.base.join("authorization.lock");
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let f = opts
            .open(&path)
            .map_err(|_| "authorization fence unavailable")?;
        let m = f.metadata().map_err(|_| "authorization fence metadata")?;
        if !m.is_file() {
            return Err("invalid authorization fence".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 || m.nlink() != 1 {
                return Err("unsafe authorization fence".into());
            }
        }
        f.try_lock_exclusive()
            .map_err(|_| "authorization fence busy; retry")?;
        Ok(f)
    }
    pub fn create(base: &Path) -> Result<(), String> {
        if !base.is_absolute() || base.exists() {
            return Err("new absolute private directory required".into());
        }
        private_dir(base)?;
        private_dir(&base.join("secrets"))?;
        private_dir(&base.join("tenants"))?;
        let key = new_key(&base.join("secrets").join("registry.key"))?;
        Database::init(&base.join("registry.d0s"), &key)
    }
    pub fn open(base: &Path) -> Result<Self, String> {
        if !base.is_absolute() {
            return Err("absolute directory required".into());
        }
        let meta = fs::symlink_metadata(base).map_err(|e| e.to_string())?;
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return Err("invalid root directory".into());
        }
        let key = read_key(&base.join("secrets").join("registry.key"))?;
        let registry = Database::from_secret(base.join("registry.d0s"), &key)?;
        registry.snapshot()?;
        Ok(Self {
            base: base.to_path_buf(),
            registry,
        })
    }
    pub fn create_tenant(&self, tenant: &str) -> Result<(), String> {
        if !valid_name(tenant) {
            return Err("invalid tenant name".into());
        }
        if self
            .registry
            .snapshot()?
            .contains_key(&format!("tenant/{tenant}"))
        {
            return Err("tenant already exists".into());
        }
        let dir = self.base.join("tenants").join(tenant);
        private_dir(&dir)?;
        let secret_dir = self.base.join("secrets");
        let app_key = Zeroizing::new(new_key(&secret_dir.join(format!("{tenant}.key")))?);
        let users_key = Zeroizing::new(new_key(&secret_dir.join(format!("{tenant}.users.key")))?);
        Database::init(&dir.join("users.d0s"), &users_key)?;
        Database::init(&dir.join("app.d0s"), &app_key)?;
        self.registry.transact_if(|data| {
            let marker = format!("tenant/{tenant}");
            if data.contains_key(&marker) {
                return Err("tenant already registered".into());
            }
            Ok(vec![
                Change::Put(marker, "enabled".into()),
                Change::Put(format!("key-layout/{tenant}"), "split-v1".into()),
            ])
        })
    }
    pub fn active(&self, tenant: &str) -> Result<bool, String> {
        if !valid_name(tenant) {
            return Ok(false);
        }
        Ok(self
            .registry
            .snapshot()?
            .get(&format!("tenant/{tenant}"))
            .map(String::as_str)
            == Some("enabled"))
    }
    pub fn disable_tenant(&self, tenant: &str) -> Result<(), String> {
        if !valid_name(tenant) {
            return Err("invalid tenant".into());
        }
        self.registry.transact_if(|data| {
            let marker = format!("tenant/{tenant}");
            if !data.contains_key(&marker) {
                return Err("missing tenant".into());
            }
            Ok(vec![Change::Put(marker, "disabled".into())])
        })
    }
    pub fn tenant(&self, tenant: &str) -> Result<Tenant, String> {
        if !self.active(tenant)? {
            return Err("tenant disabled or absent".into());
        }
        let dir = self.base.join("tenants").join(tenant);
        let meta = fs::symlink_metadata(&dir).map_err(|e| e.to_string())?;
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return Err("unsafe tenant directory".into());
        }
        let (users, app) = tenant_key_names(&self.registry.snapshot()?, tenant)?;
        let split = users != app;
        let users_key = Zeroizing::new(read_key(&self.base.join("secrets").join(users))?);
        let app_key = Zeroizing::new(read_key(&self.base.join("secrets").join(app))?);
        if split && users_key[..] == app_key[..] {
            return Err("split tenant keys must differ".into());
        }
        let identity = Identity::new(
            tenant.into(),
            Database::from_secret(dir.join("users.d0s"), &users_key[..])?,
        )?;
        let data = Database::from_secret(dir.join("app.d0s"), &app_key[..])?;
        Ok(Tenant {
            identity,
            data,
            tenant: tenant.into(),
            base: dir,
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn auth_fence_and_key_separation() {
        let base = std::env::temp_dir().join(format!("un0-fence-{:016x}", rand::random::<u64>()));
        Root::create(&base).unwrap();
        let a = Root::open(&base).unwrap();
        let b = Root::open(&base).unwrap();
        a.create_tenant("tenant01").unwrap();
        a.create_tenant("tenant02").unwrap();
        let guard = a.authorization_fence().unwrap();
        assert!(b.authorization_fence().is_err());
        drop(guard);
        let guard = b.authorization_fence().unwrap();
        assert!(a.authorization_fence().is_err());
        drop(guard);
        let keys = [
            "tenant01.key",
            "tenant01.users.key",
            "tenant02.key",
            "tenant02.users.key",
        ];
        for (i, name) in keys.iter().enumerate() {
            let k = read_key(&base.join("secrets").join(name)).unwrap();
            for other in keys.iter().skip(i + 1) {
                assert_ne!(k, read_key(&base.join("secrets").join(other)).unwrap());
            }
            for (j, rel) in [
                "tenant01/app.d0s",
                "tenant01/users.d0s",
                "tenant02/app.d0s",
                "tenant02/users.d0s",
            ]
            .iter()
            .enumerate()
            {
                let db = Database::from_secret(base.join("tenants").join(rel), &k).unwrap();
                assert_eq!(db.snapshot().is_ok(), i == j);
            }
        }
        let users = base.join("secrets/tenant01.users.key");
        let backup = base.join("secrets/tenant01.users.saved");
        fs::rename(&users, &backup).unwrap();
        assert!(a.tenant("tenant01").is_err());
        fs::copy(base.join("secrets/tenant01.key"), &users).unwrap();
        assert!(a.tenant("tenant01").is_err());
        fs::remove_file(users).unwrap();
        fs::remove_dir_all(base).unwrap();
    }
    #[test]
    fn persisted_registry_prohibits_cross_tenant_and_disabling() {
        let base = std::env::temp_dir().join(format!("un0-root-{:016x}", rand::random::<u64>()));
        Root::create(&base).unwrap();
        let store = Root::open(&base).unwrap();
        store.create_tenant("tenant01").unwrap();
        store.create_tenant("tenant02").unwrap();
        let a = store.tenant("tenant01").unwrap();
        let b = store.tenant("tenant02").unwrap();
        a.data
            .transact(vec![Change::Put("app/secret".into(), "A".into())])
            .unwrap();
        assert!(b.data.snapshot().unwrap().get("app/secret").is_none());
        assert_ne!(
            fs::read(base.join("secrets/tenant01.key")).unwrap(),
            fs::read(base.join("secrets/tenant02.key")).unwrap()
        );
        store.disable_tenant("tenant01").unwrap();
        drop(store);
        let loaded = Root::open(&base).unwrap();
        assert!(!loaded.active("tenant01").unwrap());
        assert!(loaded.tenant("tenant01").is_err());
        assert!(loaded.tenant("tenant02").is_ok());
        fs::remove_dir_all(base).unwrap();
    }
}

impl Tenant {
    #[cfg(feature="d0s-v4-lab")]
    pub(crate) fn catalog_binding(&self,transferred:bool)->Result<String,String>{
        use sha2::{Digest,Sha256};
        use std::io::Read;
        let lab=self.base.join("d0s-v4-lab");
        let lm=fs::symlink_metadata(&lab).map_err(|_|"catalog layout missing")?;
        if !lm.is_dir()||lm.file_type().is_symlink(){return Err("catalog layout type".into());}
        let p=lab.join(if transferred{"catalog-transfer.json"}else{"catalog.json"});
        let m=fs::symlink_metadata(&p).map_err(|_|"catalog config missing")?;
        if !m.is_file()||m.file_type().is_symlink()||m.len()>32768{return Err("catalog config type or size".into());}
        let mut raw=Vec::new();
        File::open(&p).map_err(|_|"catalog config open")?.take(32769).read_to_end(&mut raw).map_err(|_|"catalog config read")?;
        if raw.is_empty()||raw.len()>32768{return Err("catalog config size".into());}
        Ok(format!("{}:{}",if transferred{"transfer-v1"}else{"flat-v1"},hex::encode(Sha256::digest(&raw))))
    }
    pub(crate) fn require_legacy_backend(&self)->Result<(),String>{
        self.data.require_unclaimed_backend()?;
        match fs::symlink_metadata(self.base.join("catalog-recovery-required")){
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
            _=>return Err("catalog recovery required; legacy serving blocked".into()),
        }
        match fs::symlink_metadata(self.base.join("d0s-v4-lab")){
            Ok(_)=>Err("lab tenant requires explicit lab serve command".into()),
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(()),
            Err(_)=>Err("cannot verify tenant backend selection".into()),
        }
    }
}
