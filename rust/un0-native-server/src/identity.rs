//! Native Rust persistent tenant-scoped identities: Argon2id + replay-proof TOTP.
use crate::dos::{Change, Data, Database};
use argon2::{
    Argon2,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
};
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};
type HmacSha1 = Hmac<Sha1>;

fn unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn key(user: &str) -> String {
    format!("identity/user/{user}")
}
pub fn valid_name(s: &str) -> bool {
    (3..=31).contains(&s.len())
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}
fn random_hex(n: usize) -> String {
    let mut raw = vec![0u8; n];
    OsRng.fill_bytes(&mut raw);
    hex::encode(raw)
}
pub fn code(secret: &[u8], step: u64) -> String {
    let mut mac = <HmacSha1 as Mac>::new_from_slice(secret).expect("HMAC");
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let n = (digest[19] & 0x0f) as usize;
    format!(
        "{:06}",
        (u32::from_be_bytes(digest[n..n + 4].try_into().unwrap()) & 0x7fff_ffff) % 1_000_000
    )
}
fn current_step() -> u64 {
    unix() / 30
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct User {
    tenant: String,
    username: String,
    role: String,
    password_hash: String,
    totp_hex: String,
    disabled: bool,
    revision: u64,
    last_totp_step: u64,
}
#[derive(Clone)]
struct Session {
    user: String,
    revision: u64,
    expires: u64,
    csrf: String,
}
pub struct Identity {
    tenant: String,
    pub store: Database,
    sessions: Mutex<HashMap<String, Session>>,
}
fn audit(state: &Data, action: &str, user: &str) -> Result<Vec<Change>, String> {
    let key = "identity/meta/audit".to_owned();
    let seq = state
        .get(&key)
        .map(|n| n.parse::<u32>())
        .transpose()
        .map_err(|_| "corrupt identity audit number")?
        .unwrap_or(0)
        .checked_add(1)
        .ok_or("identity audit overflow")?;
    if seq > 1_000_000 {
        return Err("identity audit quota exceeded".into());
    }
    Ok(vec![
        Change::Put(key, seq.to_string()),
        Change::Put(
            format!("identity/audit/{}", ((seq - 1) % 32) + 1),
            serde_json::json!({"sequence":seq,"action":action,"user":user,
                "time":unix()})
            .to_string(),
        ),
    ])
}
impl Identity {
    pub fn new(tenant: String, store: Database) -> Result<Self, String> {
        if !valid_name(&tenant) {
            return Err("invalid tenant".into());
        }
        Ok(Self {
            tenant,
            store,
            sessions: Mutex::new(HashMap::new()),
        })
    }
    fn fetch(&self, user: &str) -> Result<Option<User>, String> {
        if !valid_name(user) {
            return Ok(None);
        }
        let snapshot = self.store.snapshot()?;
        snapshot
            .get(&key(user))
            .map(|v| serde_json::from_str(v).map_err(|_| "invalid identity record".into()))
            .transpose()
    }
    pub fn enroll(&self, user: &str, password: &str, role: &str) -> Result<String, String> {
        if !valid_name(user)
            || password.len() < 16
            || password.len() > 128
            || !matches!(role, "viewer" | "editor" | "owner")
        {
            return Err("invalid identity enrollment".into());
        }
        let salt = SaltString::generate(&mut OsRng);
        let digest = Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map_err(|_| "password KDF failed")?
            .to_string();
        let mut secret = [0u8; 20];
        OsRng.fill_bytes(&mut secret);
        let record = User {
            tenant: self.tenant.clone(),
            username: user.into(),
            role: role.into(),
            password_hash: digest,
            totp_hex: hex::encode(secret),
            disabled: false,
            revision: 1,
            last_totp_step: 0,
        };
        self.store.transact_if(|state| {
            if state.contains_key(&key(user)) {
                return Err("existing identity cannot be replaced".into());
            }
            let mut changes = vec![Change::Put(
                key(user),
                serde_json::to_string(&record).map_err(|_| "user encoding failed")?,
            )];
            changes.extend(audit(state, "enroll", user)?);
            Ok(changes)
        })?;
        Ok(BASE32_NOPAD.encode(&secret))
    }
    pub fn change_role(&self, user: &str, role: &str) -> Result<(), String> {
        if !valid_name(user) || !matches!(role, "viewer" | "editor" | "owner") {
            return Err("invalid role/user".into());
        }
        self.store.transact_if(|state| {
            let old = state.get(&key(user)).ok_or("identity not found")?;
            let mut record: User =
                serde_json::from_str(old).map_err(|_| "invalid identity record")?;
            record.role = role.into();
            record.revision = record
                .revision
                .checked_add(1)
                .ok_or("identity revision overflow")?;
            let mut changes = vec![Change::Put(
                key(user),
                serde_json::to_string(&record).map_err(|_| "role encoding failed")?,
            )];
            changes.extend(audit(state, "role_change", user)?);
            Ok(changes)
        })
    }
    pub fn disable(&self, user: &str) -> Result<(), String> {
        if !valid_name(user) {
            return Err("invalid identity".into());
        }
        self.store.transact_if(|state| {
            let old = state.get(&key(user)).ok_or("identity not found")?;
            let mut record: User =
                serde_json::from_str(old).map_err(|_| "invalid identity record")?;
            record.disabled = true;
            record.revision = record
                .revision
                .checked_add(1)
                .ok_or("identity revision overflow")?;
            let mut changes = vec![Change::Put(
                key(user),
                serde_json::to_string(&record).map_err(|_| "user encoding failed")?,
            )];
            changes.extend(audit(state, "disable", user)?);
            Ok(changes)
        })
    }
    pub fn login(&self, user: &str, password: &str, totp: &str) -> Result<Option<String>, String> {
        if !valid_name(user)
            || password.len() > 128
            || totp.len() != 6
            || !totp.bytes().all(|b| b.is_ascii_digit())
        {
            return Ok(None);
        }
        let record = match self.fetch(user)? {
            Some(v) => v,
            None => return Ok(None),
        };
        if record.disabled || record.tenant != self.tenant {
            return Ok(None);
        }
        let digest =
            PasswordHash::new(&record.password_hash).map_err(|_| "invalid password hash")?;
        if Argon2::default()
            .verify_password(password.as_bytes(), &digest)
            .is_err()
        {
            return Ok(None);
        }
        let secret = hex::decode(&record.totp_hex).map_err(|_| "invalid totp secret")?;
        if secret.len() != 20 {
            return Err("invalid totp".into());
        }
        let step = current_step();
        let mut matched = None;
        for candidate in [step.saturating_sub(1), step, step + 1] {
            if candidate > record.last_totp_step
                && subtle::ConstantTimeEq::ct_eq(
                    code(&secret, candidate).as_bytes(),
                    totp.as_bytes(),
                )
                .unwrap_u8()
                    == 1
            {
                matched = Some(candidate);
            }
        }
        let selected = match matched {
            Some(n) => n,
            None => return Ok(None),
        };
        let written = self.store.transact_if(|state| {
            let stored = state.get(&key(user)).ok_or("login_rejected")?;
            let mut fresh: User =
                serde_json::from_str(stored).map_err(|_| "invalid identity record")?;
            // Account revision, password hash, role and token step all checked
            // UNDER the write lock: concurrent revocation cannot be overwritten.
            if fresh.disabled
                || fresh.tenant != self.tenant
                || fresh.revision != record.revision
                || fresh.password_hash != record.password_hash
                || fresh.role != record.role
                || selected <= fresh.last_totp_step
            {
                return Err("login_rejected".into());
            }
            fresh.last_totp_step = selected;
            let mut changes = vec![Change::Put(
                key(user),
                serde_json::to_string(&fresh).map_err(|_| "totp state encoding failed")?,
            )];
            changes.extend(audit(state, "login_success", user)?);
            Ok(changes)
        });
        if matches!(written,Err(ref e) if e=="login_rejected") {
            return Ok(None);
        }
        written?;
        let token = random_hex(32);
        let session = Session {
            user: user.into(),
            revision: record.revision,
            expires: unix() + 900,
            csrf: random_hex(32),
        };
        let mut sessions = self.sessions.lock().map_err(|_| "sessions poisoned")?;
        sessions.retain(|_, v| v.expires > unix());
        if sessions.len() >= 128 {
            return Err("session quota".into());
        }
        sessions.insert(token.clone(), session);
        Ok(Some(token))
    }
    pub fn authenticate(&self, token: &str) -> Result<Option<(String, String)>, String> {
        if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(None);
        }
        let sessions = self.sessions.lock().map_err(|_| "sessions poisoned")?;
        let sess = match sessions.get(token) {
            Some(v) => v.clone(),
            None => return Ok(None),
        };
        drop(sessions);
        if sess.expires <= unix() {
            return Ok(None);
        }
        let fresh = match self.fetch(&sess.user)? {
            Some(v) => v,
            None => return Ok(None),
        };
        if fresh.disabled || fresh.revision != sess.revision || fresh.tenant != self.tenant {
            return Ok(None);
        }
        Ok(Some((sess.user, fresh.role)))
    }
    pub fn csrf(&self, token: &str) -> Result<Option<String>, String> {
        if self.authenticate(token)?.is_none() {
            return Ok(None);
        }
        let mut sessions = self.sessions.lock().map_err(|_| "sessions poisoned")?;
        let s = sessions.get_mut(token).ok_or("expired session")?;
        s.csrf = random_hex(32);
        Ok(Some(s.csrf.clone()))
    }
    pub fn verify_csrf(&self, token: &str, proof: &str) -> bool {
        if self.authenticate(token).ok().flatten().is_none() {
            return false;
        }
        let Ok(sessions) = self.sessions.lock() else {
            return false;
        };
        let Some(s) = sessions.get(token) else {
            return false;
        };
        proof.len() == 64
            && subtle::ConstantTimeEq::ct_eq(proof.as_bytes(), s.csrf.as_bytes()).unwrap_u8() == 1
    }
    pub fn logout(&self, token: &str) {
        if let Ok(mut sessions) = self.sessions.lock() {
            sessions.remove(token);
        }
    }
    pub fn tenant(&self) -> &str {
        &self.tenant
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn persisted_role_and_totp_replay_rejection() {
        let base = std::env::temp_dir().join(format!("un0-identity-{}", rand::random::<u64>()));
        std::fs::create_dir(&base).unwrap();
        let path = base.join("users.d0s");
        let key = [8u8; 32];
        Database::init(&path, &key).unwrap();
        let identity = Identity::new(
            "tenant01".into(),
            Database::from_secret(path.clone(), &key).unwrap(),
        )
        .unwrap();
        let secret = identity
            .enroll("alice", "synthetic-test-long-password", "viewer")
            .unwrap();
        assert_eq!(secret.len(), 32);
        let otp = code(
            &BASE32_NOPAD.decode(secret.as_bytes()).unwrap(),
            current_step(),
        );
        assert!(
            identity
                .login("alice", "wrong-password", &otp)
                .unwrap()
                .is_none()
        );
        let token = identity
            .login("alice", "synthetic-test-long-password", &otp)
            .unwrap()
            .unwrap();
        assert!(identity.authenticate(&token).unwrap().is_some());
        assert!(
            identity
                .login("alice", "synthetic-test-long-password", &otp)
                .unwrap()
                .is_none()
        );
        identity.change_role("alice", "editor").unwrap();
        assert!(identity.authenticate(&token).unwrap().is_none());
        identity.disable("alice").unwrap();
        assert!(identity.fetch("alice").unwrap().unwrap().disabled);
        assert!(
            identity
                .store
                .snapshot()
                .unwrap()
                .contains_key("identity/meta/audit")
        );
        drop(identity);
        let again = Identity::new(
            "tenant01".into(),
            Database::from_secret(path, &key).unwrap(),
        )
        .unwrap();
        assert_eq!(again.fetch("alice").unwrap().unwrap().role, "editor");
        std::fs::remove_dir_all(base).unwrap();
    }
}
