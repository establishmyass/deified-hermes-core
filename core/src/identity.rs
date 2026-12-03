//! The owner's identity: passkey registration and login (WebAuthn, checked by webauthn-rs), and the
//! login tokens that channels pass on every call. V1 has one owner.

use crate::config::IdentityConfig;
use crate::store::{Store, now_ms};
use anyhow::{Context, Result, anyhow, bail, ensure};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use webauthn_rs::prelude::*;

/// How long a begun registration or login stays valid.
const CEREMONY_TTL: Duration = Duration::from_secs(300);
/// Begun ceremonies held at once; anyone can begin a login, so this bounds the memory they can claim.
const MAX_CEREMONIES: usize = 64;
const LOGIN_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1000;

/// An authentication failure, as opposed to an internal error.
#[derive(Debug)]
pub struct Denied(pub String);

impl std::fmt::Display for Denied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Denied {}

fn denied(msg: impl Into<String>) -> anyhow::Error {
    Denied(msg.into()).into()
}

enum Ceremony {
    Register {
        user: Uuid,
        state: PasskeyRegistration,
    },
    Login(PasskeyAuthentication),
}

/// A fresh login. The token goes to the channel once; the store keeps only its hash.
pub struct Login {
    pub token: String,
    /// Unix milliseconds.
    pub expires_at: i64,
}

pub struct Identity {
    webauthn: Webauthn,
    /// Required to register the first passkey; None once one exists.
    setup_code: Mutex<Option<String>>,
    /// Begun ceremonies by id; each finishes at most once.
    ceremonies: Mutex<HashMap<String, (Ceremony, Instant)>>,
}

impl Identity {
    pub fn new(cfg: &IdentityConfig, store: &Store) -> Result<Self> {
        let origin = Url::parse(&cfg.origin)
            .with_context(|| format!("[identity] origin {:?}", cfg.origin))?;
        let webauthn = WebauthnBuilder::new(&cfg.rp_id, &origin)
            .and_then(|b| b.rp_name("Deified Hermes").build())
            .map_err(|e| {
                anyhow!(
                    "[identity] rp_id {:?} must be a domain name (not an IP address) equal to or a parent of the host of origin {:?}: {e}",
                    cfg.rp_id,
                    cfg.origin
                )
            })?;
        let setup_code = match store.has_credentials()? {
            true => None,
            false => Some(new_setup_code()?),
        };
        Ok(Self {
            webauthn,
            setup_code: Mutex::new(setup_code),
            ceremonies: Mutex::default(),
        })
    }

    /// The one-time code that registering the first passkey needs; None once a passkey exists.
    pub fn setup_code(&self) -> Option<String> {
        self.setup_code.lock().unwrap().clone()
    }

    pub fn registered(&self) -> bool {
        self.setup_code.lock().unwrap().is_none()
    }

    /// Starts registering the owner's passkey. Needs the setup code.
    pub fn register_begin(&self, code: &str) -> Result<(String, CreationChallengeResponse)> {
        let expected = self
            .setup_code()
            .ok_or_else(|| denied("a passkey is already registered"))?;
        ensure!(
            same(&code.trim().to_ascii_lowercase(), &expected),
            Denied("wrong setup code".into())
        );
        let user = Uuid::now_v7();
        let (options, state) = self
            .webauthn
            .start_passkey_registration(user, "owner", "Owner", None)?;
        let id = self.stash(Ceremony::Register { user, state })?;
        Ok((id, options))
    }

    /// Stores the new passkey, retires the setup code and logs the owner in.
    pub fn register_finish(
        &self,
        store: &Store,
        ceremony: &str,
        credential: &RegisterPublicKeyCredential,
    ) -> Result<Login> {
        let Ceremony::Register { user, state } = self.take(ceremony)? else {
            bail!(Denied("not a registration".into()))
        };
        let passkey = self
            .webauthn
            .finish_passkey_registration(credential, &state)
            .map_err(|e| denied(format!("passkey rejected: {e}")))?;
        let user = user.to_string();
        let mut setup = self.setup_code.lock().unwrap();
        ensure!(
            setup.is_some(),
            Denied("a passkey is already registered".into())
        );
        store.put_credential(passkey.cred_id(), &user, &serde_json::to_string(&passkey)?)?;
        *setup = None;
        drop(setup);
        self.issue_login(store, &user)
    }

    pub fn login_begin(&self, store: &Store) -> Result<(String, RequestChallengeResponse)> {
        let passkeys = store
            .passkeys()?
            .iter()
            .map(|p| serde_json::from_str(p))
            .collect::<Result<Vec<Passkey>, _>>()?;
        ensure!(
            !passkeys.is_empty(),
            Denied("no passkey is registered yet".into())
        );
        let (options, state) = self.webauthn.start_passkey_authentication(&passkeys)?;
        let id = self.stash(Ceremony::Login(state))?;
        Ok((id, options))
    }

    pub fn login_finish(
        &self,
        store: &Store,
        ceremony: &str,
        credential: &PublicKeyCredential,
    ) -> Result<Login> {
        let Ceremony::Login(state) = self.take(ceremony)? else {
            bail!(Denied("not a login".into()))
        };
        let result = self
            .webauthn
            .finish_passkey_authentication(credential, &state)
            .map_err(|e| denied(format!("passkey rejected: {e}")))?;
        let (user, stored) = store
            .credential(result.cred_id())?
            .ok_or_else(|| denied("unknown passkey"))?;
        let mut passkey: Passkey = serde_json::from_str(&stored)?;
        if passkey.update_credential(&result) == Some(true) {
            store.put_credential(result.cred_id(), &user, &serde_json::to_string(&passkey)?)?;
        }
        self.issue_login(store, &user)
    }

    /// The user a login token belongs to, and when the login expires (Unix ms).
    pub fn user(&self, store: &Store, token: &str) -> Result<(String, i64)> {
        store
            .login_user(&hash(token))?
            .ok_or_else(|| denied("not logged in"))
    }

    pub fn logout(&self, store: &Store, token: &str) -> Result<()> {
        store.remove_login(&hash(token))
    }

    /// Logs `user` in without a ceremony. No channel method reaches this; tests do.
    pub fn issue_login(&self, store: &Store, user: &str) -> Result<Login> {
        let token = hex(&random::<32>()?);
        let expires_at = now_ms() + LOGIN_TTL_MS;
        store.add_login(&hash(&token), user, expires_at)?;
        Ok(Login { token, expires_at })
    }

    fn stash(&self, ceremony: Ceremony) -> Result<String> {
        let mut all = self.ceremonies.lock().unwrap();
        all.retain(|_, (_, at)| at.elapsed() < CEREMONY_TTL);
        ensure!(
            all.len() < MAX_CEREMONIES,
            "too many sign-ins in progress; try again in a few minutes"
        );
        let id = hex(&random::<16>()?);
        all.insert(id.clone(), (ceremony, Instant::now()));
        Ok(id)
    }

    fn take(&self, id: &str) -> Result<Ceremony> {
        match self.ceremonies.lock().unwrap().remove(id) {
            Some((c, at)) if at.elapsed() < CEREMONY_TTL => Ok(c),
            _ => Err(denied("sign-in expired; start again")),
        }
    }
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|e| anyhow!("no system randomness: {e}"))?;
    Ok(bytes)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hash(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

/// 64 random bits, as four groups of four hex digits.
fn new_setup_code() -> Result<String> {
    let h = hex(&random::<8>()?);
    Ok(format!(
        "{}-{}-{}-{}",
        &h[..4],
        &h[4..8],
        &h[8..12],
        &h[12..]
    ))
}

/// Compares in constant time, so response timing can't reveal how much of a guess was right.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0, |acc, (x, y)| acc | (x ^ y))
            == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_denied(r: Result<impl Sized>) -> bool {
        r.err().is_some_and(|e| e.is::<Denied>())
    }

    #[test]
    fn rejects_ip_rp_id() {
        let store = Store::open_in_memory().unwrap();
        let ip = IdentityConfig {
            rp_id: "127.0.0.1".into(),
            origin: "http://127.0.0.1:7878".into(),
        };
        assert!(Identity::new(&ip, &store).is_err());
    }

    #[test]
    fn setup_code_gates_registration_and_logins_expire_on_logout() {
        let store = Store::open_in_memory().unwrap();
        let id = Identity::new(&IdentityConfig::default(), &store).unwrap();
        let code = id.setup_code().unwrap();
        assert_eq!(code.len(), 19);
        assert!(!id.registered());

        assert!(is_denied(id.register_begin("0000-0000-0000-0000")));
        let (ceremony, options) = id
            .register_begin(&format!(" {} ", code.to_uppercase()))
            .unwrap();
        let options = serde_json::to_value(options).unwrap();
        assert_eq!(options["publicKey"]["rp"]["id"], "localhost");
        // A ceremony is one-shot, whether or not it succeeds.
        let bogus: RegisterPublicKeyCredential = serde_json::from_value(serde_json::json!({
            "id": "AA", "rawId": "AA", "type": "public-key",
            "response": {"attestationObject": "AA", "clientDataJSON": "AA"}
        }))
        .unwrap();
        assert!(is_denied(id.register_finish(&store, &ceremony, &bogus)));
        assert!(is_denied(id.register_finish(&store, &ceremony, &bogus)));
        assert!(
            id.setup_code().is_some(),
            "a failed registration keeps the code"
        );
        assert!(
            is_denied(id.login_begin(&store)),
            "nothing to log in with yet"
        );

        let login = id.issue_login(&store, "u1").unwrap();
        assert_eq!(
            id.user(&store, &login.token).unwrap(),
            ("u1".into(), login.expires_at)
        );
        assert!(is_denied(id.user(&store, "forged")));
        id.logout(&store, &login.token).unwrap();
        assert!(is_denied(id.user(&store, &login.token)));

        store.add_login(&hash("old"), "u1", now_ms() - 1).unwrap();
        assert!(is_denied(id.user(&store, "old")), "expired login accepted");
    }
}
