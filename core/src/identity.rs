//! The owner's identity: a password, optional two-factor codes (TOTP, RFC 6238), and the login
//! tokens that channels pass on every call. V1 has one owner.

use crate::store::{Store, now_ms};
use anyhow::{Result, anyhow, bail, ensure};
use argon2::password_hash::Error as HashError;
use argon2::{Argon2, PasswordHasher, PasswordVerifier};
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The owner's user id. It never changes, so resetting the password keeps their sessions.
pub const OWNER: &str = "owner";
const LOGIN_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1000;
const MIN_PASSWORD_CHARS: usize = 12;
/// At most this many failed checks of a password, 2FA code or setup code in any FAILURE_WINDOW.
const MAX_FAILURES: usize = 5;
const FAILURE_WINDOW: Duration = Duration::from_secs(60);
const TOTP_STEP_SECS: u64 = 30;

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

/// 2FA is on and a login came without a code. The channel asks the owner for one.
#[derive(Debug)]
pub struct CodeRequired;

impl std::fmt::Display for CodeRequired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("enter the 6-digit code from your authenticator app")
    }
}

impl std::error::Error for CodeRequired {}

/// A fresh login. The token goes to the channel once; the store keeps only its hash.
pub struct Login {
    pub token: String,
    /// Unix milliseconds.
    pub expires_at: i64,
}

pub struct Identity {
    /// Required to set the owner's password; None once it is set.
    setup_code: Mutex<Option<String>>,
    /// The 2FA secret `totp_begin` showed last, until `totp_enable` confirms it.
    pending_totp: Mutex<Option<[u8; 20]>>,
    /// When the recent failed checks happened, oldest first.
    failures: Mutex<VecDeque<Instant>>,
}

impl Identity {
    pub fn new(store: &Store) -> Result<Self> {
        let setup_code = match store.owner()? {
            Some(_) => None,
            None => {
                // Without an owner no login is valid; any left over predate a reset.
                store.remove_logins()?;
                Some(new_setup_code()?)
            }
        };
        Ok(Self {
            setup_code: Mutex::new(setup_code),
            pending_totp: Mutex::default(),
            failures: Mutex::default(),
        })
    }

    /// The one-time code that setting the owner's password needs; None once it is set.
    pub fn setup_code(&self) -> Option<String> {
        self.setup_code.lock().unwrap().clone()
    }

    pub fn totp_enabled(&self, store: &Store) -> Result<bool> {
        Ok(store.owner()?.is_some_and(|o| o.totp_secret.is_some()))
    }

    /// Sets the owner's password, retires the setup code and logs the owner in.
    pub fn setup(&self, store: &Store, code: &str, password: &str) -> Result<Login> {
        ensure!(
            password.chars().count() >= MIN_PASSWORD_CHARS,
            "the password needs at least {MIN_PASSWORD_CHARS} characters"
        );
        self.throttled(|| {
            let mut setup = self.setup_code.lock().unwrap();
            let expected = setup
                .as_deref()
                .ok_or_else(|| denied("the owner's password is already set"))?;
            ensure!(
                same(&code.trim().to_ascii_lowercase(), expected),
                Denied("wrong setup code".into())
            );
            let hash = Argon2::default()
                .hash_password(password.as_bytes())
                .map_err(|e| anyhow!("hashing the password: {e}"))?;
            store.create_owner(&hash.to_string())?;
            *setup = None;
            Ok(())
        })?;
        self.issue_login(store, OWNER)
    }

    /// Logs the owner in. With 2FA on, `code` is the one their authenticator app shows.
    pub fn login(&self, store: &Store, password: &str, code: Option<&str>) -> Result<Login> {
        let owner = store
            .owner()?
            .ok_or_else(|| denied("no password is set yet"))?;
        // Asked before the password is checked, so the answer says nothing about the password.
        if owner.totp_secret.is_some() && code.is_none() {
            bail!(CodeRequired);
        }
        let totp = owner.totp_secret.as_deref().zip(code);
        self.throttled(|| check(store, &owner.password_hash, password, totp))?;
        self.issue_login(store, OWNER)
    }

    /// A new 2FA secret, as base32 to type in and as an otpauth:// URI for a QR code.
    /// Nothing is stored until `totp_enable` confirms it.
    pub fn totp_begin(&self, store: &Store) -> Result<(String, String)> {
        ensure!(!self.totp_enabled(store)?, "2FA is already on");
        let secret = random::<20>()?;
        *self.pending_totp.lock().unwrap() = Some(secret);
        let b32 = BASE32_NOPAD.encode(&secret);
        let uri =
            format!("otpauth://totp/Deified%20Hermes:owner?secret={b32}&issuer=Deified%20Hermes");
        Ok((b32, uri))
    }

    /// Turns 2FA on with the secret `totp_begin` showed last, given the password and a code from it.
    pub fn totp_enable(&self, store: &Store, password: &str, code: &str) -> Result<()> {
        let owner = store
            .owner()?
            .ok_or_else(|| anyhow!("no password is set yet"))?;
        ensure!(owner.totp_secret.is_none(), "2FA is already on");
        let secret = self
            .pending_totp
            .lock()
            .unwrap()
            .ok_or_else(|| anyhow!("start turning on 2FA again"))?;
        self.throttled(|| check(store, &owner.password_hash, password, Some((&secret, code))))?;
        store.set_totp_secret(Some(&secret))?;
        *self.pending_totp.lock().unwrap() = None;
        Ok(())
    }

    /// Turns 2FA off, given the password and a current code.
    pub fn totp_disable(&self, store: &Store, password: &str, code: &str) -> Result<()> {
        let owner = store
            .owner()?
            .ok_or_else(|| anyhow!("no password is set yet"))?;
        let secret = owner
            .totp_secret
            .ok_or_else(|| anyhow!("2FA is already off"))?;
        self.throttled(|| check(store, &owner.password_hash, password, Some((&secret, code))))?;
        store.set_totp_secret(None)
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

    /// Logs `user` in without checking anything. No channel method reaches this; tests do.
    pub fn issue_login(&self, store: &Store, user: &str) -> Result<Login> {
        let token = hex(&random::<32>()?);
        let expires_at = now_ms() + LOGIN_TTL_MS;
        store.add_login(&hash(&token), user, expires_at)?;
        Ok(Login { token, expires_at })
    }

    /// Runs `check` unless too many recent checks failed. A Denied result counts as a failure.
    fn throttled<T>(&self, check: impl FnOnce() -> Result<T>) -> Result<T> {
        // Held through the check, so concurrent guesses can't slip past the limit.
        let mut failures = self.failures.lock().unwrap();
        while failures
            .front()
            .is_some_and(|at| at.elapsed() >= FAILURE_WINDOW)
        {
            failures.pop_front();
        }
        if failures.len() >= MAX_FAILURES {
            let wait = FAILURE_WINDOW.saturating_sub(failures[0].elapsed());
            bail!(Denied(format!(
                "too many failed attempts; wait {} s",
                wait.as_millis().div_ceil(1000)
            )));
        }
        let result = check();
        if result.as_ref().is_err_and(|e| e.is::<Denied>()) {
            failures.push_back(Instant::now());
        }
        result
    }
}

/// Checks the password and, when given, a 2FA code from `secret`. Each code works once.
fn check(
    store: &Store,
    password_hash: &str,
    password: &str,
    totp: Option<(&[u8], &str)>,
) -> Result<()> {
    let password_ok = match Argon2::default().verify_password(password.as_bytes(), password_hash) {
        Ok(()) => true,
        Err(HashError::PasswordInvalid) => false,
        Err(e) => bail!("the stored password hash is unusable: {e}"),
    };
    let Some((secret, code)) = totp else {
        ensure!(password_ok, Denied("wrong password".into()));
        return Ok(());
    };
    // One answer for either mistake, so a wrong code doesn't confirm the password. A code is
    // spent only with the right password, so guessing passwords can't burn the owner's codes.
    let now = (now_ms() / 1000) as u64;
    let ok = password_ok
        && match totp_step(secret, code, now) {
            Some(step) => store.use_totp_step(step as i64)?,
            None => false,
        };
    ensure!(ok, Denied("wrong password or code".into()));
    Ok(())
}

/// The RFC 6238 code of time step `step`: HMAC-SHA-1, 6 digits.
fn totp(secret: &[u8], step: u64) -> String {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("HMAC takes keys of any length");
    mac.update(&step.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let i = usize::from(h[19] & 0xf);
    let n = u32::from_be_bytes([h[i], h[i + 1], h[i + 2], h[i + 3]]) & 0x7fff_ffff;
    format!("{:06}", n % 1_000_000)
}

/// The time step whose code `code` is, if that step is the one at `unix_secs` or next to it.
fn totp_step(secret: &[u8], code: &str, unix_secs: u64) -> Option<u64> {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    let now = unix_secs / TOTP_STEP_SECS;
    (now.saturating_sub(1)..=now + 1).find(|&step| same(&totp(secret, step), &code))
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

    const PASSWORD: &str = "correct horse battery";

    fn is_denied(r: Result<impl Sized>) -> bool {
        r.err().is_some_and(|e| e.is::<Denied>())
    }

    fn current_step() -> u64 {
        (now_ms() / 1000) as u64 / TOTP_STEP_SECS
    }

    /// An owner with a password and 2FA on; returns the 2FA secret and the step its enabling code spent.
    fn owner_with_2fa(store: &Store, id: &Identity) -> (Vec<u8>, u64) {
        id.setup(store, &id.setup_code().unwrap(), PASSWORD)
            .unwrap();
        let (b32, uri) = id.totp_begin(store).unwrap();
        assert_eq!(
            uri,
            format!("otpauth://totp/Deified%20Hermes:owner?secret={b32}&issuer=Deified%20Hermes")
        );
        assert!(
            !id.totp_enabled(store).unwrap(),
            "on before it was confirmed"
        );
        let secret = BASE32_NOPAD.decode(b32.as_bytes()).unwrap();
        let step = current_step();
        assert!(is_denied(id.totp_enable(
            store,
            "wrong password",
            &totp(&secret, step)
        )));
        id.totp_enable(store, PASSWORD, &totp(&secret, step))
            .unwrap();
        assert!(id.totp_enabled(store).unwrap());
        (secret, step)
    }

    #[test]
    fn totp_matches_rfc_6238() {
        // RFC 6238 appendix B, SHA-1. Its codes have 8 digits; a 6-digit code is the last 6.
        let secret = b"12345678901234567890";
        for (t, code) in [
            (59, "94287082"),
            (1111111109, "07081804"),
            (1111111111, "14050471"),
            (1234567890, "89005924"),
            (2000000000, "69279037"),
            (20000000000, "65353130"),
        ] {
            assert_eq!(totp(secret, t / 30), code[2..], "T = {t}");
        }
        // A code is good in its own step and the ones on either side of it.
        let code = totp(secret, 1000);
        for (secs, step) in [
            (998 * 30 + 29, None),
            (999 * 30, Some(1000)),
            (1001 * 30 + 29, Some(1000)),
            (1002 * 30, None),
        ] {
            assert_eq!(totp_step(secret, &code, secs), step, "at {secs} s");
        }
        let spaced = format!("{} {}", &code[..3], &code[3..]);
        assert_eq!(totp_step(secret, &spaced, 1000 * 30), Some(1000));
    }

    #[test]
    fn the_setup_code_sets_the_password_once() {
        let store = Store::open_in_memory().unwrap();
        let id = Identity::new(&store).unwrap();
        let code = id.setup_code().unwrap();
        assert_eq!(code.len(), 19);
        assert!(
            is_denied(id.login(&store, PASSWORD, None)),
            "no password yet"
        );

        let short = "x".repeat(MIN_PASSWORD_CHARS - 1);
        assert!(id.setup(&store, &code, &short).is_err());
        assert!(is_denied(id.setup(&store, "0000-0000-0000-0000", PASSWORD)));
        let login = id
            .setup(&store, &format!(" {} ", code.to_uppercase()), PASSWORD)
            .unwrap();
        assert_eq!(id.user(&store, &login.token).unwrap().0, OWNER);
        assert!(is_denied(id.setup(&store, &code, "another password")));
        // A restart finds the password set and prints no code.
        assert_eq!(Identity::new(&store).unwrap().setup_code(), None);

        assert!(is_denied(id.login(&store, "wrong password", None)));
        id.login(&store, PASSWORD, Some("ignored while 2FA is off"))
            .unwrap();
        assert!(!id.totp_enabled(&store).unwrap());
    }

    #[test]
    fn two_factor_codes_work_once() {
        let store = Store::open_in_memory().unwrap();
        let id = Identity::new(&store).unwrap();
        let (secret, step) = owner_with_2fa(&store, &id);

        let asked = id.login(&store, PASSWORD, None).err().unwrap();
        assert!(asked.is::<CodeRequired>(), "{asked}");
        let next = totp(&secret, step + 1);
        assert!(
            is_denied(id.login(&store, PASSWORD, Some(&totp(&secret, step)))),
            "replayed the enabling code"
        );
        assert!(is_denied(id.login(&store, "wrong password", Some(&next))));
        // The wrong password didn't spend the code.
        let login = id.login(&store, PASSWORD, Some(&next)).unwrap();
        assert_eq!(id.user(&store, &login.token).unwrap().0, OWNER);
        assert!(
            is_denied(id.login(&store, PASSWORD, Some(&next))),
            "replayed a login code"
        );
    }

    #[test]
    fn turning_2fa_off_needs_the_password_and_a_code() {
        let store = Store::open_in_memory().unwrap();
        let id = Identity::new(&store).unwrap();
        let (secret, step) = owner_with_2fa(&store, &id);
        assert!(id.totp_begin(&store).is_err(), "began 2FA while it is on");

        let next = totp(&secret, step + 1);
        assert!(is_denied(id.totp_disable(&store, "wrong password", &next)));
        assert!(is_denied(id.totp_disable(
            &store,
            PASSWORD,
            &totp(&secret, step)
        )));
        id.totp_disable(&store, PASSWORD, &next).unwrap();
        assert!(!id.totp_enabled(&store).unwrap());
        id.login(&store, PASSWORD, None).unwrap();
    }

    #[test]
    fn failed_checks_are_throttled() {
        let store = Store::open_in_memory().unwrap();
        let id = Identity::new(&store).unwrap();
        let code = id.setup_code().unwrap();
        for _ in 0..MAX_FAILURES {
            assert!(is_denied(id.setup(&store, "0000-0000-0000-0000", PASSWORD)));
        }
        // Now even the right code waits.
        let err = id.setup(&store, &code, PASSWORD).err().unwrap();
        assert!(err.is::<Denied>());
        assert!(
            err.to_string()
                .starts_with("too many failed attempts; wait 60 s"),
            "{err}"
        );

        for at in id.failures.lock().unwrap().iter_mut() {
            *at = at.checked_sub(FAILURE_WINDOW).unwrap();
        }
        id.setup(&store, &code, PASSWORD).unwrap();
    }

    #[test]
    fn logins_end_at_logout_expiry_and_reset() {
        let store = Store::open_in_memory().unwrap();
        let id = Identity::new(&store).unwrap();
        let login = id.issue_login(&store, OWNER).unwrap();
        assert_eq!(
            id.user(&store, &login.token).unwrap(),
            (OWNER.into(), login.expires_at)
        );
        assert!(is_denied(id.user(&store, "forged")));
        id.logout(&store, &login.token).unwrap();
        assert!(is_denied(id.user(&store, &login.token)));

        store.add_login(&hash("old"), OWNER, now_ms() - 1).unwrap();
        assert!(is_denied(id.user(&store, "old")), "expired login accepted");

        // A start with no owner, after a reset, ends every login.
        let kept = id.issue_login(&store, OWNER).unwrap();
        let id = Identity::new(&store).unwrap();
        assert!(is_denied(id.user(&store, &kept.token)));
    }
}
