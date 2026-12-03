//! The owner's identity: a username and password, optional two-factor codes (TOTP, RFC 6238), and
//! the login tokens that channels pass on every call. V1 has one owner.

use crate::store::{Owner, Store, now_ms};
use anyhow::{Result, anyhow, bail, ensure};
use argon2::password_hash::Error as HashError;
use argon2::{Argon2, PasswordHasher, PasswordVerifier};
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The owner's user id. It never changes, so resetting the account keeps their sessions.
pub const OWNER: &str = "owner";
const LOGIN_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1000;
const MAX_USERNAME_CHARS: usize = 64;
const MIN_PASSWORD_CHARS: usize = 12;
/// At most this many failed checks of a sign-in, 2FA code or setup code in any FAILURE_WINDOW.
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

/// The code's time step already let someone in. Not a failed check: the owner typed the code
/// their app still shows, and a spent code can't let anyone in whatever the password.
#[derive(Debug)]
pub struct CodeUsed;

impl std::fmt::Display for CodeUsed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("that code was just used; wait for the next one")
    }
}

impl std::error::Error for CodeUsed {}

/// A fresh login. The token goes to the channel once; the store keeps only its hash.
pub struct Login {
    pub token: String,
    /// Unix milliseconds.
    pub expires_at: i64,
}

pub struct Identity {
    /// What creating the account needs while there is none. None when every channel listens only
    /// on loopback, where only this machine can reach the setup page.
    setup_code: Option<String>,
    /// The 2FA secret `totp_begin` showed last, until `totp_enable` confirms it.
    pending_totp: Mutex<Option<[u8; 20]>>,
    /// When the recent failed checks happened, oldest first.
    failures: Mutex<VecDeque<Instant>>,
}

impl Identity {
    /// `exposed`: some channel accepts connections from other machines (see `is_loopback`), so
    /// creating the account needs a one-time setup code that only hermesd's log shows.
    pub fn new(store: &Store, exposed: bool) -> Result<Self> {
        let setup_code = match store.owner()? {
            Some(_) => None,
            None => {
                // Without an owner no login is valid; any left over predate a reset.
                store.remove_logins(None)?;
                exposed.then(new_setup_code).transpose()?
            }
        };
        Ok(Self {
            setup_code,
            pending_totp: Mutex::default(),
            failures: Mutex::default(),
        })
    }

    /// The one-time code that creating the account needs; None when it needs none or exists.
    pub fn setup_code(&self) -> Option<String> {
        self.setup_code.clone()
    }

    pub fn totp_enabled(&self, store: &Store) -> Result<bool> {
        Ok(store.owner()?.is_some_and(|o| o.totp_secret.is_some()))
    }

    /// Creates the owner's account and logs them in. `code` is the setup code, when one is needed.
    pub fn setup(
        &self,
        store: &Store,
        code: Option<&str>,
        username: &str,
        password: &str,
    ) -> Result<Login> {
        let username = username.trim();
        ensure!(
            (1..=MAX_USERNAME_CHARS).contains(&username.chars().count()),
            "the username needs 1 to {MAX_USERNAME_CHARS} characters"
        );
        ensure!(
            password.chars().count() >= MIN_PASSWORD_CHARS,
            "the password needs at least {MIN_PASSWORD_CHARS} characters"
        );
        self.throttled(|| {
            // Not a Denied: asking again after setup guesses nothing, so it isn't counted.
            ensure!(store.owner()?.is_none(), "the account is already set up");
            if let Some(expected) = &self.setup_code {
                let code = code.unwrap_or_default().trim().to_ascii_lowercase();
                ensure!(same(&code, expected), Denied("wrong setup code".into()));
            }
            let hash = Argon2::default()
                .hash_password(password.as_bytes())
                .map_err(|e| anyhow!("hashing the password: {e}"))?;
            store.create_owner(username, &hash.to_string())
        })?;
        self.issue_login(store, OWNER)
    }

    /// Logs the owner in. With 2FA on, `code` is the one their authenticator app shows.
    pub fn login(
        &self,
        store: &Store,
        username: &str,
        password: &str,
        code: Option<&str>,
    ) -> Result<Login> {
        let owner = store
            .owner()?
            .ok_or_else(|| denied("no account is set up yet"))?;
        // Asked before anything is checked, so the answer says nothing about the username or password.
        if owner.totp_secret.is_some() && code.is_none() {
            bail!(CodeRequired);
        }
        let totp = owner.totp_secret.as_deref().zip(code);
        self.throttled(|| check(store, &owner, Some(username), password, totp))?;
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
    /// Ends every login but `token`'s, the caller's: one stolen before 2FA can't outlive it.
    pub fn totp_enable(
        &self,
        store: &Store,
        token: &str,
        password: &str,
        code: &str,
    ) -> Result<()> {
        let owner = store
            .owner()?
            .ok_or_else(|| anyhow!("no account is set up yet"))?;
        ensure!(owner.totp_secret.is_none(), "2FA is already on");
        let secret = self
            .pending_totp
            .lock()
            .unwrap()
            .ok_or_else(|| anyhow!("start turning on 2FA again"))?;
        self.throttled(|| check(store, &owner, None, password, Some((&secret, code))))?;
        // Secret first: a password-only login can't land between the two writes.
        store.set_totp_secret(Some(&secret))?;
        store.remove_logins(Some(&hash(token)))?;
        *self.pending_totp.lock().unwrap() = None;
        Ok(())
    }

    /// Turns 2FA off, given the password and a current code.
    pub fn totp_disable(&self, store: &Store, password: &str, code: &str) -> Result<()> {
        let owner = store
            .owner()?
            .ok_or_else(|| anyhow!("no account is set up yet"))?;
        let secret = owner
            .totp_secret
            .as_deref()
            .ok_or_else(|| anyhow!("2FA is already off"))?;
        self.throttled(|| check(store, &owner, None, password, Some((secret, code))))?;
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

    /// Ends every login, the caller's included.
    pub fn logout_all(&self, store: &Store) -> Result<()> {
        store.remove_logins(None)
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

/// Checks the owner's password, the username when given (logins), and the 2FA code from `secret`
/// when given. Each code works once. One answer for any mistake, so none confirms another part.
fn check(
    store: &Store,
    owner: &Owner,
    username: Option<&str>,
    password: &str,
    totp: Option<(&[u8], &str)>,
) -> Result<()> {
    let now = (now_ms() / 1000) as u64;
    let step = totp.and_then(|(secret, code)| totp_step(secret, code, now));
    // Answered before anything else is checked, so it says nothing about the username or password.
    if step.is_some_and(|s| s as i64 <= owner.totp_step) {
        bail!(CodeUsed);
    }
    // The hash is checked even for a wrong username, so the time taken doesn't tell them apart.
    let username_ok =
        username.is_none_or(|u| u.trim().to_lowercase() == owner.username.to_lowercase());
    let password_ok = match Argon2::default()
        .verify_password(password.as_bytes(), owner.password_hash.as_str())
    {
        Ok(()) => true,
        Err(HashError::PasswordInvalid) => false,
        Err(e) => bail!("the stored password hash is unusable: {e}"),
    };
    // A code is spent only with the right password, so guessing passwords can't burn the owner's codes.
    let ok = username_ok
        && password_ok
        && match (totp, step) {
            (None, _) => true,
            (Some(_), Some(step)) => store.use_totp_step(step as i64)?,
            (Some(_), None) => false,
        };
    let mistake = match (username, totp) {
        (Some(_), None) => "wrong username or password",
        (Some(_), Some(_)) => "wrong username, password or code",
        (None, _) => "wrong password or code",
    };
    ensure!(ok, Denied(mistake.into()));
    Ok(())
}

/// Whether a channel listening on `listen` (host:port, as it reports in its initialize reply)
/// accepts connections from this machine only: a loopback IP (127.0.0.0/8, ::1) or localhost.
pub fn is_loopback(listen: &str) -> bool {
    listen
        .parse::<SocketAddr>()
        .is_ok_and(|a| a.ip().is_loopback())
        || listen
            .rsplit_once(':')
            .is_some_and(|(host, _)| host.eq_ignore_ascii_case("localhost"))
}

/// True when `origin` (scheme://host[:port]) names this machine: `localhost` or a loopback IP.
/// A reverse proxy reaches the channel over loopback, so the origin, not the socket, says
/// where the owner's browser actually comes from.
pub fn origin_is_local(origin: &str) -> bool {
    let rest = origin.split_once("://").map_or(origin, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split_once(']').map_or("", |(h, _)| h),
        None => authority.rsplit_once(':').map_or(authority, |(h, _)| h),
    };
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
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

    const USERNAME: &str = "Ada";
    const PASSWORD: &str = "correct horse battery";

    fn is_denied(r: Result<impl Sized>) -> bool {
        r.err().is_some_and(|e| e.is::<Denied>())
    }

    fn is_code_used(r: Result<impl Sized>) -> bool {
        r.err().is_some_and(|e| e.is::<CodeUsed>())
    }

    fn current_step() -> u64 {
        (now_ms() / 1000) as u64 / TOTP_STEP_SECS
    }

    /// An owner with 2FA on. Returns the 2FA secret, the step its enabling code spent, and the
    /// login that turned it on.
    fn owner_with_2fa(store: &Store, id: &Identity) -> (Vec<u8>, u64, Login) {
        let login = id
            .setup(store, id.setup_code().as_deref(), USERNAME, PASSWORD)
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
        let code = totp(&secret, step);
        assert!(is_denied(id.totp_enable(
            store,
            &login.token,
            "wrong password",
            &code
        )));
        id.totp_enable(store, &login.token, PASSWORD, &code)
            .unwrap();
        assert!(id.totp_enabled(store).unwrap());
        (secret, step, login)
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
    fn only_loopback_listeners_skip_the_setup_code() {
        for (listen, loopback) in [
            ("127.0.0.1:7878", true),
            ("127.1.2.3:7878", true),
            ("[::1]:7878", true),
            ("localhost:7878", true),
            ("0.0.0.0:7878", false),
            ("[::]:7878", false),
            (":7878", false),
            ("192.168.1.5:7878", false),
            ("example.com:7878", false),
            ("", false),
        ] {
            assert_eq!(is_loopback(listen), loopback, "{listen:?}");
        }
    }

    #[test]
    fn an_exposed_setup_needs_the_setup_code_once() {
        let store = Store::open_in_memory().unwrap();
        let id = Identity::new(&store, true).unwrap();
        let code = id.setup_code().unwrap();
        assert_eq!(code.len(), 19);
        assert!(
            is_denied(id.login(&store, USERNAME, PASSWORD, None)),
            "no account yet"
        );

        let short = "x".repeat(MIN_PASSWORD_CHARS - 1);
        assert!(id.setup(&store, Some(&code), USERNAME, &short).is_err());
        for name in ["  ", &"x".repeat(MAX_USERNAME_CHARS + 1)] {
            assert!(id.setup(&store, Some(&code), name, PASSWORD).is_err());
        }
        assert!(is_denied(id.setup(&store, None, USERNAME, PASSWORD)));
        assert!(is_denied(id.setup(
            &store,
            Some("0000-0000-0000-0000"),
            USERNAME,
            PASSWORD
        )));
        let spaced = format!(" {} ", code.to_uppercase());
        let login = id.setup(&store, Some(&spaced), " Ada ", PASSWORD).unwrap();
        assert_eq!(id.user(&store, &login.token).unwrap().0, OWNER);
        assert_eq!(store.owner().unwrap().unwrap().username, USERNAME);
        // A restart finds the account and prints no code.
        assert_eq!(Identity::new(&store, true).unwrap().setup_code(), None);

        assert!(is_denied(id.login(
            &store,
            USERNAME,
            "wrong password",
            None
        )));
        id.login(&store, " aDA ", PASSWORD, Some("ignored while 2FA is off"))
            .unwrap();
        assert!(!id.totp_enabled(&store).unwrap());
    }

    #[test]
    fn only_a_localhost_origin_counts_as_local() {
        for o in [
            "http://localhost:7878",
            "http://LOCALHOST",
            "http://127.0.0.1:7878",
            "http://[::1]:7878/",
        ] {
            assert!(origin_is_local(o), "{o}");
        }
        // A reverse proxy forwards these to a loopback listener; they must still need the setup code.
        for o in [
            "https://hermes.example.com",
            "http://hermes.test:7923",
            "http://10.9.9.1:7923",
            "http://localhost.evil.com",
            "http://[::]:7878",
            "",
        ] {
            assert!(!origin_is_local(o), "{o}");
        }
    }

    #[test]
    fn a_new_totp_key_accepts_its_first_code() {
        let store = Store::open_in_memory().unwrap();
        let id = Identity::new(&store, false).unwrap();
        id.setup(&store, None, USERNAME, PASSWORD).unwrap();
        store.set_totp_secret(Some(b"first key")).unwrap();
        assert!(store.use_totp_step(100).unwrap());
        // Disabled and re-enabled within the same step: the new key starts fresh.
        store.set_totp_secret(None).unwrap();
        store.set_totp_secret(Some(b"second key")).unwrap();
        assert!(store.use_totp_step(100).unwrap());
    }

    #[test]
    fn a_loopback_setup_needs_no_code() {
        let store = Store::open_in_memory().unwrap();
        let id = Identity::new(&store, false).unwrap();
        assert_eq!(id.setup_code(), None);
        let login = id.setup(&store, None, USERNAME, PASSWORD).unwrap();
        assert_eq!(id.user(&store, &login.token).unwrap().0, OWNER);
        id.login(&store, USERNAME, PASSWORD, None).unwrap();
    }

    #[test]
    fn setting_up_again_is_refused_but_not_counted() {
        let store = Store::open_in_memory().unwrap();
        let id = Identity::new(&store, true).unwrap();
        let code = id.setup_code().unwrap();
        id.setup(&store, Some(&code), USERNAME, PASSWORD).unwrap();
        for _ in 0..=MAX_FAILURES {
            let err = id
                .setup(&store, Some(&code), "mallory", "another password")
                .err()
                .unwrap();
            assert!(!err.is::<Denied>(), "{err}");
        }
        // Not throttled: none of those counted.
        id.login(&store, USERNAME, PASSWORD, None).unwrap();
        assert_eq!(store.owner().unwrap().unwrap().username, USERNAME);
    }

    #[test]
    fn a_wrong_username_fails_like_a_wrong_password() {
        let store = Store::open_in_memory().unwrap();
        let id = Identity::new(&store, false).unwrap();
        id.setup(&store, None, USERNAME, PASSWORD).unwrap();
        // The fastest of three tries each, with the failure count cleared so none is throttled.
        let fastest = |username: &str, password: &str| {
            (0..3)
                .map(|_| {
                    id.failures.lock().unwrap().clear();
                    let start = Instant::now();
                    let err = id.login(&store, username, password, None).err().unwrap();
                    assert!(err.is::<Denied>());
                    (err.to_string(), start.elapsed())
                })
                .min_by_key(|(_, took)| *took)
                .unwrap()
        };
        let (wrong_name, name_took) = fastest("mallory", PASSWORD);
        let (wrong_password, password_took) = fastest(USERNAME, "wrong password");
        assert_eq!(wrong_name, "wrong username or password");
        assert_eq!(wrong_name, wrong_password);
        // Skipping argon2 would make the wrong username about a thousand times faster.
        assert!(
            name_took * 4 > password_took,
            "wrong username {name_took:?}, wrong password {password_took:?}"
        );
    }

    #[test]
    fn two_factor_codes_work_once() {
        let store = Store::open_in_memory().unwrap();
        let id = Identity::new(&store, true).unwrap();
        let (secret, step, _) = owner_with_2fa(&store, &id);

        let asked = id.login(&store, USERNAME, PASSWORD, None).err().unwrap();
        assert!(asked.is::<CodeRequired>(), "{asked}");
        let next = totp(&secret, step + 1);
        assert!(
            is_code_used(id.login(&store, USERNAME, PASSWORD, Some(&totp(&secret, step)))),
            "replayed the enabling code"
        );
        assert!(is_denied(id.login(
            &store,
            USERNAME,
            "wrong password",
            Some(&next)
        )));
        assert!(is_denied(id.login(
            &store,
            "mallory",
            PASSWORD,
            Some(&next)
        )));
        // Neither the wrong password nor the wrong username spent the code.
        let login = id.login(&store, USERNAME, PASSWORD, Some(&next)).unwrap();
        assert_eq!(id.user(&store, &login.token).unwrap().0, OWNER);
        assert!(
            is_code_used(id.login(&store, USERNAME, PASSWORD, Some(&next))),
            "replayed a login code"
        );
    }

    #[test]
    fn a_spent_code_says_so_and_is_not_counted() {
        let store = Store::open_in_memory().unwrap();
        let id = Identity::new(&store, true).unwrap();
        let (secret, step, _) = owner_with_2fa(&store, &id);
        let spent = totp(&secret, step);
        for password in [PASSWORD, "wrong password"].repeat(MAX_FAILURES) {
            // The same answer for any password, so it confirms none.
            let err = id
                .login(&store, USERNAME, password, Some(&spent))
                .err()
                .unwrap();
            assert!(err.is::<CodeUsed>(), "{err}");
            assert_eq!(
                err.to_string(),
                "that code was just used; wait for the next one"
            );
        }
        // Not throttled: none of those counted.
        id.login(&store, USERNAME, PASSWORD, Some(&totp(&secret, step + 1)))
            .unwrap();
    }

    #[test]
    fn turning_2fa_on_ends_every_other_login() {
        let store = Store::open_in_memory().unwrap();
        let id = Identity::new(&store, false).unwrap();
        let other = id.issue_login(&store, OWNER).unwrap();
        let (_, _, mine) = owner_with_2fa(&store, &id);
        assert!(
            is_denied(id.user(&store, &other.token)),
            "another login outlived 2FA"
        );
        assert_eq!(id.user(&store, &mine.token).unwrap().0, OWNER);
    }

    #[test]
    fn turning_2fa_off_needs_the_password_and_a_code() {
        let store = Store::open_in_memory().unwrap();
        let id = Identity::new(&store, true).unwrap();
        let (secret, step, _) = owner_with_2fa(&store, &id);
        assert!(id.totp_begin(&store).is_err(), "began 2FA while it is on");

        let next = totp(&secret, step + 1);
        assert!(is_denied(id.totp_disable(&store, "wrong password", &next)));
        assert!(is_code_used(id.totp_disable(
            &store,
            PASSWORD,
            &totp(&secret, step)
        )));
        id.totp_disable(&store, PASSWORD, &next).unwrap();
        assert!(!id.totp_enabled(&store).unwrap());
        id.login(&store, USERNAME, PASSWORD, None).unwrap();
    }

    #[test]
    fn failed_checks_are_throttled() {
        let store = Store::open_in_memory().unwrap();
        let id = Identity::new(&store, true).unwrap();
        let code = id.setup_code().unwrap();
        let wrong = Some("0000-0000-0000-0000");
        for _ in 0..MAX_FAILURES {
            assert!(is_denied(id.setup(&store, wrong, USERNAME, PASSWORD)));
        }
        // Now even the right code waits.
        let err = id
            .setup(&store, Some(&code), USERNAME, PASSWORD)
            .err()
            .unwrap();
        assert!(err.is::<Denied>());
        assert!(
            err.to_string()
                .starts_with("too many failed attempts; wait 60 s"),
            "{err}"
        );

        for at in id.failures.lock().unwrap().iter_mut() {
            *at = at.checked_sub(FAILURE_WINDOW).unwrap();
        }
        id.setup(&store, Some(&code), USERNAME, PASSWORD).unwrap();
    }

    #[test]
    fn logins_end_at_logout_expiry_and_reset() {
        let store = Store::open_in_memory().unwrap();
        let id = Identity::new(&store, true).unwrap();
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

        // Signing out everywhere ends the caller's login and every other.
        let (a, b) = (
            id.issue_login(&store, OWNER).unwrap(),
            id.issue_login(&store, OWNER).unwrap(),
        );
        id.logout_all(&store).unwrap();
        assert!(is_denied(id.user(&store, &a.token)));
        assert!(is_denied(id.user(&store, &b.token)));

        // A start with no owner, after a reset, ends every login.
        let kept = id.issue_login(&store, OWNER).unwrap();
        let id = Identity::new(&store, true).unwrap();
        assert!(is_denied(id.user(&store, &kept.token)));
    }
}
