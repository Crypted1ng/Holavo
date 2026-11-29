//! The app lock, like WhatsApp Web's screen lock: a password, PIN, or 3x3
//! pattern that hides the whole window after a while without input, at start,
//! or on request.
//!
//! It keeps people using this computer out of the chats. It encrypts nothing
//! beyond what the archive already is, and a forgotten credential means
//! unlinking. The secret is never stored: settings keep a salted PBKDF2
//! verifier (the same scheme as the locked-chats code, with more rounds), and
//! checking or making one runs on its own thread because it takes tens of
//! milliseconds.

use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};

use crate::settings::{hex, unhex};

/// Which credential type protects the app lock or locked chats.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum LockMethod {
    #[default]
    Password,
    Pin,
    Pattern,
}

impl LockMethod {
    /// Every supported lock method in display order.
    pub const ALL: [Self; 3] = [Self::Password, Self::Pin, Self::Pattern];

    /// English source label suitable for `crate::i18n::gettext`.
    pub fn label(self) -> &'static str {
        match self {
            Self::Password => "Password",
            Self::Pin => "PIN",
            Self::Pattern => "Pattern",
        }
    }
}

/// The shortest password Settings accepts, in characters.
pub const MIN_PASSWORD_CHARS: usize = 6;

/// Minimum length of a numeric PIN, in ASCII digits.
pub const MIN_PIN_DIGITS: usize = 4;

/// Maximum length of a numeric PIN, in ASCII digits.
pub const MAX_PIN_DIGITS: usize = 8;

/// Minimum number of unique nodes required in a 3x3 unlock pattern.
pub const MIN_PATTERN_NODES: usize = 4;

/// PBKDF2-HMAC-SHA256 rounds for new app lock verifiers, OWASP's current
/// advice for this function. About 60 ms here, paid once per unlock attempt.
const ROUNDS: u32 = 600_000;

/// PBKDF2-HMAC-SHA256 rounds for chat lock verifiers, matching
/// `src/settings.rs`.
const CHAT_LOCK_ROUNDS: std::num::NonZeroU32 = std::num::NonZeroU32::new(200_000).unwrap();

/// The scheme name leading a stored verifier, so a later scheme can be told
/// apart and the rounds can change without breaking stored ones.
const SCHEME: &str = "pbkdf2-sha256";

/// Consecutive wrong tries allowed before each try has to wait.
const FREE_TRIES: u32 = 3;

/// The longest wait between tries after repeated wrong attempts.
const MAX_WAIT: Duration = Duration::from_secs(30);

/// Returns whether `digits` is a valid numeric PIN (4 to 8 ASCII digits).
pub fn validate_pin(digits: &str) -> bool {
    (MIN_PIN_DIGITS..=MAX_PIN_DIGITS).contains(&digits.len())
        && digits.bytes().all(|byte| byte.is_ascii_digit())
}

/// Returns the collinear midpoint node skipped when moving directly between
/// `from` and `to` on the 3x3 pattern grid (`0..9`), if any.
pub fn pattern_midpoint(from: u8, to: u8) -> Option<u8> {
    if from >= 9 || to >= 9 || from == to {
        return None;
    }
    let (low, high) = if from < to { (from, to) } else { (to, from) };
    match (low, high) {
        (0, 2) => Some(1),
        (3, 5) => Some(4),
        (6, 8) => Some(7),
        (0, 6) => Some(3),
        (1, 7) => Some(4),
        (2, 8) => Some(5),
        (0, 8) | (2, 6) => Some(4),
        _ => None,
    }
}

/// Deduplicates valid 3x3 grid nodes (`0..9`) in traversal order and inserts
/// any unvisited collinear midpoint skipped between consecutive nodes.
pub fn normalize_pattern(nodes: &[u8]) -> Vec<u8> {
    let mut normalized = Vec::with_capacity(9);
    for &node in nodes {
        if node >= 9 || normalized.contains(&node) {
            continue;
        }
        if let Some(&prev) = normalized.last()
            && let Some(mid) = pattern_midpoint(prev, node)
            && !normalized.contains(&mid)
        {
            normalized.push(mid);
        }
        normalized.push(node);
    }
    normalized
}

/// Formats pattern node indices as a dash-separated string, e.g. `"0-1-2-5"`.
pub fn pattern_string(nodes: &[u8]) -> String {
    let mut out = String::with_capacity(nodes.len().saturating_mul(2));
    for (index, node) in nodes.iter().enumerate() {
        if index > 0 {
            out.push('-');
        }
        out.push_str(&node.to_string());
    }
    out
}

/// Parses a dash-separated sequence of `0..9` node digits and normalizes
/// collinear midpoints. Returns `None` if empty or malformed.
pub fn parse_pattern(raw: &str) -> Option<Vec<u8>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut parsed = Vec::with_capacity(9);
    for part in trimmed.split('-') {
        let bytes = part.as_bytes();
        if bytes.len() != 1 || !(b'0'..=b'8').contains(&bytes[0]) {
            return None;
        }
        parsed.push(bytes[0] - b'0');
    }
    Some(normalize_pattern(&parsed))
}

/// Builds the domain-separated payload passed to PBKDF2 for `method`.
///
/// - `Password` stays unchanged so existing verifiers stay 100% compatible.
/// - `Pin` validates 4..=8 ASCII digits and prefixes `"pin:"`.
/// - `Pattern` parses `-`-separated `0..9` nodes, inserts skipped midpoints,
///   requires at least 4 nodes, and prefixes `"pattern:"`.
pub fn canonical_payload(method: LockMethod, raw: &str) -> Result<String, FormError> {
    match method {
        LockMethod::Password => Ok(raw.to_owned()),
        LockMethod::Pin => {
            if validate_pin(raw) {
                Ok(format!("pin:{raw}"))
            } else {
                Err(FormError::InvalidPin)
            }
        }
        LockMethod::Pattern => {
            let Some(normalized) = parse_pattern(raw) else {
                return Err(FormError::PatternTooShort);
            };
            if normalized.len() < MIN_PATTERN_NODES {
                return Err(FormError::PatternTooShort);
            }
            Ok(format!("pattern:{}", pattern_string(&normalized)))
        }
    }
}

/// A stored verifier for `password`: `pbkdf2-sha256$rounds$salt$hash`, with
/// salt and hash in hex. Slow on purpose; call it off the interface thread.
pub fn verifier(password: &str) -> String {
    verifier_with_rounds(password, ROUNDS)
}

/// Builds an app lock verifier for any [`LockMethod`] with domain separation.
/// Slow on purpose; call it off the interface thread.
pub fn verifier_for(method: LockMethod, raw: &str) -> Result<String, FormError> {
    let payload = canonical_payload(method, raw)?;
    Ok(verifier(&payload))
}

fn verifier_with_rounds(password: &str, rounds: u32) -> String {
    let rounds = std::num::NonZeroU32::new(rounds.max(1)).expect("at least one round");
    let salt: [u8; 16] = ring::rand::generate(&ring::rand::SystemRandom::new())
        .expect("the system random generator is unavailable")
        .expose();
    let mut hash = [0u8; 32];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA256,
        rounds,
        &salt,
        password.as_bytes(),
        &mut hash,
    );
    format!("{SCHEME}${rounds}${}${}", hex(&salt), hex(&hash))
}

/// Whether `password` matches a stored verifier. ring compares the derived
/// hash in constant time. Slow on purpose; call it off the interface thread.
pub fn verifies(stored: &str, password: &str) -> bool {
    let mut parts = stored.split('$');
    let (Some(SCHEME), Some(rounds), Some(salt), Some(expected), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    // A hand-edited round count must not hang the checking thread for hours.
    let Some(rounds) = rounds
        .parse::<u32>()
        .ok()
        .filter(|rounds| *rounds <= 10 * ROUNDS)
        .and_then(std::num::NonZeroU32::new)
    else {
        return false;
    };
    let (Some(salt), Some(expected)) = (unhex(salt), unhex(expected)) else {
        return false;
    };
    ring::pbkdf2::verify(
        ring::pbkdf2::PBKDF2_HMAC_SHA256,
        rounds,
        &salt,
        password.as_bytes(),
        &expected,
    )
    .is_ok()
}

/// Whether `raw` matches `stored` under `method`. Slow on purpose; call it off
/// the interface thread.
pub fn verifies_for(method: LockMethod, stored: &str, raw: &str) -> bool {
    let Ok(payload) = canonical_payload(method, raw) else {
        return false;
    };
    verifies(stored, &payload)
}

/// Derives a salted PBKDF2-HMAC-SHA256 chat-lock verifier (`salt$hash`, 200k
/// rounds), keeping `LockMethod::Password` byte-compatible with
/// `Settings::chat_lock_code_hash`.
pub fn hash_chat_lock(method: LockMethod, raw: &str) -> Result<String, FormError> {
    let payload = chat_lock_payload(method, raw)?;
    Ok(chat_lock_verifier_with_rounds(&payload, CHAT_LOCK_ROUNDS))
}

/// Verifies `raw` against a stored `salt$hash` chat-lock verifier under
/// `method`, matching `Settings::verifies_chat_lock_code` for passwords.
pub fn verify_chat_lock(method: LockMethod, raw: &str, stored_hash: &str) -> bool {
    let Ok(payload) = chat_lock_payload(method, raw) else {
        return false;
    };
    verify_chat_lock_with_rounds(&payload, stored_hash, CHAT_LOCK_ROUNDS)
}

fn chat_lock_payload(method: LockMethod, raw: &str) -> Result<String, FormError> {
    let trimmed = raw.trim();
    match method {
        LockMethod::Password => {
            if trimmed.is_empty() {
                Err(FormError::TooShort)
            } else {
                Ok(trimmed.to_owned())
            }
        }
        LockMethod::Pin | LockMethod::Pattern => canonical_payload(method, trimmed),
    }
}

fn chat_lock_verifier_with_rounds(payload: &str, rounds: std::num::NonZeroU32) -> String {
    let salt: [u8; 16] = ring::rand::generate(&ring::rand::SystemRandom::new())
        .expect("the system random generator is unavailable")
        .expose();
    let mut hash = [0u8; 32];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA256,
        rounds,
        &salt,
        payload.as_bytes(),
        &mut hash,
    );
    format!("{}${}", hex(&salt), hex(&hash))
}

fn verify_chat_lock_with_rounds(
    payload: &str,
    stored_hash: &str,
    rounds: std::num::NonZeroU32,
) -> bool {
    let Some((salt, expected)) = stored_hash.split_once('$') else {
        return false;
    };
    if salt.is_empty() || expected.is_empty() {
        return false;
    }
    let (Some(salt), Some(expected)) = (unhex(salt), unhex(expected)) else {
        return false;
    };
    ring::pbkdf2::verify(
        ring::pbkdf2::PBKDF2_HMAC_SHA256,
        rounds,
        &salt,
        payload.as_bytes(),
        &expected,
    )
    .is_ok()
}

/// How long the next try waits after `failures` wrong attempts in a row:
/// nothing for the first few, then one second doubling up to half a minute.
pub fn wait_after(failures: u32) -> Duration {
    match failures.checked_sub(FREE_TRIES) {
        None => Duration::ZERO,
        Some(extra) => Duration::from_secs(1u64 << extra.min(5)).min(MAX_WAIT),
    }
}

/// Where the time comes from; tests replace it to move time forward.
pub type Clock = Arc<dyn Fn() -> Instant + Send + Sync>;

/// What a Settings form does with the lock credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormMode {
    /// Turns the app lock on with a new credential.
    Set,
    /// Replaces the credential (and optionally its method); the current one is
    /// asked first.
    Change,
    /// Turns the app lock off; the current credential is asked first.
    TurnOff,
}

/// Why a Settings form was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormError {
    TooShort,
    InvalidPin,
    PatternTooShort,
    Mismatch,
    WrongCurrent,
}

/// The lock form on the Settings page. Its fields belong to the view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Form {
    pub mode: FormMode,
    /// Method chosen for the new credential (`Set` / `Change`).
    pub method: LockMethod,
    /// Active lock method required to verify `current` (`Change` / `TurnOff`).
    pub current_method: LockMethod,
    pub current: String,
    pub new: String,
    pub confirm: String,
    pub current_pattern_nodes: Vec<u8>,
    pub pattern_nodes: Vec<u8>,
    pub confirm_pattern_nodes: Vec<u8>,
    pub error: Option<FormError>,
    /// A check or a new verifier is being worked out.
    pub busy: bool,
}

impl Form {
    pub fn new(mode: FormMode) -> Self {
        Self::with_method(mode, LockMethod::Password)
    }

    pub fn with_method(mode: FormMode, current_method: LockMethod) -> Self {
        Self {
            mode,
            method: current_method,
            current_method,
            current: String::new(),
            new: String::new(),
            confirm: String::new(),
            current_pattern_nodes: Vec::new(),
            pattern_nodes: Vec::new(),
            confirm_pattern_nodes: Vec::new(),
            error: None,
            busy: false,
        }
    }

    /// Switches the target method for `Set` or `Change`, clearing any half-entered
    /// new credential values.
    pub fn set_method(&mut self, method: LockMethod) {
        if self.method == method {
            return;
        }
        self.method = method;
        self.new.clear();
        self.confirm.clear();
        self.pattern_nodes.clear();
        self.confirm_pattern_nodes.clear();
        self.error = None;
    }

    fn effective_raw(method: LockMethod, text: &str, nodes: &[u8]) -> String {
        if method == LockMethod::Pattern && !nodes.is_empty() {
            pattern_string(&normalize_pattern(nodes))
        } else {
            text.to_owned()
        }
    }

    fn take_current(&mut self) -> String {
        let raw = Self::effective_raw(
            self.current_method,
            &self.current,
            &self.current_pattern_nodes,
        );
        self.current.clear();
        self.current_pattern_nodes.clear();
        raw
    }

    fn take_new(&mut self) -> String {
        let raw = Self::effective_raw(self.method, &self.new, &self.pattern_nodes);
        self.new.clear();
        self.pattern_nodes.clear();
        raw
    }

    fn clear_confirm(&mut self) {
        self.confirm.clear();
        self.confirm_pattern_nodes.clear();
    }

    /// Checks what can be checked without the stored verifier.
    pub fn check(&self) -> Result<(), FormError> {
        if self.mode == FormMode::TurnOff {
            return Ok(());
        }
        match self.method {
            LockMethod::Password => {
                if self.new.chars().count() < MIN_PASSWORD_CHARS {
                    Err(FormError::TooShort)
                } else if self.new != self.confirm {
                    Err(FormError::Mismatch)
                } else {
                    Ok(())
                }
            }
            LockMethod::Pin => {
                if !validate_pin(&self.new) {
                    Err(FormError::InvalidPin)
                } else if self.new != self.confirm {
                    Err(FormError::Mismatch)
                } else {
                    Ok(())
                }
            }
            LockMethod::Pattern => {
                let new_raw =
                    Self::effective_raw(LockMethod::Pattern, &self.new, &self.pattern_nodes);
                let confirm_raw = Self::effective_raw(
                    LockMethod::Pattern,
                    &self.confirm,
                    &self.confirm_pattern_nodes,
                );
                let new_canon = canonical_payload(LockMethod::Pattern, &new_raw)?;
                match canonical_payload(LockMethod::Pattern, &confirm_raw) {
                    Ok(confirm_canon) if confirm_canon == new_canon => Ok(()),
                    _ => Err(FormError::Mismatch),
                }
            }
        }
    }
}

/// Where "Forgot password?" on the lock screen has got to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Forgetting {
    #[default]
    No,
    /// Asking whether to unlink.
    Confirming,
    /// Unlinking was asked for; the lock lifts once WhatsApp confirms it.
    Unlinking,
}

/// What the checking thread worked out.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The lock screen's credential matched, or did not.
    Unlock(bool),
    /// The form's current credential did not match.
    WrongCurrent,
    /// A new verifier and its lock method from the Settings form.
    Set {
        verifier: String,
        method: LockMethod,
    },
    /// The current credential matched: turn the lock off.
    TurnOff,
}

/// Work for the checking thread. It carries credentials, so it is never logged.
enum Work {
    Unlock {
        stored: String,
        method: LockMethod,
        attempt: String,
    },
    Form {
        mode: FormMode,
        method: LockMethod,
        current_method: LockMethod,
        stored: Option<String>,
        current: String,
        new: String,
    },
}

fn run(work: Work) -> Outcome {
    match work {
        Work::Unlock {
            stored,
            method,
            attempt,
        } => Outcome::Unlock(verifies_for(method, &stored, &attempt)),
        Work::Form {
            mode,
            method,
            current_method,
            stored,
            current,
            new,
        } => {
            // Changing or turning off needs the current credential first.
            if let Some(stored) = stored
                && mode != FormMode::Set
                && !verifies_for(current_method, &stored, &current)
            {
                return Outcome::WrongCurrent;
            }
            match mode {
                FormMode::TurnOff => Outcome::TurnOff,
                FormMode::Set | FormMode::Change => {
                    let payload = canonical_payload(method, &new)
                        .expect("Form::check validated the new credential");
                    Outcome::Set {
                        verifier: verifier(&payload),
                        method,
                    }
                }
            }
        }
    }
}

/// One request the app lock holds until it is unlocked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Deferred {
    /// A clicked notification's message, with its account.
    Message(crate::notify::NotificationTarget),
    /// A chat a link named, with the text it carried.
    Chat(crate::target::Request),
    /// The code of a group invite a link named.
    Invite(String),
}

/// The lock's state while the app runs.
pub struct AppLock {
    clock: Clock,
    locked: bool,
    method: LockMethod,
    last_input: Instant,
    failures: u32,
    retry_at: Option<Instant>,
    job: Option<Receiver<Outcome>>,
    /// The lock screen's password or PIN field.
    pub entry: String,
    /// The lock screen's 3x3 pattern nodes.
    pub pattern_nodes: Vec<u8>,
    /// The last try was wrong.
    pub wrong: bool,
    pub forgetting: Forgetting,
    /// What was asked for from outside while locked, in the order it
    /// arrived, replayed once unlocked: a clicked notification's message, a
    /// chat a link named, or a group invite. Each names something the lock
    /// would otherwise hide, so it waits rather than being dropped, and the
    /// last one asked for ends up on screen.
    pub deferred: Vec<Deferred>,
    /// The Settings lock form, when open.
    pub form: Option<Form>,
}

impl std::fmt::Debug for AppLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppLock")
            .field("locked", &self.locked)
            .field("method", &self.method)
            .field("failures", &self.failures)
            .finish_non_exhaustive()
    }
}

impl AppLock {
    /// Starts locked when a credential is set, as the app does at start.
    pub fn new(locked: bool) -> Self {
        Self::new_with_method(locked, LockMethod::Password)
    }

    /// Starts with an explicit lock state and active [`LockMethod`].
    pub fn new_with_method(locked: bool, method: LockMethod) -> Self {
        let clock: Clock = Arc::new(Instant::now);
        Self {
            last_input: clock(),
            clock,
            locked,
            method,
            failures: 0,
            retry_at: None,
            job: None,
            entry: String::new(),
            pattern_nodes: Vec::new(),
            wrong: false,
            forgetting: Forgetting::No,
            deferred: Vec::new(),
            form: None,
        }
    }

    /// Returns the lock method used by the unlock screen.
    pub fn method(&self) -> LockMethod {
        self.method
    }

    /// Updates the active lock method, clearing half-entered lock screen input
    /// when switching methods.
    pub fn set_method(&mut self, method: LockMethod) {
        if self.method != method {
            self.method = method;
            self.entry.clear();
            self.pattern_nodes.clear();
            self.wrong = false;
        }
    }

    /// Replaces the clock, and counts inactivity from its present.
    pub fn set_clock(&mut self, clock: Clock) {
        self.last_input = clock();
        self.clock = clock;
    }

    pub fn now(&self) -> Instant {
        (self.clock)()
    }

    pub fn is_locked(&self) -> bool {
        self.locked
    }

    /// Holds `request` until the unlock, after everything asked for before
    /// it. A newer request of the same kind replaces the older one, which
    /// would only be covered by it.
    pub fn defer(&mut self, request: Deferred) {
        let kind = std::mem::discriminant(&request);
        self.deferred
            .retain(|held| std::mem::discriminant(held) != kind);
        self.deferred.push(request);
    }

    /// Adds a link's text to the chat request it came with, when that
    /// request is the one waiting for the unlock.
    pub fn defer_text(&mut self, chat: &str, text: String) {
        if let Some(Deferred::Chat(request)) = self
            .deferred
            .iter_mut()
            .find(|held| matches!(held, Deferred::Chat(_)))
            && request.chat == chat
        {
            request.text = Some(text);
        }
    }

    /// Someone used the window: the inactivity count starts again.
    pub fn note_input(&mut self) {
        self.last_input = self.now();
    }

    /// How long until `after` of inactivity has passed; zero once it has.
    pub fn idle_left(&self, after: Duration) -> Duration {
        after.saturating_sub(self.now().saturating_duration_since(self.last_input))
    }

    /// Locks, forgetting anything half entered on a previous lock screen.
    pub fn lock(&mut self) {
        self.locked = true;
        self.entry.clear();
        self.pattern_nodes.clear();
        self.wrong = false;
        self.forgetting = Forgetting::No;
        self.form = None;
    }

    /// Lifts the lock without a credential: when the lock itself is gone,
    /// after unlinking or when it was turned off.
    pub fn release(&mut self) {
        self.locked = false;
        self.entry.clear();
        self.pattern_nodes.clear();
        self.wrong = false;
        self.forgetting = Forgetting::No;
        self.failures = 0;
        self.retry_at = None;
        self.last_input = self.now();
    }

    /// How long until another attempt may be tried, if it must wait.
    pub fn wait_left(&self) -> Option<Duration> {
        let at = self.retry_at?;
        let left = at.saturating_duration_since(self.now());
        (!left.is_zero()).then_some(left)
    }

    /// Whether a check is running.
    pub fn checking(&self) -> bool {
        self.job.is_some()
    }

    /// Whether the lock screen may try its current credential now.
    pub fn can_try(&self) -> bool {
        self.can_try_with(self.method)
    }

    /// Whether the lock screen has a submittable attempt for `method`.
    pub fn can_try_with(&self, method: LockMethod) -> bool {
        if !self.locked || self.checking() || self.wait_left().is_some() {
            return false;
        }
        match method {
            LockMethod::Password => !self.entry.is_empty(),
            LockMethod::Pin => validate_pin(&self.entry),
            LockMethod::Pattern => {
                normalize_pattern(&self.pattern_nodes).len() >= MIN_PATTERN_NODES
                    || parse_pattern(&self.entry)
                        .is_some_and(|nodes| nodes.len() >= MIN_PATTERN_NODES)
            }
        }
    }

    /// Checks the lock screen's current attempt against `stored` on a thread,
    /// using the active [`LockMethod`] stored on `self`.
    pub fn try_unlock(&mut self, stored: &str, wake: impl Fn() + Send + 'static) {
        self.try_unlock_with(stored, self.method, wake);
    }

    /// Checks the lock screen's current attempt against `stored` on a thread
    /// using an explicit `method`.
    pub fn try_unlock_with(
        &mut self,
        stored: &str,
        method: LockMethod,
        wake: impl Fn() + Send + 'static,
    ) {
        self.method = method;
        if !self.can_try_with(method) {
            return;
        }
        let attempt = match method {
            LockMethod::Password | LockMethod::Pin => {
                self.pattern_nodes.clear();
                std::mem::take(&mut self.entry)
            }
            LockMethod::Pattern => {
                if !self.pattern_nodes.is_empty() {
                    let nodes = std::mem::take(&mut self.pattern_nodes);
                    self.entry.clear();
                    pattern_string(&normalize_pattern(&nodes))
                } else {
                    std::mem::take(&mut self.entry)
                }
            }
        };
        self.wrong = false;
        self.spawn(
            Work::Unlock {
                stored: stored.to_owned(),
                method,
                attempt,
            },
            wake,
        );
    }

    /// Submits the Settings form: checks it, then verifies the current
    /// credential and makes the new verifier on a thread.
    pub fn submit_form(&mut self, stored: Option<&str>, wake: impl Fn() + Send + 'static) {
        if self.checking() {
            return;
        }
        let Some(form) = self.form.as_mut() else {
            return;
        };
        if let Err(error) = form.check() {
            form.error = Some(error);
            return;
        }
        form.error = None;
        form.busy = true;
        let current = form.take_current();
        let new = form.take_new();
        form.clear_confirm();
        let work = Work::Form {
            mode: form.mode,
            method: form.method,
            current_method: form.current_method,
            stored: stored.map(str::to_owned),
            current,
            new,
        };
        self.spawn(work, wake);
    }

    fn spawn(&mut self, work: Work, wake: impl Fn() + Send + 'static) {
        let (sender, receiver) = std::sync::mpsc::channel();
        let spawned = std::thread::Builder::new()
            .name("app-lock".into())
            .spawn(move || {
                let _ = sender.send(run(work));
                wake();
            });
        match spawned {
            Ok(_) => self.job = Some(receiver),
            Err(error) => log::warn!("could not check the app lock credential: {error}"),
        }
    }

    /// The finished check, if there is one.
    pub fn poll(&mut self) -> Option<Outcome> {
        let receiver = self.job.as_ref()?;
        match receiver.try_recv() {
            Ok(outcome) => {
                self.job = None;
                Some(outcome)
            }
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => {
                self.job = None;
                if let Some(form) = &mut self.form {
                    form.busy = false;
                }
                None
            }
        }
    }

    /// Waits for the running check; for tests.
    #[cfg(test)]
    pub fn wait(&mut self) -> Option<Outcome> {
        let outcome = self
            .job
            .as_ref()?
            .recv_timeout(Duration::from_secs(30))
            .ok();
        self.job = None;
        outcome
    }

    /// Applies the lock screen's answer.
    pub fn unlocked(&mut self, matched: bool) {
        if matched {
            self.release();
            return;
        }
        self.failures = self.failures.saturating_add(1);
        self.wrong = true;
        self.pattern_nodes.clear();
        let wait = wait_after(self.failures);
        self.retry_at = (!wait.is_zero()).then(|| self.now() + wait);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// A clock that moves only when told to.
    fn manual_clock() -> (Clock, Arc<Mutex<Instant>>) {
        let now = Arc::new(Mutex::new(Instant::now()));
        let read = Arc::clone(&now);
        (Arc::new(move || *read.lock().unwrap()), now)
    }

    fn advance(now: &Mutex<Instant>, by: Duration) {
        *now.lock().unwrap() += by;
    }

    fn verifier_for_with_rounds(method: LockMethod, raw: &str, rounds: u32) -> String {
        let payload = canonical_payload(method, raw).expect("valid payload");
        verifier_with_rounds(&payload, rounds)
    }

    #[test]
    fn a_verifier_is_salted_slow_and_accepts_only_its_password() {
        let first = verifier_with_rounds("correct horse", 1_000);
        let second = verifier_with_rounds("correct horse", 1_000);
        assert_ne!(first, second, "each verifier has its own salt");
        assert!(first.starts_with("pbkdf2-sha256$1000$"));
        assert!(!first.contains("correct horse"));
        assert!(verifies(&first, "correct horse"));
        assert!(verifies(&second, "correct horse"));
        assert!(!verifies(&first, "correct hors"));
        assert!(!verifies(&first, "correct horse "));
        assert!(!verifies(&first, ""));
    }

    #[test]
    fn new_verifiers_use_the_full_round_count() {
        let stored = verifier("secret-password");
        assert!(stored.starts_with(&format!("pbkdf2-sha256${ROUNDS}$")));
        assert!(verifies(&stored, "secret-password"));
        assert!(verifies_for(
            LockMethod::Password,
            &stored,
            "secret-password"
        ));
    }

    #[test]
    fn malformed_or_foreign_verifiers_match_nothing() {
        let good = verifier_with_rounds("password", 10);
        let parts: Vec<&str> = good.split('$').collect();
        for stored in [
            String::new(),
            "password".to_owned(),
            format!("scrypt${}${}${}", parts[1], parts[2], parts[3]),
            format!("pbkdf2-sha256$0${}${}", parts[2], parts[3]),
            format!("pbkdf2-sha256$99999999${}${}", parts[2], parts[3]),
            format!("pbkdf2-sha256$10$zz${}", parts[3]),
            format!("{good}$extra"),
        ] {
            assert!(!verifies(&stored, "password"), "{stored}");
        }
    }

    #[test]
    fn pin_validation_and_pbkdf2_verification() {
        assert!(!validate_pin(""));
        assert!(!validate_pin("123"));
        assert!(validate_pin("1234"));
        assert!(validate_pin("01234567"));
        assert!(!validate_pin("012345678"));
        assert!(!validate_pin("12a4"));
        assert!(!validate_pin("12 4"));

        assert_eq!(
            canonical_payload(LockMethod::Pin, "123"),
            Err(FormError::InvalidPin)
        );
        assert_eq!(
            canonical_payload(LockMethod::Pin, "1234"),
            Ok("pin:1234".to_owned())
        );

        let stored = verifier_for(LockMethod::Pin, "4829").unwrap();
        assert!(stored.starts_with(&format!("pbkdf2-sha256${ROUNDS}$")));
        assert!(verifies_for(LockMethod::Pin, &stored, "4829"));
        assert!(!verifies_for(LockMethod::Pin, &stored, "4828"));
        assert!(!verifies_for(LockMethod::Pin, &stored, "482"));
    }

    #[test]
    fn pattern_midpoint_insertion_deduplication_and_pbkdf2_verification() {
        // All 8 collinear midpoint pairs on the 3x3 grid.
        for (a, b, mid) in [
            (0, 2, 1),
            (3, 5, 4),
            (6, 8, 7),
            (0, 6, 3),
            (1, 7, 4),
            (2, 8, 5),
            (0, 8, 4),
            (2, 6, 4),
        ] {
            assert_eq!(pattern_midpoint(a, b), Some(mid), "{a}->{b}");
            assert_eq!(pattern_midpoint(b, a), Some(mid), "{b}->{a}");
            assert_eq!(normalize_pattern(&[a, b]), vec![a, mid, b]);
            assert_eq!(normalize_pattern(&[b, a]), vec![b, mid, a]);
        }

        // Already-visited midpoint is not inserted twice.
        assert_eq!(normalize_pattern(&[1, 0, 2]), vec![1, 0, 2]);
        assert_eq!(normalize_pattern(&[4, 0, 8, 2, 6]), vec![4, 0, 8, 5, 2, 6]);
        // Duplicate and out-of-range nodes are ignored cleanly.
        assert_eq!(
            normalize_pattern(&[0, 0, 9, 255, 2, 8]),
            vec![0, 1, 2, 5, 8]
        );
        assert_eq!(pattern_string(&[0, 1, 2, 5]), "0-1-2-5");

        assert_eq!(
            canonical_payload(LockMethod::Pattern, "0-1-2"),
            Err(FormError::PatternTooShort)
        );
        assert_eq!(
            canonical_payload(LockMethod::Pattern, "0-2-8"),
            Ok("pattern:0-1-2-5-8".to_owned())
        );
        assert_eq!(
            canonical_payload(LockMethod::Pattern, "0-9-2-3"),
            Err(FormError::PatternTooShort)
        );

        let stored = verifier_for(LockMethod::Pattern, "0-2-5-8").unwrap();
        // Equivalent normalized form matches even when midpoint 1 is explicit.
        assert!(verifies_for(LockMethod::Pattern, &stored, "0-1-2-5-8"));
        assert!(verifies_for(LockMethod::Pattern, &stored, "0-2-5-8"));
        assert!(!verifies_for(LockMethod::Pattern, &stored, "0-1-2-5-7"));
        assert!(!verifies_for(LockMethod::Pattern, &stored, "0-1-2"));
    }

    #[test]
    fn cross_method_domain_separation_blocks_collisions() {
        let pin_hash = verifier_for_with_rounds(LockMethod::Pin, "1234", 10);
        let password_hash = verifier_for_with_rounds(LockMethod::Password, "1234", 10);
        assert!(verifies_for(LockMethod::Pin, &pin_hash, "1234"));
        assert!(verifies_for(LockMethod::Password, &password_hash, "1234"));
        assert!(
            !verifies_for(LockMethod::Password, &pin_hash, "1234"),
            "PIN verifier must not unlock under Password method"
        );
        assert!(
            !verifies_for(LockMethod::Pin, &password_hash, "1234"),
            "Password verifier must not unlock under PIN method"
        );

        let pattern_hash = verifier_for_with_rounds(LockMethod::Pattern, "0-1-2-5", 10);
        assert!(!verifies_for(
            LockMethod::Password,
            &pattern_hash,
            "0-1-2-5"
        ));
        let pw_pattern_hash = verifier_for_with_rounds(LockMethod::Password, "0-1-2-5", 10);
        assert!(!verifies_for(
            LockMethod::Pattern,
            &pw_pattern_hash,
            "0-1-2-5"
        ));
    }

    #[test]
    fn chat_lock_hash_and_verify_match_settings_format_and_domain_separate() {
        // Password mode stays 100% compatible with Settings::chat_lock_code_hash.
        let mut settings = crate::settings::Settings::default();
        settings.set_chat_lock_code(Some("my-secret"));
        let legacy_hash = settings.chat_lock_code_hash.clone().unwrap();
        assert!(verify_chat_lock(
            LockMethod::Password,
            "my-secret",
            &legacy_hash
        ));
        assert!(verify_chat_lock(
            LockMethod::Password,
            "  my-secret  ",
            &legacy_hash
        ));
        assert!(!verify_chat_lock(
            LockMethod::Password,
            "wrong",
            &legacy_hash
        ));

        let pw_hash = hash_chat_lock(LockMethod::Password, "1234").unwrap();
        settings.chat_lock_code_hash = Some(pw_hash.clone());
        assert!(settings.verifies_chat_lock_code("1234"));
        assert!(!verify_chat_lock(LockMethod::Pin, "1234", &pw_hash));

        let pin_hash = hash_chat_lock(LockMethod::Pin, "1234").unwrap();
        assert!(verify_chat_lock(LockMethod::Pin, "1234", &pin_hash));
        assert!(!verify_chat_lock(LockMethod::Password, "1234", &pin_hash));
        assert!(!verify_chat_lock(LockMethod::Pin, "1235", &pin_hash));
        assert_eq!(
            hash_chat_lock(LockMethod::Pin, "12"),
            Err(FormError::InvalidPin)
        );

        let pat_hash = hash_chat_lock(LockMethod::Pattern, "0-2-8").unwrap();
        assert!(verify_chat_lock(
            LockMethod::Pattern,
            "0-1-2-5-8",
            &pat_hash
        ));
        assert!(!verify_chat_lock(
            LockMethod::Password,
            "0-1-2-5-8",
            &pat_hash
        ));
        assert_eq!(
            hash_chat_lock(LockMethod::Pattern, "0-1"),
            Err(FormError::PatternTooShort)
        );
    }

    #[test]
    fn repeated_failures_wait_longer_up_to_a_limit() {
        assert_eq!(wait_after(1), Duration::ZERO);
        assert_eq!(wait_after(2), Duration::ZERO);
        assert_eq!(wait_after(3), Duration::from_secs(1));
        assert_eq!(wait_after(4), Duration::from_secs(2));
        assert_eq!(wait_after(5), Duration::from_secs(4));
        assert_eq!(wait_after(8), MAX_WAIT);
        assert_eq!(wait_after(u32::MAX), MAX_WAIT);
    }

    #[test]
    fn inactivity_is_counted_on_the_injected_clock() {
        let (clock, now) = manual_clock();
        let mut lock = AppLock::new(false);
        lock.set_clock(clock);
        let after = Duration::from_secs(60);
        assert_eq!(lock.idle_left(after), after);
        advance(&now, Duration::from_secs(45));
        assert_eq!(lock.idle_left(after), Duration::from_secs(15));
        lock.note_input();
        assert_eq!(lock.idle_left(after), after);
        advance(&now, Duration::from_secs(61));
        assert!(lock.idle_left(after).is_zero());
    }

    #[test]
    fn wrong_passwords_back_off_and_a_right_one_resets() {
        let (clock, now) = manual_clock();
        let mut lock = AppLock::new(true);
        lock.set_clock(clock);
        let stored = verifier_with_rounds("right-password", 10);
        for attempt in 1..=3 {
            lock.entry = "wrong-password".into();
            assert!(lock.can_try(), "attempt {attempt}");
            lock.try_unlock(&stored, || {});
            assert!(lock.entry.is_empty(), "the field empties once submitted");
            let outcome = lock.wait();
            assert_eq!(outcome, Some(Outcome::Unlock(false)));
            lock.unlocked(false);
            assert!(lock.is_locked() && lock.wrong);
        }
        // The third wrong password makes the next try wait a second.
        lock.entry = "right-password".into();
        assert_eq!(lock.wait_left(), Some(Duration::from_secs(1)));
        assert!(!lock.can_try());
        lock.try_unlock(&stored, || {});
        assert!(!lock.checking(), "a try during the wait is not made");
        advance(&now, Duration::from_secs(1));
        assert!(lock.can_try());
        lock.try_unlock(&stored, || {});
        assert_eq!(lock.wait(), Some(Outcome::Unlock(true)));
        lock.unlocked(true);
        assert!(!lock.is_locked());
        assert!(!lock.wrong);
        assert_eq!(lock.wait_left(), None);
        // The count starts over for the next lock.
        lock.lock();
        lock.unlocked(false);
        assert_eq!(lock.wait_left(), None);
    }

    #[test]
    fn pin_and_pattern_unlock_flows_work_on_app_lock() {
        let pin_stored = verifier_for_with_rounds(LockMethod::Pin, "2580", 10);
        let mut lock = AppLock::new_with_method(true, LockMethod::Pin);
        lock.entry = "258".into();
        assert!(!lock.can_try(), "PIN under 4 digits cannot submit");
        lock.entry = "2580".into();
        assert!(lock.can_try());
        lock.try_unlock(&pin_stored, || {});
        assert_eq!(lock.wait(), Some(Outcome::Unlock(true)));
        lock.unlocked(true);
        assert!(!lock.is_locked());

        let pat_stored = verifier_for_with_rounds(LockMethod::Pattern, "0-1-2-5-8", 10);
        lock.set_method(LockMethod::Pattern);
        lock.lock();
        lock.pattern_nodes = vec![0, 1, 2];
        assert!(!lock.can_try(), "pattern under 4 nodes cannot submit");
        // Collinear skip 0->2->8 normalizes to 0-1-2-5-8 (5 nodes).
        lock.pattern_nodes = vec![0, 2, 8];
        assert!(lock.can_try());
        lock.try_unlock(&pat_stored, || {});
        assert!(lock.pattern_nodes.is_empty());
        assert_eq!(lock.wait(), Some(Outcome::Unlock(true)));
        lock.unlocked(true);
        assert!(!lock.is_locked());
    }

    #[test]
    fn a_new_password_needs_six_characters_typed_twice() {
        let mut form = Form::new(FormMode::Set);
        form.new = "five5".into();
        form.confirm = "five5".into();
        assert_eq!(form.check(), Err(FormError::TooShort));
        form.new = "sixsix".into();
        assert_eq!(form.check(), Err(FormError::Mismatch));
        form.confirm = "sixsix".into();
        assert_eq!(form.check(), Ok(()));
        // Characters, not bytes.
        form.new = "ééééé".into();
        form.confirm = "ééééé".into();
        assert_eq!(form.check(), Err(FormError::TooShort));
    }

    #[test]
    fn pin_and_pattern_forms_validate_and_switch_methods() {
        let mut form = Form::new(FormMode::Set);
        form.set_method(LockMethod::Pin);
        form.new = "12a".into();
        form.confirm = "12a".into();
        assert_eq!(form.check(), Err(FormError::InvalidPin));
        form.new = "1234".into();
        form.confirm = "1235".into();
        assert_eq!(form.check(), Err(FormError::Mismatch));
        form.confirm = "1234".into();
        assert_eq!(form.check(), Ok(()));

        form.set_method(LockMethod::Pattern);
        assert!(form.new.is_empty() && form.confirm.is_empty());
        form.pattern_nodes = vec![0, 1, 2];
        form.confirm_pattern_nodes = vec![0, 1, 2];
        assert_eq!(form.check(), Err(FormError::PatternTooShort));
        form.pattern_nodes = vec![0, 2, 8];
        form.confirm_pattern_nodes = vec![0, 1, 2, 5];
        assert_eq!(form.check(), Err(FormError::Mismatch));
        form.confirm_pattern_nodes = vec![0, 1, 2, 5, 8];
        assert_eq!(form.check(), Ok(()));
    }

    #[test]
    fn changing_or_turning_off_requires_the_current_password() {
        let stored = verifier_with_rounds("old-password", 10);
        let mut lock = AppLock::new(false);
        lock.form = Some(Form::new(FormMode::TurnOff));
        lock.form.as_mut().unwrap().current = "not-it".into();
        lock.submit_form(Some(&stored), || {});
        assert!(lock.form.as_ref().unwrap().busy);
        assert_eq!(lock.wait(), Some(Outcome::WrongCurrent));
        lock.form.as_mut().unwrap().current = "old-password".into();
        lock.submit_form(Some(&stored), || {});
        assert_eq!(lock.wait(), Some(Outcome::TurnOff));

        let mut form = Form::new(FormMode::Change);
        form.current = "not-it".into();
        form.new = "new-password".into();
        form.confirm = "new-password".into();
        lock.form = Some(form.clone());
        lock.submit_form(Some(&stored), || {});
        assert_eq!(lock.wait(), Some(Outcome::WrongCurrent));
        form.current = "old-password".into();
        lock.form = Some(form);
        lock.submit_form(Some(&stored), || {});
        let Some(Outcome::Set {
            verifier: new,
            method,
        }) = lock.wait()
        else {
            panic!("expected a new verifier");
        };
        assert_eq!(method, LockMethod::Password);
        assert!(verifies(&new, "new-password"));
        assert!(!verifies(&new, "old-password"));
        let form = lock.form.as_ref().unwrap();
        assert!(form.current.is_empty() && form.new.is_empty() && form.confirm.is_empty());
    }

    #[test]
    fn changing_from_pin_to_pattern_verifies_pin_and_emits_pattern_method() {
        let stored_pin = verifier_for_with_rounds(LockMethod::Pin, "4321", 10);
        let mut lock = AppLock::new_with_method(false, LockMethod::Pin);
        let mut form = Form::with_method(FormMode::Change, LockMethod::Pin);
        form.set_method(LockMethod::Pattern);
        form.current = "4321".into();
        form.pattern_nodes = vec![0, 2, 8];
        form.confirm_pattern_nodes = vec![0, 1, 2, 5, 8];
        lock.form = Some(form);
        lock.submit_form(Some(&stored_pin), || {});
        let Some(Outcome::Set { verifier, method }) = lock.wait() else {
            panic!("expected Outcome::Set");
        };
        assert_eq!(method, LockMethod::Pattern);
        assert!(verifies_for(LockMethod::Pattern, &verifier, "0-1-2-5-8"));
        assert!(!verifies_for(LockMethod::Pin, &verifier, "4321"));
    }

    #[test]
    fn an_invalid_form_is_refused_without_a_check() {
        let mut lock = AppLock::new(false);
        let mut form = Form::new(FormMode::Set);
        form.new = "short".into();
        form.confirm = "short".into();
        lock.form = Some(form);
        lock.submit_form(None, || {});
        assert!(!lock.checking());
        assert_eq!(lock.form.as_ref().unwrap().error, Some(FormError::TooShort));
    }
}
