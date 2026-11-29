//! Phase 2: the signed, versioned local detection database.
//!
//! A definition package is a SINGLE self-describing text file (`defs.db`):
//!
//! ```text
//! novaclean-defs 2
//! version <version-string>
//! counter <monotonic u64>
//! created_unix_day <u64>
//! expires_unix_day <u64>
//! hash <sha256-hex> <severity> <class> <family> <source> <threat name...>
//! pattern <id> <severity> <expires-unix-day|-> <class> <family> <source> <name...> hex:<hex>
//! content-sha256 <sha256 of every preceding line, LF-joined>
//! signature <ed25519 signature (hex) over every preceding line, LF-joined>
//! ```
//!
//! Integrity is cryptographic, end to end (Phase 2 §1/§2): the content
//! hash pins the rule set, and the Ed25519 signature — verified against
//! the release public key compiled into this crate — pins the content
//! hash and the header. The matching PRIVATE key never ships in the
//! product or the repository; it lives only in the offline release vault
//! (see docs/DEFINITIONS.md). A database that fails ANY check is rejected
//! whole: there is no partial trust.
//!
//! Rule syntax is validated strictly at load (Phase 2 §1 "validated
//! byte-pattern signatures"): malformed lines, unknown classes, bad
//! severities, non-hex hashes/patterns, empty patterns and over-long
//! patterns are all hard errors in a signed package — a signed file with
//! a broken rule is a build defect, not something to silently skip.
//!
//! The on-disk store (`DefsStore`) keeps exactly three files in the
//! definitions directory:
//!   defs.db           — the active package (atomically replaced)
//!   defs.previous.db  — the previous package (one-step rollback)
//!   defs-state.txt    — informational: counter + version last activated
//! Activation is write-temp-then-rename, so an interrupted apply leaves
//! either the old or the new package — never a torn one. If the active
//! package ever fails verification at load (torn write, tampering), the
//! store falls back to the previous package and reports the recovery.

use std::path::{Path, PathBuf};

use crate::hash::{ct_eq, sha256_hex};
use crate::signatures::{DetectionClass, HashRuleOwned, PatternRuleOwned, Severity, SignatureDb};

/// The NOVA Clean definitions release public key (Ed25519, hex). The
/// private half is held ONLY in the offline release vault
/// (~/workspace/nova-clean-specs/keys/, never in this repository, never in
/// the installer). Rotating definitions signing means shipping a new
/// engine build carrying the new public key.
pub const DEFS_PUBLIC_KEY_HEX: &str =
    "5081a1d8f85ae144c041861049c687ce903d4a0008ded44aa8c013f8b9ee7a86";

pub fn defs_public_key() -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&DEFS_PUBLIC_KEY_HEX[i * 2..i * 2 + 2], 16).unwrap_or(0);
    }
    out
}

/// Longest accepted byte pattern (bounds matching cost per rule).
pub const MAX_PATTERN_BYTES: usize = 4096;
/// Most rules accepted in one package (bounds load memory/time).
pub const MAX_RULES: usize = 1_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefsMeta {
    pub version: String,
    pub counter: u64,
    pub created_unix_day: u64,
    pub expires_unix_day: u64,
}

#[derive(Debug, Clone)]
pub struct LoadedDefs {
    pub db: SignatureDb,
    pub meta: DefsMeta,
    /// True when today is past the package's expires_unix_day. An expired
    /// package still loads and scans (definitions going stale must not
    /// blind the product), but the status is reported as a warning
    /// everywhere it surfaces (Phase 2 §1/§2 expiration policy).
    pub expired: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DefsError {
    BadFormat(String),
    BadContentHash,
    BadSignature,
    /// The package counter is not greater than the active counter:
    /// applying it would be a rollback/downgrade (Phase 2 §2).
    StaleCounter {
        package: u64,
        active: u64,
    },
    /// No previous package exists to roll back to.
    NoPrevious,
    /// Phase 7 section 1: an UPDATE package whose expiration day has
    /// passed is rejected whole. (An already installed package that
    /// later expires still loads and scans, reported as expired:
    /// definitions going stale must not blind the product, but stale
    /// definitions must never be newly applied.)
    Expired {
        expires: u64,
        today: u64,
    },
    Io(String),
}
impl std::fmt::Display for DefsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for DefsError {}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        out.push(u8::from_str_radix(&s[i..i + 2], 16).ok()?);
    }
    Some(out)
}

fn token(s: &str) -> String {
    if s == "-" {
        String::new()
    } else {
        s.to_string()
    }
}

/// Parse + fully verify a signed definition package. Verification order:
/// structure → content hash → Ed25519 signature → strict rule validation.
/// Any failure rejects the whole package.
pub fn parse_and_verify(
    text: &str,
    public_key: &[u8; 32],
    today_unix_day: u64,
) -> Result<LoadedDefs, DefsError> {
    let bad = |m: &str| DefsError::BadFormat(m.into());
    let mut version: Option<String> = None;
    let mut counter: Option<u64> = None;
    let mut created: Option<u64> = None;
    let mut expires: Option<u64> = None;
    let mut hash_rules: Vec<HashRuleOwned> = Vec::new();
    let mut pattern_rules: Vec<PatternRuleOwned> = Vec::new();
    let mut signed_lines: Vec<&str> = Vec::new();
    let mut content_hash: Option<String> = None;
    let mut signature: Option<Vec<u8>> = None;
    let mut first = true;

    for raw in text.lines() {
        let line = raw.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(sig) = line.strip_prefix("signature ") {
            let bytes = hex_decode(sig.trim()).ok_or_else(|| bad("signature is not hex"))?;
            if bytes.len() != 64 {
                return Err(bad("signature must be 64 bytes"));
            }
            signature = Some(bytes);
            break;
        }
        if let Some(hash) = line.strip_prefix("content-sha256 ") {
            // The content hash covers every line BEFORE this one; this
            // line itself joins the signed content for the signature.
            let computed = sha256_hex(signed_lines.join("\n").as_bytes());
            if !ct_eq(computed.as_bytes(), hash.trim().as_bytes()) {
                return Err(DefsError::BadContentHash);
            }
            content_hash = Some(hash.trim().to_string());
            signed_lines.push(line);
            continue;
        }
        signed_lines.push(line);
        if first {
            if line != "novaclean-defs 2" {
                return Err(bad("bad magic line (want 'novaclean-defs 2')"));
            }
            first = false;
            continue;
        }
        let mut parts = line.splitn(2, ' ');
        let kind = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("");
        match kind {
            "version" => version = Some(rest.trim().to_string()),
            "counter" => {
                counter = Some(rest.trim().parse::<u64>().map_err(|_| bad("bad counter"))?)
            }
            "created_unix_day" => {
                created = Some(
                    rest.trim()
                        .parse::<u64>()
                        .map_err(|_| bad("bad created_unix_day"))?,
                )
            }
            "expires_unix_day" => {
                expires = Some(
                    rest.trim()
                        .parse::<u64>()
                        .map_err(|_| bad("bad expires_unix_day"))?,
                )
            }
            "hash" => {
                let f: Vec<&str> = rest.split_whitespace().collect();
                if f.len() < 6 {
                    return Err(bad(
                        "hash rule needs hash, severity, class, family, source, name",
                    ));
                }
                if f[0].len() != 64 || !f[0].chars().all(|c| c.is_ascii_hexdigit()) {
                    return Err(bad("hash rule: hash must be 64 hex chars"));
                }
                let severity =
                    Severity::parse(f[1]).ok_or_else(|| bad("hash rule: bad severity"))?;
                let class =
                    DetectionClass::parse(f[2]).ok_or_else(|| bad("hash rule: bad class"))?;
                hash_rules.push(HashRuleOwned {
                    sha256_hex: f[0].to_ascii_lowercase(),
                    severity,
                    category: token(f[3]),
                    threat_name: f[5..].join(" "),
                    class,
                    family: token(f[3]),
                    source: token(f[4]),
                });
            }
            "pattern" => {
                let f: Vec<&str> = rest.split_whitespace().collect();
                if f.len() < 8 {
                    return Err(bad(
                        "pattern rule needs id, severity, expiry, class, family, source, name, hex:pattern",
                    ));
                }
                let severity =
                    Severity::parse(f[1]).ok_or_else(|| bad("pattern rule: bad severity"))?;
                let rule_expires = if f[2] == "-" {
                    None
                } else {
                    Some(
                        f[2].parse::<u64>()
                            .map_err(|_| bad("pattern rule: bad expiry day"))?,
                    )
                };
                let class =
                    DetectionClass::parse(f[3]).ok_or_else(|| bad("pattern rule: bad class"))?;
                let hexpart = f[f.len() - 1];
                let hexstr = hexpart
                    .strip_prefix("hex:")
                    .ok_or_else(|| bad("pattern rule must end with hex:<bytes>"))?;
                let pattern = hex_decode(hexstr)
                    .ok_or_else(|| bad("pattern rule: pattern is not valid hex"))?;
                if pattern.is_empty() || pattern.len() > MAX_PATTERN_BYTES {
                    return Err(bad("pattern rule: pattern length out of bounds"));
                }
                pattern_rules.push(PatternRuleOwned {
                    id: f[0].into(),
                    severity,
                    expires_unix_day: rule_expires,
                    category: token(f[4]),
                    threat_name: f[6..f.len() - 1].join(" "),
                    pattern,
                    class,
                    family: token(f[4]),
                    source: token(f[5]),
                });
            }
            _ => return Err(bad("unrecognised line in definition package")),
        }
        if hash_rules.len() + pattern_rules.len() > MAX_RULES {
            return Err(bad("rule count exceeds package bound"));
        }
    }

    if content_hash.is_none() {
        return Err(bad("missing content-sha256 line"));
    }
    let signature = signature.ok_or_else(|| bad("missing signature line"))?;
    let meta = DefsMeta {
        version: version.ok_or_else(|| bad("missing version"))?,
        counter: counter.ok_or_else(|| bad("missing counter"))?,
        created_unix_day: created.ok_or_else(|| bad("missing created_unix_day"))?,
        expires_unix_day: expires.ok_or_else(|| bad("missing expires_unix_day"))?,
    };
    if meta.expires_unix_day < meta.created_unix_day {
        return Err(bad("expires_unix_day precedes created_unix_day"));
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&signature);
    let signed_content = signed_lines.join("\n");
    if !crate::ed25519::verify(public_key, signed_content.as_bytes(), &sig_arr) {
        return Err(DefsError::BadSignature);
    }
    let mut db = SignatureDb {
        version: meta.version.clone(),
        hash_rules,
        pattern_rules,
        counter: meta.counter,
        created_unix_day: meta.created_unix_day,
        expires_unix_day: Some(meta.expires_unix_day),
        hash_index: Default::default(),
    };
    db.rebuild_index();
    Ok(LoadedDefs {
        expired: today_unix_day > meta.expires_unix_day,
        db,
        meta,
    })
}

/// Build the signed package text for a rule set (release tooling + tests;
/// the signing key is supplied by the caller and never ships).
pub fn build_package(meta: &DefsMeta, rule_lines: &[String], secret_seed: &[u8; 32]) -> String {
    let mut lines: Vec<String> = vec![
        "novaclean-defs 2".into(),
        format!("version {}", meta.version),
        format!("counter {}", meta.counter),
        format!("created_unix_day {}", meta.created_unix_day),
        format!("expires_unix_day {}", meta.expires_unix_day),
    ];
    lines.extend(rule_lines.iter().cloned());
    let content_hash = sha256_hex(lines.join("\n").as_bytes());
    lines.push(format!("content-sha256 {content_hash}"));
    let signed_content = lines.join("\n");
    let (_pk, sig) = crate::ed25519::sign(secret_seed, signed_content.as_bytes());
    lines.push(format!("signature {}", crate::hash::to_hex(&sig)));
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

/// The definitions directory store: active + previous package with atomic
/// activation and one-step rollback (Phase 2 §2).
pub struct DefsStore {
    dir: PathBuf,
    public_key: [u8; 32],
}

/// A status report over the store, safe to surface in health/UI: it never
/// claims a database that did not verify.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefsStatus {
    /// current | expired | recovered-previous | missing | invalid
    pub state: String,
    pub version: String,
    pub counter: u64,
    pub hash_rules: usize,
    pub pattern_rules: usize,
    pub expires_unix_day: u64,
    pub detail: String,
}

impl DefsStore {
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            public_key: defs_public_key(),
        }
    }
    pub fn with_public_key(dir: &Path, public_key: [u8; 32]) -> Self {
        Self {
            dir: dir.to_path_buf(),
            public_key,
        }
    }
    pub fn active_path(&self) -> PathBuf {
        self.dir.join("defs.db")
    }
    pub fn previous_path(&self) -> PathBuf {
        self.dir.join("defs.previous.db")
    }
    fn state_path(&self) -> PathBuf {
        self.dir.join("defs-state.txt")
    }

    fn load_file(&self, path: &Path, today: u64) -> Result<LoadedDefs, DefsError> {
        let text = std::fs::read_to_string(path).map_err(|e| DefsError::Io(e.to_string()))?;
        parse_and_verify(&text, &self.public_key, today)
    }

    /// Load the active package. If it fails verification but the previous
    /// package verifies, the previous package is restored as active
    /// (interrupted/tampered activation recovery) and the returned status
    /// says so. Returns (db, status): on total failure the db is None and
    /// the status explains — callers fall back to the built-in rules and
    /// must report the fallback, never pretend otherwise.
    pub fn load_active(&self, today: u64) -> (Option<LoadedDefs>, DefsStatus) {
        let active = self.active_path();
        if !active.exists() {
            return (
                None,
                DefsStatus {
                    state: "missing".into(),
                    version: String::new(),
                    counter: 0,
                    hash_rules: 0,
                    pattern_rules: 0,
                    expires_unix_day: 0,
                    detail: "no definition package is installed".into(),
                },
            );
        }
        match self.load_file(&active, today) {
            Ok(loaded) => {
                let status = DefsStatus {
                    state: if loaded.expired { "expired" } else { "current" }.into(),
                    version: loaded.meta.version.clone(),
                    counter: loaded.meta.counter,
                    hash_rules: loaded.db.hash_rules.len(),
                    pattern_rules: loaded.db.pattern_rules.len(),
                    expires_unix_day: loaded.meta.expires_unix_day,
                    detail: if loaded.expired {
                        "definitions are past their expiration day; update recommended".into()
                    } else {
                        "definitions verified (Ed25519) and active".into()
                    },
                };
                (Some(loaded), status)
            }
            Err(e) => {
                // Recovery: a previous package that verifies takes over.
                let previous = self.previous_path();
                if previous.exists() {
                    if let Ok(loaded) = self.load_file(&previous, today) {
                        let _ = std::fs::copy(&previous, &active);
                        let status = DefsStatus {
                            state: "recovered-previous".into(),
                            version: loaded.meta.version.clone(),
                            counter: loaded.meta.counter,
                            hash_rules: loaded.db.hash_rules.len(),
                            pattern_rules: loaded.db.pattern_rules.len(),
                            expires_unix_day: loaded.meta.expires_unix_day,
                            detail: format!(
                                "active definitions failed verification ({e}); previous verified package restored"
                            ),
                        };
                        return (Some(loaded), status);
                    }
                }
                (
                    None,
                    DefsStatus {
                        state: "invalid".into(),
                        version: String::new(),
                        counter: 0,
                        hash_rules: 0,
                        pattern_rules: 0,
                        expires_unix_day: 0,
                        detail: format!("installed definitions failed verification: {e}"),
                    },
                )
            }
        }
    }

    pub fn status(&self, today: u64) -> DefsStatus {
        self.load_active(today).1
    }

    /// Verify + atomically activate a staged package. Rollback protection:
    /// the package counter must exceed the active package's counter (when
    /// an active package exists and verifies; when it does not verify, the
    /// previous package's counter is the floor — a tampered active file
    /// must not let an attacker reset the floor to zero by corrupting it,
    /// so an unverifiable active file with no previous package refuses
    /// activation unless there is no active file at all).
    pub fn apply_package(&self, package_text: &str, today: u64) -> Result<DefsMeta, DefsError> {
        let loaded = parse_and_verify(package_text, &self.public_key, today)?;
        if loaded.expired {
            return Err(DefsError::Expired {
                expires: loaded.meta.expires_unix_day,
                today,
            });
        }
        std::fs::create_dir_all(&self.dir).map_err(|e| DefsError::Io(e.to_string()))?;
        let active = self.active_path();
        if active.exists() {
            let floor = match self.load_file(&active, today) {
                Ok(cur) => Some(cur.meta.counter),
                Err(_) => match self.load_file(&self.previous_path(), today) {
                    Ok(prev) => Some(prev.meta.counter),
                    Err(_) => None,
                },
            };
            match floor {
                Some(f) if loaded.meta.counter <= f => {
                    return Err(DefsError::StaleCounter {
                        package: loaded.meta.counter,
                        active: f,
                    })
                }
                None => {
                    return Err(DefsError::Io(
                        "active definitions exist but do not verify; refusing activation until the store is repaired".into(),
                    ))
                }
                _ => {}
            }
            // Preserve the outgoing package for one-step rollback.
            let tmp_prev = self.dir.join("defs.previous.db.tmp");
            std::fs::copy(&active, &tmp_prev).map_err(|e| DefsError::Io(e.to_string()))?;
            std::fs::rename(&tmp_prev, self.previous_path())
                .map_err(|e| DefsError::Io(e.to_string()))?;
        }
        let tmp = self.dir.join("defs.db.tmp");
        std::fs::write(&tmp, package_text).map_err(|e| DefsError::Io(e.to_string()))?;
        // fsync the staged file before the rename so a crash cannot leave
        // a torn active package behind the rename. The handle must be
        // opened WRITABLE: on Windows, FlushFileBuffers (sync_all) on a
        // read-only handle fails with ACCESS_DENIED — the exact failure
        // the v0.3.0 gate caught on the Windows runner (Linux fsync
        // accepts a read-only fd, which is why local tests passed).
        {
            let f = std::fs::OpenOptions::new()
                .write(true)
                .open(&tmp)
                .map_err(|e| DefsError::Io(e.to_string()))?;
            f.sync_all().map_err(|e| DefsError::Io(e.to_string()))?;
        }
        std::fs::rename(&tmp, &active).map_err(|e| DefsError::Io(e.to_string()))?;
        self.write_state(&loaded.meta)?;
        Ok(loaded.meta)
    }

    /// One-step rollback: re-activate the previous package. The outgoing
    /// active package becomes the previous one (a swap), so a rollback can
    /// itself be undone.
    pub fn rollback(&self) -> Result<DefsMeta, DefsError> {
        let previous = self.previous_path();
        if !previous.exists() {
            return Err(DefsError::NoPrevious);
        }
        let today = crate::scanner::today_unix_day();
        let loaded = self.load_file(&previous, today)?;
        let active = self.active_path();
        let tmp = self.dir.join("defs.db.tmp");
        if active.exists() {
            let swap = self.dir.join("defs.swap.db");
            std::fs::copy(&active, &swap).map_err(|e| DefsError::Io(e.to_string()))?;
            std::fs::copy(&previous, &tmp).map_err(|e| DefsError::Io(e.to_string()))?;
            std::fs::rename(&tmp, &active).map_err(|e| DefsError::Io(e.to_string()))?;
            std::fs::rename(&swap, self.previous_path())
                .map_err(|e| DefsError::Io(e.to_string()))?;
        } else {
            std::fs::copy(&previous, &tmp).map_err(|e| DefsError::Io(e.to_string()))?;
            std::fs::rename(&tmp, &active).map_err(|e| DefsError::Io(e.to_string()))?;
        }
        self.write_state(&loaded.meta)?;
        Ok(loaded.meta)
    }

    fn write_state(&self, meta: &DefsMeta) -> Result<(), DefsError> {
        let tmp = self.dir.join("defs-state.txt.tmp");
        std::fs::write(
            &tmp,
            format!("counter {}\nversion {}\n", meta.counter, meta.version),
        )
        .map_err(|e| DefsError::Io(e.to_string()))?;
        std::fs::rename(&tmp, self.state_path()).map_err(|e| DefsError::Io(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Test-only keypair (RFC 8032 TEST 1 seed material pattern is NOT used;
    // this seed is generated for these tests and signs nothing real).
    const SEED: [u8; 32] = [
        0x4c, 0x9a, 0x12, 0x77, 0x3f, 0x08, 0xe1, 0x5b, 0xa4, 0x6d, 0x20, 0x9c, 0x51, 0xee, 0x03,
        0xb8, 0x7a, 0x45, 0xd6, 0x19, 0x82, 0xf0, 0x2e, 0x63, 0xac, 0x91, 0x58, 0x0d, 0xb4, 0x37,
        0x66, 0x21,
    ];

    fn pk() -> [u8; 32] {
        crate::ed25519::public_key_from_seed(&SEED)
    }

    fn meta(counter: u64) -> DefsMeta {
        DefsMeta {
            version: format!("2026.11.{counter}"),
            counter,
            created_unix_day: 100,
            expires_unix_day: 200,
        }
    }

    fn rules() -> Vec<String> {
        vec![
            format!(
                "hash {} high malware TestTrojan novaclean-seed Test.Trojan.Seed",
                crate::hash::sha256_hex(b"seed-malware-content")
            ),
            "pattern SYN.001 medium - pua TestBundleware novaclean-seed Test.PUA.Seed hex:534545442d5055412d4d41524b4552".into(),
        ]
    }

    fn store(tag: &str) -> (DefsStore, PathBuf) {
        let dir = std::env::temp_dir().join(format!("nc-defs-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        (DefsStore::with_public_key(&dir, pk()), dir)
    }

    #[test]
    fn signed_package_verifies_and_loads() {
        let pkg = build_package(&meta(1), &rules(), &SEED);
        let loaded = parse_and_verify(&pkg, &pk(), 150).unwrap();
        assert_eq!(loaded.meta.version, "2026.11.1");
        assert!(!loaded.expired);
        assert_eq!(loaded.db.hash_rules.len(), 1);
        assert_eq!(loaded.db.pattern_rules.len(), 1);
        assert_eq!(
            loaded.db.pattern_rules[0].class,
            DetectionClass::PotentiallyUnwanted
        );
        assert!(loaded
            .db
            .match_hash(&crate::hash::sha256_hex(b"seed-malware-content"))
            .is_some());
    }

    #[test]
    fn tampered_package_is_rejected() {
        let pkg = build_package(&meta(1), &rules(), &SEED);
        // Tamper with a rule (the content hash + signature both break).
        let tampered = pkg.replace("Test.Trojan.Seed", "Test.Trojan.Other");
        assert_eq!(
            parse_and_verify(&tampered, &pk(), 150).unwrap_err(),
            DefsError::BadContentHash
        );
        // Tamper with only the signature line (64 zero bytes, valid hex).
        let zero_sig = format!("signature {}", "00".repeat(64));
        let mut lines: Vec<String> = pkg.lines().map(|l| l.to_string()).collect();
        let last = lines.len() - 1;
        lines[last] = zero_sig;
        let resigned = lines.join("\n");
        assert_eq!(
            parse_and_verify(&resigned, &pk(), 150).unwrap_err(),
            DefsError::BadSignature
        );
        // Wrong key rejects.
        assert_eq!(
            parse_and_verify(&pkg, &[7u8; 32], 150).unwrap_err(),
            DefsError::BadSignature
        );
    }

    #[test]
    fn malformed_rule_in_signed_package_is_rejected() {
        let bad_rules = vec!["hash zz high malware Fam src Name".to_string()];
        let pkg = build_package(&meta(1), &bad_rules, &SEED);
        assert!(matches!(
            parse_and_verify(&pkg, &pk(), 150),
            Err(DefsError::BadFormat(_))
        ));
    }

    #[test]
    fn expired_package_loads_but_reports_expired() {
        let pkg = build_package(&meta(1), &rules(), &SEED);
        let loaded = parse_and_verify(&pkg, &pk(), 201).unwrap();
        assert!(loaded.expired);
    }

    #[test]
    fn expired_package_apply_is_rejected() {
        // Phase 7 section 1: expired definitions must never be APPLIED,
        // even when correctly signed and newer than the active package.
        let (store, dir) = store("expired-apply");
        let pkg = build_package(&meta(1), &rules(), &SEED);
        assert_eq!(
            store.apply_package(&pkg, 201).unwrap_err(),
            DefsError::Expired {
                expires: 200,
                today: 201
            }
        );
        let (loaded, status) = store.load_active(201);
        assert!(loaded.is_none());
        assert_eq!(status.state, "missing");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn apply_rollback_protection_and_recovery() {
        let (store, dir) = store("apply");
        let pkg1 = build_package(&meta(1), &rules(), &SEED);
        let m = store.apply_package(&pkg1, 150).unwrap();
        assert_eq!(m.counter, 1);
        // Same counter again = downgrade/replay: refused.
        assert_eq!(
            store.apply_package(&pkg1, 150).unwrap_err(),
            DefsError::StaleCounter {
                package: 1,
                active: 1
            }
        );
        // Counter 2 applies; counter 1 is now the previous package.
        let pkg2 = build_package(&meta(2), &rules(), &SEED);
        store.apply_package(&pkg2, 150).unwrap();
        let (active, status) = store.load_active(150);
        assert_eq!(status.counter, 2);
        assert!(active.is_some());
        // Rollback returns to counter 1 and can be undone (swap).
        let m = store.rollback().unwrap();
        assert_eq!(m.counter, 1);
        let m = store.rollback().unwrap();
        assert_eq!(m.counter, 2);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn corrupted_active_recovers_previous() {
        let (store, dir) = store("recover");
        let pkg1 = build_package(&meta(1), &rules(), &SEED);
        store.apply_package(&pkg1, 150).unwrap();
        let pkg2 = build_package(&meta(2), &rules(), &SEED);
        store.apply_package(&pkg2, 150).unwrap();
        // Corrupt the active package (tamper evidence / torn write).
        std::fs::write(store.active_path(), b"novaclean-defs 2\ngarbage").unwrap();
        let (loaded, status) = store.load_active(150);
        assert_eq!(status.state, "recovered-previous");
        assert_eq!(status.counter, 1);
        assert!(loaded.is_some());
        // The store self-healed: the active file verifies again.
        let (_, status2) = store.load_active(150);
        assert_eq!(status2.state, "current");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn missing_store_reports_missing() {
        let (store, dir) = store("missing");
        let (loaded, status) = store.load_active(150);
        assert!(loaded.is_none());
        assert_eq!(status.state, "missing");
        std::fs::remove_dir_all(&dir).ok();
    }
}
