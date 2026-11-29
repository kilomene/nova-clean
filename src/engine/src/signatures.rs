//! Versioned signature rules: hash signatures and byte-pattern signatures.
//! Rules carry name, category, severity and optional expiry (unix day) so a
//! stale rule can be retired instead of silently causing false positives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}
#[derive(Debug, Clone)]
pub struct PatternRule {
    pub id: &'static str,
    pub threat_name: &'static str,
    pub category: &'static str,
    pub severity: Severity,
    pub pattern: &'static [u8],
    pub expires_unix_day: Option<u64>,
}
#[derive(Debug, Clone)]
pub struct HashRule {
    pub threat_name: &'static str,
    pub category: &'static str,
    pub severity: Severity,
    pub sha256_hex: &'static str,
}
/// The EICAR antivirus test string — a harmless, industry-standard test
/// artifact (not malware). Detecting it proves the pipeline end-to-end.
pub const EICAR_PATTERN: &[u8] =
    br#"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"#;
pub fn builtin_pattern_rules() -> Vec<PatternRule> {
    vec![PatternRule {
        id: "TEST.EICAR.001",
        threat_name: "EICAR-Test-File",
        category: "Test",
        severity: Severity::High,
        pattern: EICAR_PATTERN,
        expires_unix_day: None,
    }]
}
/// Known-bad hashes ship in versioned signature files, not hard-coded here;
/// this empty default is intentional — see signatures/README.md.
pub fn builtin_hash_rules() -> Vec<HashRule> {
    Vec::new()
}
pub fn find_pattern(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

impl Severity {
    pub fn parse(s: &str) -> Option<Severity> {
        match s.to_ascii_lowercase().as_str() {
            "critical" => Some(Severity::Critical),
            "high" => Some(Severity::High),
            "medium" => Some(Severity::Medium),
            "low" => Some(Severity::Low),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
        }
    }
}

/// What a signature rule asserts about a matched file (Phase 2 §5).
/// Classification is evidence-based: a rule may only carry `Malware` when
/// it matches exact content (a full-file hash or a validated byte pattern)
/// — never because of a file's name or location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetectionClass {
    Malware,
    PotentiallyUnwanted,
}
impl DetectionClass {
    pub fn parse(s: &str) -> Option<DetectionClass> {
        match s.to_ascii_lowercase().as_str() {
            "malware" => Some(DetectionClass::Malware),
            "pua" | "potentially-unwanted" => Some(DetectionClass::PotentiallyUnwanted),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            DetectionClass::Malware => "malware",
            DetectionClass::PotentiallyUnwanted => "pua",
        }
    }
}

/// Owned hash rule (loaded from a signature database file).
#[derive(Debug, Clone)]
pub struct HashRuleOwned {
    pub threat_name: String,
    pub category: String,
    pub severity: Severity,
    pub sha256_hex: String,
    /// Phase 2 metadata: classification, family, provenance of the rule.
    pub class: DetectionClass,
    pub family: String,
    pub source: String,
}
/// Owned byte-pattern rule (loaded from a signature database file).
#[derive(Debug, Clone)]
pub struct PatternRuleOwned {
    pub id: String,
    pub threat_name: String,
    pub category: String,
    pub severity: Severity,
    pub pattern: Vec<u8>,
    pub expires_unix_day: Option<u64>,
    /// Phase 2 metadata: classification, family, provenance of the rule.
    pub class: DetectionClass,
    pub family: String,
    pub source: String,
}

/// The local signature database. NOVA Clean is OFFLINE-FIRST: the complete
/// database is a local file (delivered by the signed update channel or shipped
/// with the installer); scanning never needs a network connection.
#[derive(Debug, Clone, Default)]
pub struct SignatureDb {
    pub version: String,
    pub hash_rules: Vec<HashRuleOwned>,
    pub pattern_rules: Vec<PatternRuleOwned>,
    /// Phase 2 verified-database metadata (zero/None for the built-in and
    /// legacy v1 file loads): the monotonic package counter (rollback
    /// protection), and the database validity window in unix days.
    pub counter: u64,
    pub created_unix_day: u64,
    pub expires_unix_day: Option<u64>,
    /// Lookup index over hash_rules (sha256 hex -> position), built by
    /// `rebuild_index` after every load so `match_hash` is O(1) instead of
    /// a linear scan per file (Phase 2 §6).
    pub hash_index: std::collections::HashMap<String, usize>,
}

impl SignatureDb {
    /// Built-in rules only (EICAR test pattern). Real deployments load the
    /// versioned database file with `load`.
    pub fn builtin() -> Self {
        let mut db = SignatureDb {
            version: "builtin".into(),
            ..Default::default()
        };
        for r in builtin_pattern_rules() {
            db.pattern_rules.push(PatternRuleOwned {
                id: r.id.into(),
                threat_name: r.threat_name.into(),
                category: r.category.into(),
                severity: r.severity.clone(),
                pattern: r.pattern.to_vec(),
                expires_unix_day: r.expires_unix_day,
                class: DetectionClass::Malware,
                family: "TestFile".into(),
                source: "eicar-standard".into(),
            });
        }
        db.rebuild_index();
        db
    }

    /// (Re)build the O(1) hash lookup index from `hash_rules`.
    pub fn rebuild_index(&mut self) {
        self.hash_index.clear();
        for (i, r) in self.hash_rules.iter().enumerate() {
            self.hash_index.insert(r.sha256_hex.clone(), i);
        }
    }

    /// Parse a signature database file. Format (UTF-8, `#` comments):
    ///   version <version-string>
    ///   hash <sha256-hex> <severity> <category> <threat name...>
    ///   pattern <id> <severity> <expires-unix-day|-> <category> <threat name...> <hex:pattern>
    /// The hex pattern is the LAST field and is prefixed `hex:`.
    /// Returns the db plus a list of per-line errors (bad lines are skipped,
    /// never silently treated as rules).
    pub fn load(text: &str) -> (SignatureDb, Vec<String>) {
        let mut db = SignatureDb::default();
        let mut errors = Vec::new();
        for (lineno, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fail = |errors: &mut Vec<String>, msg: &str| {
                errors.push(format!("line {}: {}", lineno + 1, msg));
            };
            let mut parts = line.splitn(2, ' ');
            let kind = parts.next().unwrap_or("");
            let rest = parts.next().unwrap_or("");
            match kind {
                "version" => db.version = rest.trim().to_string(),
                "hash" => {
                    let f: Vec<&str> = rest.split_whitespace().collect();
                    if f.len() < 4 {
                        fail(
                            &mut errors,
                            "hash rule needs hash, severity, category, name",
                        );
                        continue;
                    }
                    let sev = match Severity::parse(f[1]) {
                        Some(s) => s,
                        None => {
                            fail(&mut errors, "bad severity");
                            continue;
                        }
                    };
                    if f[0].len() != 64 || !f[0].chars().all(|c| c.is_ascii_hexdigit()) {
                        fail(&mut errors, "hash must be 64 hex chars");
                        continue;
                    }
                    db.hash_rules.push(HashRuleOwned {
                        sha256_hex: f[0].to_ascii_lowercase(),
                        severity: sev,
                        category: f[2].into(),
                        threat_name: f[3..].join(" "),
                        class: DetectionClass::Malware,
                        family: String::new(),
                        source: "legacy-file".into(),
                    });
                }
                "pattern" => {
                    let f: Vec<&str> = rest.split_whitespace().collect();
                    if f.len() < 6 {
                        fail(
                            &mut errors,
                            "pattern rule needs id, severity, expiry, category, name, hex:pattern",
                        );
                        continue;
                    }
                    let sev = match Severity::parse(f[1]) {
                        Some(s) => s,
                        None => {
                            fail(&mut errors, "bad severity");
                            continue;
                        }
                    };
                    let expiry = if f[2] == "-" {
                        None
                    } else {
                        match f[2].parse::<u64>() {
                            Ok(v) => Some(v),
                            Err(_) => {
                                fail(&mut errors, "bad expiry day");
                                continue;
                            }
                        }
                    };
                    let hexpart = f[f.len() - 1];
                    let hexstr = match hexpart.strip_prefix("hex:") {
                        Some(h) => h,
                        None => {
                            fail(&mut errors, "pattern must end with hex:<bytes>");
                            continue;
                        }
                    };
                    if hexstr.len() % 2 != 0
                        || !hexstr.chars().all(|c| c.is_ascii_hexdigit())
                        || hexstr.is_empty()
                    {
                        fail(&mut errors, "bad hex pattern");
                        continue;
                    }
                    let pattern: Vec<u8> = (0..hexstr.len())
                        .step_by(2)
                        .map(|i| u8::from_str_radix(&hexstr[i..i + 2], 16).unwrap())
                        .collect();
                    db.pattern_rules.push(PatternRuleOwned {
                        id: f[0].into(),
                        severity: sev,
                        expires_unix_day: expiry,
                        category: f[3].into(),
                        threat_name: f[4..f.len() - 1].join(" "),
                        pattern,
                        class: DetectionClass::Malware,
                        family: String::new(),
                        source: "legacy-file".into(),
                    });
                }
                _ => fail(&mut errors, "unknown rule kind"),
            }
        }
        db.rebuild_index();
        (db, errors)
    }

    pub fn match_hash(&self, sha256_hex: &str) -> Option<&HashRuleOwned> {
        if let Some(&i) = self.hash_index.get(sha256_hex) {
            return self.hash_rules.get(i);
        }
        // Fallback for hand-constructed databases whose index was never
        // built (struct-literal construction in tests/callers).
        if self.hash_index.len() != self.hash_rules.len() {
            return self.hash_rules.iter().find(|r| r.sha256_hex == sha256_hex);
        }
        None
    }
    pub fn match_pattern(&self, bytes: &[u8], today_unix_day: u64) -> Option<&PatternRuleOwned> {
        self.pattern_rules.iter().find(|r| {
            r.expires_unix_day
                .map(|d| today_unix_day <= d)
                .unwrap_or(true)
                && find_pattern(bytes, &r.pattern).is_some()
        })
    }
}

#[cfg(test)]
mod db_tests {
    use super::*;
    #[test]
    fn loads_db_file() {
        let text = "\
# test db
version 2026.11.28
hash ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad high Trojan Test.BadActor
pattern TST.001 medium - Test EICAR-Like hex:41424344
pattern EXP.001 low 10 Test Expired hex:585858
";
        let (db, errors) = SignatureDb::load(text);
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(db.version, "2026.11.28");
        assert_eq!(db.hash_rules.len(), 1);
        assert_eq!(db.pattern_rules.len(), 2);
        assert!(db
            .match_hash("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
            .is_some());
        assert!(db.match_pattern(b"xxABCDyy", 0).is_some());
        // Expired rule (day 10) does not match on day 11.
        let only_expired = SignatureDb {
            pattern_rules: vec![db.pattern_rules[1].clone()],
            ..Default::default()
        };
        assert!(only_expired.match_pattern(b"XXX", 11).is_none());
        assert!(only_expired.match_pattern(b"XXX", 10).is_some());
    }
    #[test]
    fn bad_lines_reported_not_loaded() {
        let (db, errors) = SignatureDb::load("hash zz high X Y\nbogus line\n");
        assert_eq!(db.hash_rules.len(), 0);
        assert_eq!(errors.len(), 2);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn finds_eicar() {
        let mut v = b"prefix ".to_vec();
        v.extend_from_slice(EICAR_PATTERN);
        assert!(find_pattern(&v, EICAR_PATTERN).is_some());
    }
    #[test]
    fn no_false_positive_on_clean_text() {
        assert!(find_pattern(b"a perfectly ordinary file", EICAR_PATTERN).is_none());
    }
}
