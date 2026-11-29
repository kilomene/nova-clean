//! Snapshot platform + remediation serve commands (Phase 5).
//!
//! The Windows service collects a platform SNAPSHOT (persistence
//! entries, settings, existing files, running processes) and asks the
//! engine — over the persistent `serve` line protocol — to build the
//! remediation trace map + plan (`remediation-trace`) and, after the
//! service executes a plan, to verify what traces remain
//! (`remediation-verify`). This module is the engine side of that
//! contract: a minimal, robust JSON parser/writer (the crate is
//! std-only with zero external crates, so no serde), a
//! [`SnapshotPlatform`] implementing [`crate::remediation::Platform`]
//! from parsed snapshot data, and the two request handlers that render
//! the exact JSON response lines.
//!
//! Wire shapes (one JSON object per line):
//!
//! ```text
//! request:  {"threat":{"name":"...","classification":"malware",
//!             "files":["..."],"processes":["..."],
//!             "settings":[["key","cleanValue"],...]},
//!            "snapshot":{"persistence":[<entry>...],
//!             "settings":[["k","v"],...],"files":["..."],
//!             "processes":["..."]}}
//!   <entry> = {"id":"...","kind":"...","name":"...","target":"...",
//!              "location":"..."}
//! trace response:
//!   {"ok":true,"executable":<bool>,"refusal":"...",
//!    "trace":{"files":[...],"processes":[...],"persistence":[<entry>...],
//!             "settings":[["key","current","clean"]...],
//!             "unattributedSuspicious":[<entry>...]},
//!    "plan":[{"step":"stop-process","name":"..."},
//!            {"step":"remove-persistence","entry":<entry>},
//!            {"step":"quarantine-file","path":"..."},
//!            {"step":"restore-setting","key":"...","cleanValue":"..."},
//!            {"step":"verify-clean"}]}
//! verify response:
//!   {"ok":true,"tracesRemaining":<n>,"remaining":["file:...", ...]}
//! malformed request (either command):
//!   {"ok":false,"error":"..."}
//! ```
//!
//! `classification` `"malware"` means a confirmed detection; any other
//! value means NOT confirmed, and the trace command then reports
//! `executable:false` with the exact refusal wording
//! [`crate::remediation::execute_plan`] would produce under the default
//! policy — while still returning the trace and plan, so the owner UI
//! can show what WOULD be done.

use std::collections::HashSet;

use crate::remediation::{
    build_plan, build_trace_map, verify_clean, PersistenceEntry, PersistenceKind, PlanStep,
    Platform, RemediationPolicy, ThreatProfile,
};

/// Longest accepted JSON input, in bytes.
pub const MAX_JSON_BYTES: usize = 4 * 1024 * 1024;
/// Deepest accepted JSON nesting.
pub const MAX_JSON_DEPTH: usize = 32;

/// The exact refusal wording `execute_plan` produces under the default
/// policy for an unconfirmed detection. Kept in step with
/// remediation.rs; the serve contract pins this string.
pub const UNCONFIRMED_REFUSAL: &str = "refused: destructive remediation requires a confirmed detection (or explicit owner opt-in for heuristic actions)";

// ---------------------------------------------------------------------------
// Minimal JSON value, parser and writer.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::String(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_array(&self) -> Option<&Vec<Json>> {
        match self {
            Json::Array(a) => Some(a),
            _ => None,
        }
    }
}

struct Parser<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.pos).copied()
    }
    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }
    fn expect(&mut self, c: u8) -> Result<(), String> {
        self.skip_ws();
        if self.peek() == Some(c) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("expected '{}' at byte {}", c as char, self.pos))
        }
    }
    fn literal(&mut self, word: &str) -> Result<(), String> {
        if self.b[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(())
        } else {
            Err(format!("bad literal at byte {}", self.pos))
        }
    }

    fn value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > MAX_JSON_DEPTH {
            return Err(format!("json nesting exceeds depth {MAX_JSON_DEPTH}"));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => {
                self.pos += 1;
                let mut pairs = Vec::new();
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(Json::Object(pairs));
                }
                loop {
                    self.skip_ws();
                    let key = match self.value(depth + 1)? {
                        Json::String(s) => s,
                        _ => return Err("object key must be a string".into()),
                    };
                    self.expect(b':')?;
                    let val = self.value(depth + 1)?;
                    pairs.push((key, val));
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(Json::Object(pairs));
                        }
                        _ => return Err(format!("expected ',' or '}}' at byte {}", self.pos)),
                    }
                }
            }
            Some(b'[') => {
                self.pos += 1;
                let mut items = Vec::new();
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(Json::Array(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(Json::Array(items));
                        }
                        _ => return Err(format!("expected ',' or ']' at byte {}", self.pos)),
                    }
                }
            }
            Some(b'"') => Ok(Json::String(self.string()?)),
            Some(b't') => {
                self.literal("true")?;
                Ok(Json::Bool(true))
            }
            Some(b'f') => {
                self.literal("false")?;
                Ok(Json::Bool(false))
            }
            Some(b'n') => {
                self.literal("null")?;
                Ok(Json::Null)
            }
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(format!("unexpected character at byte {}", self.pos)),
        }
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let mut v: u32 = 0;
        for _ in 0..4 {
            let c = self
                .peek()
                .ok_or_else(|| "truncated \\u escape".to_string())?;
            let d = (c as char)
                .to_digit(16)
                .ok_or_else(|| "bad hex digit in \\u escape".to_string())?;
            v = v * 16 + d;
            self.pos += 1;
        }
        Ok(v)
    }

    fn string(&mut self) -> Result<String, String> {
        // Caller has peeked the opening quote.
        self.pos += 1;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let c = self
                .peek()
                .ok_or_else(|| "unterminated string".to_string())?;
            self.pos += 1;
            match c {
                b'"' => break,
                b'\\' => {
                    let e = self
                        .peek()
                        .ok_or_else(|| "unterminated escape".to_string())?;
                    self.pos += 1;
                    match e {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0c),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&hi) {
                                // High surrogate: a low-surrogate escape must follow.
                                if self.peek() == Some(b'\\') {
                                    self.pos += 1;
                                } else {
                                    return Err("lone high surrogate in string".into());
                                }
                                if self.peek() == Some(b'u') {
                                    self.pos += 1;
                                } else {
                                    return Err("lone high surrogate in string".into());
                                }
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err("bad low surrogate in string".into());
                                }
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return Err("lone low surrogate in string".into());
                            } else {
                                hi
                            };
                            let ch = char::from_u32(cp)
                                .ok_or_else(|| "invalid \\u code point".to_string())?;
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return Err(format!("bad escape '\\{}'", e as char)),
                    }
                }
                0x00..=0x1F => return Err("unescaped control character in string".into()),
                _ => out.push(c),
            }
        }
        String::from_utf8(out).map_err(|_| "string is not valid UTF-8".to_string())
    }

    fn number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("bad number at byte {start}")),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("bad number fraction at byte {}", self.pos));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("bad number exponent at byte {}", self.pos));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let text =
            std::str::from_utf8(&self.b[start..self.pos]).map_err(|_| "bad number".to_string())?;
        text.parse::<f64>()
            .map(Json::Number)
            .map_err(|_| format!("bad number '{text}'"))
    }
}

/// Parse a complete JSON document. Malformed input is an error, never a
/// panic; input is capped at [`MAX_JSON_BYTES`] and nesting at
/// [`MAX_JSON_DEPTH`].
pub fn parse_json(text: &str) -> Result<Json, String> {
    if text.len() > MAX_JSON_BYTES {
        return Err(format!(
            "json input exceeds the {MAX_JSON_BYTES}-byte bound"
        ));
    }
    let mut p = Parser {
        b: text.as_bytes(),
        pos: 0,
    };
    let v = p.value(0)?;
    p.skip_ws();
    if p.pos != p.b.len() {
        return Err(format!("trailing data after json value at byte {}", p.pos));
    }
    Ok(v)
}

/// Escape a string as a JSON string literal (including the quotes).
pub fn escape_json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Serialize a [`Json`] value (compact, no whitespace).
pub fn write_json(v: &Json) -> String {
    let mut out = String::new();
    write_into(v, &mut out);
    out
}

fn write_into(v: &Json, out: &mut String) {
    match v {
        Json::Null => out.push_str("null"),
        Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Json::Number(n) => {
            if n.is_finite() && n.fract() == 0.0 && n.abs() < 9_007_199_254_740_992.0 {
                out.push_str(&format!("{}", *n as i64));
            } else {
                out.push_str(&format!("{n}"));
            }
        }
        Json::String(s) => out.push_str(&escape_json_string(s)),
        Json::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_into(item, out);
            }
            out.push(']');
        }
        Json::Object(pairs) => {
            out.push('{');
            for (i, (k, val)) in pairs.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&escape_json_string(k));
                out.push(':');
                write_into(val, out);
            }
            out.push('}');
        }
    }
}

// ---------------------------------------------------------------------------
// Persistence kind <-> wire string mapping.
// ---------------------------------------------------------------------------

pub fn kind_to_str(kind: &PersistenceKind) -> &'static str {
    match kind {
        PersistenceKind::RegistryRun => "registry-run",
        PersistenceKind::RegistryRunOnce => "registry-run-once",
        PersistenceKind::StartupFolder => "startup-folder",
        PersistenceKind::ScheduledTask => "scheduled-task",
        PersistenceKind::Service => "service",
        PersistenceKind::Driver => "driver",
        PersistenceKind::WmiSubscription => "wmi-subscription",
        PersistenceKind::IfeoDebugger => "ifeo-debugger",
        PersistenceKind::AppInit => "app-init",
        PersistenceKind::ShellExtension => "shell-extension",
        PersistenceKind::BrowserExtension => "browser-extension",
        PersistenceKind::HostsEntry => "hosts-entry",
        PersistenceKind::ProxySetting => "proxy-setting",
        PersistenceKind::DnsSetting => "dns-setting",
        PersistenceKind::FirewallRule => "firewall-rule",
        PersistenceKind::DefenderExclusion => "defender-exclusion",
    }
}

pub fn kind_from_str(s: &str) -> Result<PersistenceKind, String> {
    Ok(match s {
        "registry-run" => PersistenceKind::RegistryRun,
        "registry-run-once" => PersistenceKind::RegistryRunOnce,
        "startup-folder" => PersistenceKind::StartupFolder,
        "scheduled-task" => PersistenceKind::ScheduledTask,
        "service" => PersistenceKind::Service,
        "driver" => PersistenceKind::Driver,
        "wmi-subscription" => PersistenceKind::WmiSubscription,
        "ifeo-debugger" => PersistenceKind::IfeoDebugger,
        "app-init" => PersistenceKind::AppInit,
        "shell-extension" => PersistenceKind::ShellExtension,
        "browser-extension" => PersistenceKind::BrowserExtension,
        "hosts-entry" => PersistenceKind::HostsEntry,
        "proxy-setting" => PersistenceKind::ProxySetting,
        "dns-setting" => PersistenceKind::DnsSetting,
        "firewall-rule" => PersistenceKind::FirewallRule,
        "defender-exclusion" => PersistenceKind::DefenderExclusion,
        _ => return Err(format!("unknown persistence kind '{s}'")),
    })
}

// ---------------------------------------------------------------------------
// Snapshot platform.
// ---------------------------------------------------------------------------

/// A [`Platform`] built entirely from a service-collected snapshot:
/// the engine never touches the live OS on this path.
#[derive(Debug, Clone, Default)]
pub struct SnapshotPlatform {
    pub persistence: Vec<PersistenceEntry>,
    pub settings: Vec<(String, String)>,
    pub files: HashSet<String>,
    pub processes: HashSet<String>,
}

impl Platform for SnapshotPlatform {
    fn list_persistence(&self) -> Vec<PersistenceEntry> {
        self.persistence.clone()
    }
    fn read_setting(&self, key: &str) -> Option<String> {
        self.settings
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
    }
    fn file_exists(&self, path: &str) -> bool {
        self.files.contains(path)
    }
    fn process_running(&self, name: &str) -> bool {
        self.processes.contains(name)
    }
}

/// A parsed remediation request: the threat profile, whether the
/// detection is confirmed, and the snapshot platform.
pub struct RemediationRequest {
    pub threat: ThreatProfile,
    pub confirmed: bool,
    pub platform: SnapshotPlatform,
}

fn req_string(obj: &Json, key: &str) -> Result<String, String> {
    obj.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| format!("entry missing string field '{key}'"))
}

fn opt_string_array(obj: &Json, key: &str) -> Result<Vec<String>, String> {
    match obj.get(key) {
        None => Ok(Vec::new()),
        Some(v) => {
            let arr = v
                .as_array()
                .ok_or_else(|| format!("'{key}' must be an array of strings"))?;
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(
                    item.as_str()
                        .ok_or_else(|| format!("'{key}' must be an array of strings"))?
                        .to_string(),
                );
            }
            Ok(out)
        }
    }
}

fn opt_pair_array(obj: &Json, key: &str) -> Result<Vec<(String, String)>, String> {
    match obj.get(key) {
        None => Ok(Vec::new()),
        Some(v) => {
            let arr = v
                .as_array()
                .ok_or_else(|| format!("'{key}' must be an array of [key, value] pairs"))?;
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let pair = item
                    .as_array()
                    .filter(|a| a.len() == 2)
                    .ok_or_else(|| format!("'{key}' entries must be [key, value] pairs"))?;
                let k = pair[0]
                    .as_str()
                    .ok_or_else(|| format!("'{key}' pair key must be a string"))?;
                let val = pair[1]
                    .as_str()
                    .ok_or_else(|| format!("'{key}' pair value must be a string"))?;
                out.push((k.to_string(), val.to_string()));
            }
            Ok(out)
        }
    }
}

fn parse_entry(v: &Json) -> Result<PersistenceEntry, String> {
    if !matches!(v, Json::Object(_)) {
        return Err("persistence entry must be an object".into());
    }
    Ok(PersistenceEntry {
        id: req_string(v, "id")?,
        kind: kind_from_str(&req_string(v, "kind")?)?,
        name: req_string(v, "name")?,
        target: req_string(v, "target")?,
        location: req_string(v, "location")?,
    })
}

/// Parse a remediation request envelope (see module docs for the shape).
pub fn parse_request(text: &str) -> Result<RemediationRequest, String> {
    let root = parse_json(text)?;
    let threat_j = root
        .get("threat")
        .ok_or_else(|| "request missing 'threat' object".to_string())?;
    let snap_j = root
        .get("snapshot")
        .ok_or_else(|| "request missing 'snapshot' object".to_string())?;
    if !matches!(threat_j, Json::Object(_)) || !matches!(snap_j, Json::Object(_)) {
        return Err("'threat' and 'snapshot' must be objects".into());
    }
    let threat = ThreatProfile {
        threat_name: threat_j
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        files: opt_string_array(threat_j, "files")?,
        processes: opt_string_array(threat_j, "processes")?,
        settings_to_restore: opt_pair_array(threat_j, "settings")?,
    };
    // "malware" is the confirmed classification; anything else is not.
    let confirmed = threat_j.get("classification").and_then(|v| v.as_str()) == Some("malware");
    let mut persistence = Vec::new();
    if let Some(v) = snap_j.get("persistence") {
        let arr = v
            .as_array()
            .ok_or_else(|| "'persistence' must be an array".to_string())?;
        for item in arr {
            persistence.push(parse_entry(item)?);
        }
    }
    let platform = SnapshotPlatform {
        persistence,
        settings: opt_pair_array(snap_j, "settings")?,
        files: opt_string_array(snap_j, "files")?.into_iter().collect(),
        processes: opt_string_array(snap_j, "processes")?.into_iter().collect(),
    };
    Ok(RemediationRequest {
        threat,
        confirmed,
        platform,
    })
}

// ---------------------------------------------------------------------------
// Serve command handlers (exact response lines).
// ---------------------------------------------------------------------------

fn error_response(e: &str) -> String {
    format!("{{\"ok\":false,\"error\":{}}}", escape_json_string(e))
}

fn string_array_json(items: &[String]) -> String {
    let parts: Vec<String> = items.iter().map(|s| escape_json_string(s)).collect();
    format!("[{}]", parts.join(","))
}

fn entry_json(e: &PersistenceEntry) -> String {
    format!(
        "{{\"id\":{},\"kind\":{},\"name\":{},\"target\":{},\"location\":{}}}",
        escape_json_string(&e.id),
        escape_json_string(kind_to_str(&e.kind)),
        escape_json_string(&e.name),
        escape_json_string(&e.target),
        escape_json_string(&e.location),
    )
}

fn entries_json(entries: &[PersistenceEntry]) -> String {
    let parts: Vec<String> = entries.iter().map(entry_json).collect();
    format!("[{}]", parts.join(","))
}

/// `remediation-trace <json>` handler: build the trace map + plan over
/// the snapshot and render the response line. Never panics; a malformed
/// request yields `{"ok":false,"error":"..."}`.
pub fn remediation_trace_response(request_json: &str) -> String {
    match trace_response_inner(request_json) {
        Ok(s) => s,
        Err(e) => error_response(&e),
    }
}

fn trace_response_inner(request_json: &str) -> Result<String, String> {
    let req = parse_request(request_json)?;
    let trace = build_trace_map(&req.platform, &req.threat);
    let plan = build_plan(&trace);
    let policy = RemediationPolicy::default();
    let executable = req.confirmed || policy.allow_heuristic_actions;
    let refusal = if executable {
        String::new()
    } else {
        UNCONFIRMED_REFUSAL.to_string()
    };
    let settings_parts: Vec<String> = trace
        .settings
        .iter()
        .map(|(k, cur, clean)| {
            format!(
                "[{},{},{}]",
                escape_json_string(k),
                escape_json_string(cur),
                escape_json_string(clean)
            )
        })
        .collect();
    let trace_json = format!(
        "{{\"files\":{},\"processes\":{},\"persistence\":{},\"settings\":[{}],\"unattributedSuspicious\":{}}}",
        string_array_json(&trace.files),
        string_array_json(&trace.processes),
        entries_json(&trace.persistence),
        settings_parts.join(","),
        entries_json(&trace.unattributed_suspicious),
    );
    let mut step_parts: Vec<String> = Vec::with_capacity(plan.steps.len());
    for step in &plan.steps {
        step_parts.push(match step {
            PlanStep::StopProcess { name } => format!(
                "{{\"step\":\"stop-process\",\"name\":{}}}",
                escape_json_string(name)
            ),
            PlanStep::RemovePersistence { entry } => format!(
                "{{\"step\":\"remove-persistence\",\"entry\":{}}}",
                entry_json(entry)
            ),
            PlanStep::QuarantineFile { path } => format!(
                "{{\"step\":\"quarantine-file\",\"path\":{}}}",
                escape_json_string(path)
            ),
            PlanStep::RestoreSetting { key, clean_value } => format!(
                "{{\"step\":\"restore-setting\",\"key\":{},\"cleanValue\":{}}}",
                escape_json_string(key),
                escape_json_string(clean_value)
            ),
            PlanStep::VerifyClean => "{\"step\":\"verify-clean\"}".to_string(),
        });
    }
    Ok(format!(
        "{{\"ok\":true,\"executable\":{},\"refusal\":{},\"trace\":{},\"plan\":[{}]}}",
        executable,
        escape_json_string(&refusal),
        trace_json,
        step_parts.join(","),
    ))
}

/// `remediation-verify <json>` handler: re-check the snapshot for any
/// traces still attributed to the threat and render the response line.
pub fn remediation_verify_response(request_json: &str) -> String {
    match verify_response_inner(request_json) {
        Ok(s) => s,
        Err(e) => error_response(&e),
    }
}

fn verify_response_inner(request_json: &str) -> Result<String, String> {
    let req = parse_request(request_json)?;
    let v = verify_clean(&req.platform, &req.threat);
    Ok(format!(
        "{{\"ok\":true,\"tracesRemaining\":{},\"remaining\":{}}}",
        v.traces_remaining,
        string_array_json(&v.remaining),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parser_handles_full_json() {
        let v = parse_json(r#"{"a":[1,-2.5e3,true,false,null,"x\nyé😀"],"b":{"c":"d"},"e":{}}"#)
            .unwrap();
        assert_eq!(
            v.get("a").and_then(|a| a.as_array()).map(|a| a.len()),
            Some(6)
        );
        assert_eq!(
            v.get("b").and_then(|b| b.get("c")).and_then(|c| c.as_str()),
            Some("d")
        );
        // Writer round-trips through the parser.
        let text = write_json(&v);
        assert_eq!(parse_json(&text).unwrap(), v);
    }

    #[test]
    fn parser_rejects_malformed_input() {
        for bad in [
            "",
            "{",
            "[1,2",
            "{\"a\":}",
            "{\"a\":1} trailing",
            "\"unterminated",
            "\"bad \\x escape\"",
            "\"bad \\u12xz\"",
            "\"lone \\ud800 surrogate\"",
            "\"lone \\udc00 surrogate\"",
            "[01]",
            "[1.]",
            "[1e]",
            "nul",
            "{'single':1}",
            "\"raw\nnewline\"",
        ] {
            assert!(parse_json(bad).is_err(), "must reject: {bad:?}");
        }
    }

    #[test]
    fn parser_caps_nesting_depth() {
        let deep = format!("{}{}", "[".repeat(64), "]".repeat(64));
        assert!(parse_json(&deep).is_err());
        let ok = format!("{}{}", "[".repeat(16), "]".repeat(16));
        assert!(parse_json(&ok).is_ok());
        let huge = " ".repeat(MAX_JSON_BYTES + 1);
        assert!(parse_json(&huge).is_err());
    }

    #[test]
    fn kind_strings_round_trip() {
        let kinds = [
            PersistenceKind::RegistryRun,
            PersistenceKind::RegistryRunOnce,
            PersistenceKind::StartupFolder,
            PersistenceKind::ScheduledTask,
            PersistenceKind::Service,
            PersistenceKind::Driver,
            PersistenceKind::WmiSubscription,
            PersistenceKind::IfeoDebugger,
            PersistenceKind::AppInit,
            PersistenceKind::ShellExtension,
            PersistenceKind::BrowserExtension,
            PersistenceKind::HostsEntry,
            PersistenceKind::ProxySetting,
            PersistenceKind::DnsSetting,
            PersistenceKind::FirewallRule,
            PersistenceKind::DefenderExclusion,
        ];
        assert_eq!(kinds.len(), 16);
        for k in &kinds {
            assert_eq!(&kind_from_str(kind_to_str(k)).unwrap(), k);
        }
        assert!(kind_from_str("registry-hkcu").is_err());
        assert!(kind_from_str("").is_err());
    }

    #[test]
    fn request_parse_and_platform_reads() {
        let req = parse_request(
            r#"{"threat":{"name":"T","classification":"malware","files":["C:\\evil.exe"],"processes":["evil.exe"],"settings":[["proxy.server",""]]},"snapshot":{"persistence":[{"id":"Run\\Evil","kind":"registry-run","name":"Evil","target":"C:\\evil.exe","location":"HKCU\\Run"}],"settings":[["proxy.server","1.2.3.4:80"]],"files":["C:\\evil.exe"],"processes":["evil.exe"]}}"#,
        )
        .unwrap();
        assert!(req.confirmed);
        assert_eq!(req.threat.threat_name, "T");
        assert!(req.platform.file_exists("C:\\evil.exe"));
        assert!(req.platform.process_running("evil.exe"));
        assert_eq!(
            req.platform.read_setting("proxy.server").as_deref(),
            Some("1.2.3.4:80")
        );
        assert_eq!(req.platform.list_persistence().len(), 1);
        // Non-malware classifications are NOT confirmed.
        let req2 =
            parse_request(r#"{"threat":{"name":"T","classification":"heuristic"},"snapshot":{}}"#)
                .unwrap();
        assert!(!req2.confirmed);
        // Unknown kind and garbage are errors, not panics.
        assert!(parse_request(
            r#"{"threat":{},"snapshot":{"persistence":[{"id":"x","kind":"nope","name":"n","target":"t","location":"l"}]}}"#
        )
        .is_err());
        assert!(parse_request("{nope").is_err());
        assert!(parse_request("{}").is_err());
    }

    #[test]
    fn handlers_render_contract_shapes() {
        let req = r#"{"threat":{"name":"T","classification":"malware","files":["C:\\evil.exe"],"processes":[],"settings":[]},"snapshot":{"persistence":[],"settings":[],"files":["C:\\evil.exe"],"processes":[]}}"#;
        let trace = remediation_trace_response(req);
        assert!(trace.contains("\"ok\":true"), "{trace}");
        assert!(trace.contains("\"executable\":true"), "{trace}");
        assert!(trace.contains("\"refusal\":\"\""), "{trace}");
        assert!(trace.contains("\"step\":\"quarantine-file\""), "{trace}");
        let verify = remediation_verify_response(req);
        assert!(verify.contains("\"tracesRemaining\":1"), "{verify}");
        assert!(verify.contains("\"remaining\":[\"file:"), "{verify}");
        // Malformed requests yield ok:false, never a panic.
        let bad = remediation_trace_response("{broken");
        assert!(bad.starts_with("{\"ok\":false,\"error\":"), "{bad}");
        let bad = remediation_verify_response("");
        assert!(bad.starts_with("{\"ok\":false,\"error\":"), "{bad}");
    }
}
