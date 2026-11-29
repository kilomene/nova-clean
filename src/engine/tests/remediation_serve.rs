//! The Phase 5 remediation serve commands (`remediation-trace` /
//! `remediation-verify`) against the real engine binary in `serve`
//! mode: the service collects a platform snapshot, the engine builds
//! the trace map + plan, and after execution verifies traces remaining.
//!
//! The scenario is synthetic: an infected file with a Run entry and a
//! scheduled task, a legitimate OneDrive Run entry that must NOT be
//! attributed, and a tampered proxy setting.

use std::io::Write;
use std::process::{Command, Stdio};

/// Infected-snapshot request (JSON text; `\\` is the JSON escape for a
/// single backslash in the parsed path).
fn infected_request() -> String {
    r#"{"threat":{"name":"Trojan.Synthetic","classification":"malware","files":["C:\\Temp\\evil.exe"],"processes":["evil.exe"],"settings":[["proxy.server",""]]},"snapshot":{"persistence":[{"id":"HKCU\\Run\\Evil","kind":"registry-run","name":"Evil","target":"\"C:\\Temp\\evil.exe\" /silent","location":"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"},{"id":"Task\\EvilUpdater","kind":"scheduled-task","name":"EvilUpdater","target":"C:\\Temp\\evil.exe --update","location":"Scheduled Tasks"},{"id":"HKCU\\Run\\OneDrive","kind":"registry-run","name":"OneDrive","target":"\"C:\\Program Files\\OneDrive\\OneDrive.exe\"","location":"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"}],"settings":[["proxy.server","203.0.113.66:8080"]],"files":["C:\\Temp\\evil.exe"],"processes":["evil.exe"]}}"#
        .to_string()
}

/// The same machine after remediation: traces gone, OneDrive intact,
/// proxy restored to the clean value.
fn cleaned_request() -> String {
    r#"{"threat":{"name":"Trojan.Synthetic","classification":"malware","files":["C:\\Temp\\evil.exe"],"processes":["evil.exe"],"settings":[["proxy.server",""]]},"snapshot":{"persistence":[{"id":"HKCU\\Run\\OneDrive","kind":"registry-run","name":"OneDrive","target":"\"C:\\Program Files\\OneDrive\\OneDrive.exe\"","location":"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"}],"settings":[["proxy.server",""]],"files":[],"processes":[]}}"#
        .to_string()
}

fn serve_session(input: &str) -> Vec<String> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_nova-clean-engine"))
        .arg("serve")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn engine serve");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    drop(child.stdin.take());
    let out = child.wait_with_output().expect("engine serve output");
    assert!(out.status.success(), "serve must exit 0");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| l.to_string())
        .collect()
}

fn step_positions(line: &str) -> Vec<usize> {
    [
        "\"step\":\"stop-process\"",
        "\"step\":\"remove-persistence\"",
        "\"step\":\"quarantine-file\"",
        "\"step\":\"restore-setting\"",
        "\"step\":\"verify-clean\"",
    ]
    .iter()
    .map(|m| {
        line.find(m)
            .unwrap_or_else(|| panic!("missing {m} in: {line}"))
    })
    .collect()
}

#[test]
fn remediation_serve_session_end_to_end() {
    let infected = infected_request();
    let heuristic = infected.replace(
        "\"classification\":\"malware\"",
        "\"classification\":\"suspicious\"",
    );
    let cleaned = cleaned_request();
    let input = format!(
        "remediation-trace {infected}\nremediation-trace {heuristic}\nremediation-verify {infected}\nremediation-verify {cleaned}\nremediation-trace {{not json\ndefs-status\nquit\n"
    );
    let lines = serve_session(&input);
    assert_eq!(lines.len(), 6, "responses: {lines:?}");

    // 1. Confirmed malware: executable, empty refusal, correct plan.
    let trace = &lines[0];
    assert!(trace.contains("\"ok\":true"), "{trace}");
    assert!(trace.contains("\"executable\":true"), "{trace}");
    assert!(trace.contains("\"refusal\":\"\""), "{trace}");
    // Attribution: the legitimate OneDrive entry appears NOWHERE.
    assert!(!trace.contains("OneDrive"), "{trace}");
    // Attributed traces are present.
    assert!(trace.contains("\"kind\":\"registry-run\""), "{trace}");
    assert!(trace.contains("\"kind\":\"scheduled-task\""), "{trace}");
    assert!(
        trace.contains("[\"proxy.server\",\"203.0.113.66:8080\",\"\"]"),
        "{trace}"
    );
    // Plan step ORDER: stop -> persistence -> quarantine -> settings -> verify.
    let pos = step_positions(trace);
    assert!(
        pos.windows(2).all(|w| w[0] < w[1]),
        "plan steps out of order: {pos:?} in {trace}"
    );
    assert!(
        trace.contains("\"step\":\"restore-setting\",\"key\":\"proxy.server\",\"cleanValue\":\"\""),
        "{trace}"
    );

    // 2. Heuristic-only classification: NOT executable, exact refusal,
    //    but the trace + plan are still returned for the owner UI.
    let heur = &lines[1];
    assert!(heur.contains("\"ok\":true"), "{heur}");
    assert!(heur.contains("\"executable\":false"), "{heur}");
    assert!(
        heur.contains("refused: destructive remediation requires a confirmed detection (or explicit owner opt-in for heuristic actions)"),
        "{heur}"
    );
    assert!(heur.contains("\"step\":\"quarantine-file\""), "{heur}");

    // 3. Verify with traces present counts them all:
    //    1 file + 1 process + 2 persistence + 1 setting = 5.
    let verify_dirty = &lines[2];
    assert!(verify_dirty.contains("\"ok\":true"), "{verify_dirty}");
    assert!(
        verify_dirty.contains("\"tracesRemaining\":5"),
        "{verify_dirty}"
    );
    assert!(
        verify_dirty.contains(r#""file:C:\\Temp\\evil.exe""#),
        "{verify_dirty}"
    );
    assert!(
        verify_dirty.contains(r#""persistence:HKCU\\Run\\Evil""#),
        "{verify_dirty}"
    );
    assert!(
        verify_dirty.contains("\"setting:proxy.server\""),
        "{verify_dirty}"
    );

    // 4. Verify after remediation: zero traces remaining.
    let verify_clean_line = &lines[3];
    assert!(
        verify_clean_line.contains("\"tracesRemaining\":0"),
        "{verify_clean_line}"
    );
    assert!(
        verify_clean_line.contains("\"remaining\":[]"),
        "{verify_clean_line}"
    );

    // 5. A garbage remediation line answers ok:false...
    let garbage = &lines[4];
    assert!(garbage.starts_with("{\"ok\":false,\"error\":"), "{garbage}");

    // 6. ...and the session is still alive for the next command.
    let status = &lines[5];
    assert!(status.contains("\"state\":"), "{status}");
}
