//! Signed documents: a generic Ed25519-signed text document primitive.
//!
//! Used for trusted component manifests (and any future artefact) that
//! must be verifiable against the release key compiled into the engine —
//! the same key that signs definition packages (see defdb.rs). The
//! format deliberately mirrors the defdb package scheme exactly:
//!
//! ```text
//! novaclean-signed-doc 1
//! <content lines...>
//! content-sha256 <sha256 of every preceding line, LF-joined>
//! signature <ed25519 signature (hex) over every preceding line, LF-joined>
//! ```
//!
//! Integrity is cryptographic, end to end: the content hash pins the
//! content lines, and the Ed25519 signature pins the content hash and
//! the magic line. A document that fails ANY check is rejected whole
//! with a precise reason: there is no partial trust. Documents are
//! bounded (1 MB, 10,000 lines) so verification cost is capped.

use crate::hash::{ct_eq, sha256_hex, to_hex};

/// Magic first line of every signed document (format version 1).
pub const MAGIC: &str = "novaclean-signed-doc 1";
/// Longest accepted document, in bytes.
pub const MAX_DOC_BYTES: usize = 1024 * 1024;
/// Most lines accepted in one document.
pub const MAX_DOC_LINES: usize = 10_000;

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

/// Sign content lines into a complete signed document (release tooling +
/// tests; the signing key is supplied by the caller and never ships).
/// The returned text ends with a trailing newline.
pub fn sign_document(content_lines: &[String], secret_seed: &[u8; 32]) -> String {
    let mut lines: Vec<String> = Vec::with_capacity(content_lines.len() + 3);
    lines.push(MAGIC.to_string());
    lines.extend(content_lines.iter().cloned());
    let content_hash = sha256_hex(lines.join("\n").as_bytes());
    lines.push(format!("content-sha256 {content_hash}"));
    let signed_content = lines.join("\n");
    let (_pk, sig) = crate::ed25519::sign(secret_seed, signed_content.as_bytes());
    lines.push(format!("signature {}", to_hex(&sig)));
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

/// Parse + fully verify a signed document. On success returns the
/// content lines (everything between the magic line and the
/// content-sha256 line). Verification order mirrors defdb: bounds →
/// structure → content hash (constant-time compare) → Ed25519 signature.
pub fn verify_document(text: &str, public_key: &[u8; 32]) -> Result<Vec<String>, String> {
    if text.len() > MAX_DOC_BYTES {
        return Err(format!("document exceeds the {MAX_DOC_BYTES}-byte bound"));
    }
    let mut lines: Vec<&str> = text.lines().map(|l| l.trim_end()).collect();
    if lines.len() > MAX_DOC_LINES {
        return Err(format!("document exceeds the {MAX_DOC_LINES}-line bound"));
    }
    // A trailing newline (or several) at end of file is allowed.
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    if lines.is_empty() {
        return Err("empty document".into());
    }
    if lines[0] != MAGIC {
        return Err(format!("bad magic line (want '{MAGIC}')"));
    }
    let mut signed_lines: Vec<&str> = vec![lines[0]];
    let mut content: Vec<String> = Vec::new();
    let mut idx = 1usize;
    let mut content_hash: Option<&str> = None;
    while idx < lines.len() {
        let line = lines[idx];
        if let Some(hash) = line.strip_prefix("content-sha256 ") {
            // The content hash covers every line BEFORE this one; this
            // line itself joins the signed content for the signature.
            let hash = hash.trim();
            if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err("malformed content-sha256 line".into());
            }
            let computed = sha256_hex(signed_lines.join("\n").as_bytes());
            if !ct_eq(computed.as_bytes(), hash.as_bytes()) {
                return Err("content hash mismatch".into());
            }
            content_hash = Some(hash);
            signed_lines.push(line);
            idx += 1;
            break;
        }
        if line.starts_with("signature ") {
            return Err("signature line before content-sha256 line".into());
        }
        signed_lines.push(line);
        content.push(line.to_string());
        idx += 1;
    }
    let Some(_hash) = content_hash else {
        return Err("missing content-sha256 line".into());
    };
    if idx >= lines.len() {
        return Err("missing signature line".into());
    }
    let sig_hex = lines[idx]
        .strip_prefix("signature ")
        .ok_or("malformed line after content-sha256 line (want 'signature <hex>')")?
        .trim();
    let sig_bytes = hex_decode(sig_hex).ok_or("signature is not hex")?;
    if sig_bytes.len() != 64 {
        return Err("signature must be 64 bytes".into());
    }
    if idx + 1 != lines.len() {
        return Err("unexpected content after signature line".into());
    }
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&sig_bytes);
    let signed_content = signed_lines.join("\n");
    if !crate::ed25519::verify(public_key, signed_content.as_bytes(), &sig) {
        return Err("bad signature".into());
    }
    Ok(content)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Test-only keypair (generated for these tests; signs nothing real).
    const SEED: [u8; 32] = [
        0x31, 0x07, 0xc2, 0x9e, 0x55, 0xaa, 0x10, 0x6d, 0x84, 0x2f, 0xe9, 0x03, 0xbc, 0x71, 0x48,
        0xd5, 0x19, 0x60, 0xfe, 0x27, 0x8b, 0x94, 0x0a, 0xc6, 0x52, 0xdd, 0x36, 0x81, 0xa7, 0x1b,
        0x4e, 0x90,
    ];

    fn pk() -> [u8; 32] {
        crate::ed25519::public_key_from_seed(&SEED)
    }

    fn content() -> Vec<String> {
        vec![
            "component engine".into(),
            "version 0.6.0".into(),
            "sha256 deadbeef".into(),
        ]
    }

    #[test]
    fn round_trip_returns_content_lines() {
        let doc = sign_document(&content(), &SEED);
        assert!(doc.starts_with("novaclean-signed-doc 1\n"));
        assert!(doc.ends_with('\n'));
        let got = verify_document(&doc, &pk()).unwrap();
        assert_eq!(got, content());
        // No trailing newline is also acceptable.
        let got = verify_document(doc.trim_end(), &pk()).unwrap();
        assert_eq!(got, content());
        // Empty content round-trips too.
        let doc = sign_document(&[], &SEED);
        assert_eq!(verify_document(&doc, &pk()).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn tampered_content_line_is_rejected() {
        let doc = sign_document(&content(), &SEED);
        let tampered = doc.replace("version 0.6.0", "version 9.9.9");
        let err = verify_document(&tampered, &pk()).unwrap_err();
        assert!(err.contains("content hash mismatch"), "got: {err}");
    }

    #[test]
    fn tampered_signature_is_rejected() {
        let doc = sign_document(&content(), &SEED);
        let zero_sig = format!("signature {}", "00".repeat(64));
        let mut lines: Vec<String> = doc.lines().map(|l| l.to_string()).collect();
        let last = lines.len() - 1;
        lines[last] = zero_sig;
        let err = verify_document(&lines.join("\n"), &pk()).unwrap_err();
        assert!(err.contains("bad signature"), "got: {err}");
    }

    #[test]
    fn wrong_key_is_rejected() {
        let doc = sign_document(&content(), &SEED);
        let err = verify_document(&doc, &[7u8; 32]).unwrap_err();
        assert!(err.contains("bad signature"), "got: {err}");
    }

    #[test]
    fn missing_hash_line_is_rejected() {
        let doc = sign_document(&content(), &SEED);
        let stripped: Vec<&str> = doc
            .lines()
            .filter(|l| !l.starts_with("content-sha256 "))
            .collect();
        let err = verify_document(&stripped.join("\n"), &pk()).unwrap_err();
        assert!(err.contains("content-sha256"), "got: {err}");
    }

    #[test]
    fn bad_magic_and_oversize_are_rejected() {
        let doc = sign_document(&content(), &SEED);
        let bad = doc.replace(MAGIC, "novaclean-signed-doc 2");
        assert!(verify_document(&bad, &pk())
            .unwrap_err()
            .contains("bad magic"));
        let big = format!("{}\n{}", MAGIC, "x".repeat(MAX_DOC_BYTES));
        assert!(verify_document(&big, &pk()).unwrap_err().contains("bound"));
    }
}
