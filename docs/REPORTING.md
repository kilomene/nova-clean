# Reporting problems: false positives and vulnerabilities

NOVA Clean is an Alpha development build. These are the two reporting
processes that exist today. Both go to Nova Inc through the repository
owner's GitHub profile contact route — the same route named in
`SECURITY.md`. There is no telemetry and no automatic reporting: nothing
leaves your machine unless you send it.

## Reporting a false positive

A false positive is a clean file that NOVA Clean detects, quarantines,
or flags. To report one, send:

- The product version (the version line in the app's sidebar footer, or
  `BUILD-INFO.txt` from the release you installed).
- The definitions version and status (Updates screen, e.g.
  "2026.11.29 · state: current").
- The detection name and classification exactly as shown (Threats
  screen or the scan report).
- The file's SHA-256 hash. The Quarantine screen shows the recorded
  hash for quarantined items; for a file that was only flagged in a
  scan, any standard hashing tool gives the same value.
- Where the file normally comes from, in general terms (for example
  "part of the XYZ application, version N, installed from the vendor's
  site"). Do not send the file itself if it is personal or private — a
  hash plus the source is enough to identify a file that ships with a
  known product. Send the file only if it is a public, redistributable
  file and you are comfortable sharing it.

What happens next: the report is checked against the rule that fired.
If the detection is confirmed wrong, the correction ships as a new
signed definitions package with a higher monotonic counter (the
definitions channel never edits a package in place), and the report is
answered with the definitions version that carries the fix.

While you wait: a quarantined file can be restored from the Quarantine
screen. Restore is integrity-verified — the stored bytes are hashed and
compared against the hash recorded at quarantine time before anything
is put back — and restoring a file does not change any rule, so the
same detection can fire again until the corrected definitions arrive.
That is deliberate: a restore is your decision about one file, not a
silent rule change.

## Reporting a vulnerability

Follow `SECURITY.md`: report privately through the repository owner's
GitHub profile contact route, never as a public issue, and never with
real malware samples. Include the affected version, the Windows
version, reproduction steps using harmless test files only (the EICAR
test file is the standard fixture), the impact, and any suggested fix.

## What is NOT a report

- A file you believe is malware that NOVA Clean did not detect: the
  current definitions are a signed seed (EICAR plus synthetic
  self-authored test families). Missed real-world detections are an
  expected limitation of the seed, documented in `docs/DEFINITIONS.md`,
  not a defect report — there is no channel that turns a submitted
  sample into a rule today, and samples must never be sent.
- Requests to disable or weaken a protection: out of scope by design.
