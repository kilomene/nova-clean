# Windows Security Center — assessment (Phase 4 §5)

## Decision: NOVA Clean does NOT register with Windows Security Center

NOVA Clean does not register itself as an antivirus provider with
Windows Security Center (WSC), does not appear in the "Virus & threat
protection" provider list, and makes no claim to be a recognised
antivirus in Windows settings. This is deliberate, for concrete
reasons:

1. **WSC registration for third-party antivirus is a partner surface.**
   Registering a product as an antivirus provider with WSC (the
   `IWscAPI` / WMI `root\SecurityCenter2` provider model) is intended
   for products that meet Microsoft's requirements for registered
   antivirus providers — including production code signing and
   participation in Microsoft's antivirus vendor programme (MVI).
   NOVA Clean is currently an **unsigned Alpha development build**
   with a self-authored seed definitions package; registering it as a
   recognised antivirus would assert a status it has not earned.
2. **A false registration would mislead the owner.** The WSC provider
   list exists so users can tell which recognised product is
   protecting them. Appearing there without meeting the requirements
   would be exactly the kind of false claim this project forbids
   everywhere else.
3. **Registration changes Defender's behaviour.** A registered
   third-party antivirus typically causes Defender to reduce or
   disable its own real-time protection. NOVA Clean's protection is
   user-mode and reactive (see `docs/REALTIME_PROTECTION.md`); trading
   Defender's kernel-level protection for it at this maturity level
   would make the machine *less* protected, not more.

## What NOVA Clean does instead — coexistence

- **Defender and Windows Firewall are never touched**: no registry
  policy keys, no service configuration, no tamper settings. NOVA
  Clean installs alongside them and leaves both fully enabled.
- **No duplicate or conflicting registration exists**, because no
  registration is made at all — there is exactly one registered
  provider story on the machine, and it is Defender's.
- **The release gate verifies coexistence mechanically**: the CI smoke
  gate captures the WinDefend service state and
  `Get-MpComputerStatus` (AntivirusEnabled, RealTimeProtectionEnabled)
  **before** installing NOVA Clean and compares them **after**; any
  change fails the release. The comparison is "unchanged by our
  install", which is the honest claim.

## When this should be revisited

WSC registration becomes a legitimate question only when all of the
following are true: the product ships with production Authenticode
signatures; the definitions corpus is real (not a seed); and Nova Inc
has completed whatever vendor-programme enrolment Microsoft requires
of registered providers at that time. Until then, the correct
integration is the one implemented: coexist, never disable, never
impersonate a recognised provider.
