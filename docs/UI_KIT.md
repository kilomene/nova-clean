# NOVA Clean UI Kit

Source of truth: `src/desktop-ui/Themes/` + `src/desktop-ui/Views/UiKitShowcase.xaml`.
Views must consume these tokens/styles — never hard-code colours, fonts, or spacing.

## Design language
Dark premium security theme: matte near-black surfaces, one emerald
"protected" accent, Nova gold used sparingly for brand/premium highlights,
and a strict severity palette. Calm, dense, trustworthy — no alarm-red
chrome except for real critical states.

## Colour tokens (`Themes/Colors.xaml`)
| Token | Value | Use |
|---|---|---|
| `Nova.Background` | #0B0D10 | App background |
| `Nova.Surface` | #12151A | Cards / panels |
| `Nova.SurfaceRaised` | #1A1E25 | Raised cards, dialogs |
| `Nova.SurfaceMuted` | #0E1116 | Inset / muted areas |
| `Nova.Border` | #262C36 | Dividers, card borders |
| `Nova.TextPrimary` | #F2F4F7 | Primary text |
| `Nova.TextSecondary` | #A7B0BE | Secondary text |
| `Nova.TextMuted` | #6E7887 | Captions, disabled |
| `Nova.Emerald` | #22C07A | Protected / clean / primary action |
| `Nova.EmeraldDark` | #178A57 | Primary hover/pressed |
| `Nova.Gold` | #C9A227 | Brand mark, premium accents only |
| `Nova.Red` | #E5484D | Critical severity, danger actions |
| `Nova.Amber` | #E8A13A | High/medium warnings |
| `Nova.Blue` | #4C8DFF | Informational |
Severity brushes: Critical=Red, High=#F0763A, Medium=Amber, Low=#D8C84A, Clean=Emerald.

## Typography (`Themes/Typography.xaml`)
Segoe UI Variable Text / Segoe UI. Scale: Display 28 semibold, Title 20 semibold,
Heading 16 semibold, Body 13.5, BodySmall 12.5, Caption 11.5, Mono 12.5 Consolas
(hashes, paths in data rows use `Nova.Mono`).

## Spacing & shape (`Themes/Spacing.xaml`)
4px base: Space.XS=4, S=8, M=12, L=16, XL=24, XXL=32. Radii: Small=6, Medium=10,
Large=14, Pill=999. Card padding 16; page padding 24.

## Components (`Themes/Controls.xaml`, `Themes/Components.xaml`)
Buttons: `Nova.Button.Primary` (emerald), `.Secondary`, `.Danger`, `.Ghost`.
Cards: `Nova.Card`, `Nova.Card.Raised`. Badges: `Nova.Badge.Critical/High/Medium/Low/Clean`.
Toggle: `Nova.Toggle`. Progress: `Nova.ProgressBar`, ring guidance in showcase.
Scan tiles: `Nova.ScanTile`. Threat rows: `Nova.ThreatRow`. Navigation:
`Nova.NavRailItem`. Inputs: `Nova.TextBox`, `Nova.ComboBox`. Dialog surface:
`Nova.Dialog`. Focus: 2px emerald focus ring (`Nova.FocusVisual`) — never remove.

## Accessibility — do / don't
- Do keep text contrast ≥ 4.5:1 on its surface (primary/secondary tokens are
  chosen to pass on Background/Surface); don't put muted text on raised surfaces
  for essential information.
- Do pair every severity colour with a text label — never colour alone.
- Do keep focus visuals on all interactive styles; don't disable them for looks.
- Don't use gold for status or actions; gold is brand-only.
- Don't invent new colours in views; add a token here and in Colors.xaml first.

## App icon — official (decision: Osh, 2026-11-28)
**Option 2 — the BADGE version — is the official NOVA Clean desktop/app icon.**
It is the real Nova logo (white ℕ, green/pink glitch, black tile) at full size,
with the emerald/gold antivirus shield badge at bottom-right. The crown variant
was considered and rejected — do not ship or use it as the app icon.

Assets (in repo):
- `src/desktop-ui/Assets/nova-clean.ico` — Windows icon, 7 sizes
  (16, 24, 32, 48, 64, 128, 256). SHA-256:
  `9b106f65754669860a633525ff8bbcb1006b0257933b97953b34b7f2baf68807`
- `src/desktop-ui/Assets/nova-clean-icon-badge-square.png` — 1024×1024 square master
- `src/desktop-ui/Assets/nova-clean-icon-badge.png` — 1024×1024 rounded preview
- Generator: `scripts/make_icon.py` (badge variant only; regenerating must
  never silently revert the icon to another variant)

Wiring: `NovaClean.Desktop.csproj` sets `ApplicationIcon` to
`Assets\nova-clean.ico` and includes the icon/PNGs as WPF resources; the
showcase window also sets its `Icon` to the same `.ico`. The installer
(Phase 8) must use this same `.ico` for shortcuts and uninstall entries.

## Showcase
`Views/UiKitShowcase.xaml` renders every token and component in one window —
the visual contract for the kit. Any new component ships in the showcase first.

## Phase 5 — Shell, screens, and the puffy-glass icon family

The Phase 5 shell (`Views/MainWindow.xaml`) is a left sidebar + full-screen
content region. Every section is its OWN FULL SCREEN (no stacked dashboard
panels): Dashboard, Scan Center, Scan Running, Threats, Quarantine,
Protection/Ransomware Guard, Updates, Settings — plus the Phase 9 screen,
Agent Access. Navigation is owner-tap sidebar buttons; each screen is a
UserControl with its own view model talking to the service over the named-pipe
IPC (`docs/IPC_PROTOCOL.md`). Offline is an honest state: a red banner and
empty states, never invented data. Sample data exists ONLY behind the
Settings "Design preview" toggle (default off), which renames the window
title to "NOVA Clean — DESIGN PREVIEW" and shows a red preview banner.

Colour discipline (unchanged, enforced in the screens): emerald = protection
state and primary actions; gold = brand only (the wordmark); severity colours
appear ONLY on severity badges/labels.

### Logo mark
The sidebar recreates the Nova glitch-N in pure XAML: three layered "N"
TextBlocks on a black rounded tile — lemon-green (`Nova.GlitchGreen`,
#B8F135) offset left, hot-pink (`Nova.GlitchPink`, #FF3EA5) offset right,
white on top. No image asset is used for the in-app mark; the official .ico
remains the app/installer icon.

### Icons: one puffy-glass family (`Themes/Icons.xaml`)
Every icon is built the same way: a `Nova.GlassTile` Border (rounded 11px,
layered vertical gradient `Nova.GlassGradient`, soft stroke
`Nova.GlassStroke`, a top highlight Ellipse filled with the radial
`Nova.GlassHighlight` sheen) holding a white glyph `Path`
(`Nova.IconGlyph` style) whose geometry comes from the `Icon.*` resources
(Home, Scan, Play, Threat, Quarantine, Shield, Update, Settings, Agent, Stop,
Folder, Key). Nav uses the `Nova.GlassTile.Small` variant. No emoji, no
mixed icon sets, no glyph fonts.

### Honest limits: glassmorphism vs XAML
True glassmorphism — as in the generated icon artwork — needs backdrop blur
(the tile refracts/blurs whatever is BEHIND it), specular edge lighting, and
soft inner shadows. WPF/XAML cannot do live backdrop blur behind an arbitrary
control without Win32/DirectComposition interop and custom shaders, which this
framework-only build deliberately avoids. What XAML CAN do, and what the kit
does, is the layered approximation: multi-stop gradients for depth, a radial
highlight sheen for the glossy top, a light stroke for the glass edge, and
consistent radius/padding so every tile reads as one family. The result is
"puffy glass-look", not literal glass. If real backdrop blur is ever adopted,
it belongs in a dedicated rendering layer, documented here first — the icon
construction (tile + glyph) must not change shape when it lands.
