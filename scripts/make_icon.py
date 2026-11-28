#!/usr/bin/env python3
"""Generate the official NOVA Clean app icon (BADGE variant).

Decision (Osh, 2026-11-28): Option 2 — the badge version — is the official
NOVA Clean desktop/app icon. It is the real Nova logo (white N with
green/pink glitch on a black tile) full-size, with an emerald/gold antivirus
shield badge at bottom-right. The crown variant was rejected and must not be
used as the app icon.

Source logo (not in this repo): the Nova logo PNG used by the design step.
Outputs (written to src/desktop-ui/Assets/):
  - nova-clean-icon-badge-square.png  1024x1024 square master
  - nova-clean-icon-badge.png         1024x1024 rounded-corner preview
  - nova-clean.ico                    Windows icon: 16, 24, 32, 48, 64, 128, 256

Usage:  python3 scripts/make_icon.py [path-to-nova-logo.png]
Requires: Pillow  (pip install Pillow)
"""
from PIL import Image, ImageDraw
import sys
from pathlib import Path

SRC = sys.argv[1] if len(sys.argv) > 1 else "/home/hatch/workspace/nova-build/profile-options/nova-logo.png"
OUT = Path(__file__).resolve().parent.parent / "src" / "desktop-ui" / "Assets"
S = 4  # supersample
W = 1024


def shield_pts(cx, cy, w, h):
    pts = [(cx - w / 2, cy - h / 2 + h * 0.08), (cx + w / 2, cy - h / 2 + h * 0.08),
           (cx + w / 2, cy + h * 0.05)]
    for t in [i / 12 for i in range(13)]:
        x = (1 - t) ** 2 * (cx + w / 2) + 2 * (1 - t) * t * (cx + w * 0.46) + t * t * cx
        y = (1 - t) ** 2 * (cy + h * 0.05) + 2 * (1 - t) * t * (cy + h * 0.34) + t * t * (cy + h / 2)
        pts.append((x, y))
    for t in [i / 12 for i in range(13)]:
        x = (1 - t) ** 2 * cx + 2 * (1 - t) * t * (cx - w * 0.46) + t * t * (cx - w / 2)
        y = (1 - t) ** 2 * (cy + h / 2) + 2 * (1 - t) * t * (cy + h * 0.34) + t * t * (cy + h * 0.05)
        pts.append((x, y))
    return pts


def draw_shield(base, cx, cy, w, h):
    """Emerald shield with gold rim and white check (no crown — badge variant)."""
    ov = Image.new("RGBA", base.size, (0, 0, 0, 0))
    d = ImageDraw.Draw(ov)
    d.polygon(shield_pts(cx, cy, w, h), fill=(227, 179, 65, 255))
    d.polygon(shield_pts(cx, cy, w * 0.88, h * 0.88), fill=(13, 148, 110, 255))
    d.polygon(shield_pts(cx, cy - h * 0.02, w * 0.74, h * 0.72), fill=(16, 185, 129, 255))
    lw = int(w * 0.11)
    d.line([(cx - w * 0.24, cy - h * 0.02), (cx - w * 0.07, cy + h * 0.16),
            (cx + w * 0.27, cy - h * 0.20)], fill=(255, 255, 255, 255), width=lw, joint="curve")
    base.alpha_composite(ov)


def rounded(img, rad):
    m = Image.new("L", img.size, 0)
    ImageDraw.Draw(m).rounded_rectangle(
        [0, 0, img.size[0] - 1, img.size[1] - 1], radius=rad, fill=255)
    out = Image.new("RGBA", img.size, (0, 0, 0, 0))
    out.paste(img, (0, 0))
    out.putalpha(m)
    return out


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    logo = Image.open(SRC).convert("RGB")
    cv = Image.new("RGBA", (W * S, W * S), (0, 0, 0, 255))
    cv.paste(logo.resize((W * S, W * S)), (0, 0))
    # dark ring behind the badge, bottom-right
    ov = Image.new("RGBA", cv.size, (0, 0, 0, 0))
    bx, by, br = W * S * 0.815, W * S * 0.80, W * S * 0.155
    ImageDraw.Draw(ov).ellipse([bx - br, by - br, bx + br, by + br], fill=(5, 7, 9, 255))
    cv.alpha_composite(ov)
    draw_shield(cv, bx, by + W * S * 0.012, W * S * 0.185, W * S * 0.215)
    badge = cv.resize((W, W), Image.LANCZOS)
    badge.save(OUT / "nova-clean-icon-badge-square.png")
    rounded(badge, 170).save(OUT / "nova-clean-icon-badge.png")
    badge.convert("RGBA").save(
        OUT / "nova-clean.ico", format="ICO",
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
    print(f"badge icon written to {OUT}")


if __name__ == "__main__":
    main()
