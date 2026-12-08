"""Generates the architecture diagram for docs/security.md in the app's own colours.

    python3 misc/architecture.py

writes misc/architecture-dark.svg and misc/architecture-light.svg from one layout.
The colours are the design tokens of web/src/styles/base.css.
"""
from pathlib import Path

THEMES = {
    "dark": dict(bg="#0f1115", card="#171a20", sunken="#12151a", border="#2a2f39", strong="#3a404c",
                 text="#e9ebef", muted="#a1a8b5", faint="#7f8796", accent="#2dd4bf",
                 soft="#10302c", soft_text="#99f6e4", success="#a3d977"),
    "light": dict(bg="#f5f6f8", card="#ffffff", sunken="#eef0f3", border="#dfe2e7", strong="#c5cad3",
                  text="#16181d", muted="#5b6270", faint="#7d8492", accent="#0f766e",
                  soft="#e0f2ef", soft_text="#0b5e57", success="#3b7a12"),
}

SANS = 'system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif'
MONO = 'ui-monospace, "SF Mono", Menlo, Consolas, monospace'
W, H = 1200, 640


def esc(text):
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class Svg:
    def __init__(self, c):
        self.c = c
        self.parts = []

    def add(self, s):
        self.parts.append(s)

    def rect(self, x, y, w, h, fill, stroke=None, r=12, dash=None, width=1):
        s = f' stroke="{stroke}" stroke-width="{width}"' if stroke else ""
        d = f' stroke-dasharray="{dash}"' if dash else ""
        self.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{r}" fill="{fill}"{s}{d}/>')

    def text(self, x, y, s, size=13, color=None, weight=400, anchor="start", mono=False, spacing=0):
        family = MONO if mono else SANS
        ls = f' letter-spacing="{spacing}"' if spacing else ""
        self.add(f'<text x="{x}" y="{y}" font-family=\'{family}\' font-size="{size}" font-weight="{weight}" '
                 f'fill="{color or self.c["text"]}" text-anchor="{anchor}"{ls}>{esc(s)}</text>')

    def arrow(self, points, label=None, label_at=None, below=None, dashed=False):
        d = "M" + " L".join(f"{x},{y}" for x, y in points)
        dash = ' stroke-dasharray="5 4"' if dashed else ""
        self.add(f'<path d="{d}" fill="none" stroke="{self.c["faint"]}" stroke-width="1.5"{dash} marker-end="url(#arrow)"/>')
        if label:
            lx, ly = label_at
            self.text(lx, ly, label, 11.5, self.c["muted"], anchor="middle")
            if below:
                self.text(lx, ly + 32, below, 11.5, self.c["muted"], anchor="middle")

    def card(self, x, y, w, h, title, subtitle=None):
        self.rect(x, y, w, h, self.c["card"], self.c["border"])
        self.add(f'<circle cx="{x + 20}" cy="{y + 25}" r="4" fill="{self.c["accent"]}"/>')
        self.text(x + 32, y + 30, title, 15, weight=600)
        if subtitle:
            self.text(x + w - 16, y + 30, subtitle, 12, self.c["muted"], anchor="end")

    def pill(self, x, y, w, label, strong=False, h=36, mono=False):
        fill, color = (self.c["soft"], self.c["soft_text"]) if strong else (self.c["sunken"], self.c["text"])
        self.rect(x, y, w, h, fill, None if strong else self.c["border"], r=8)
        self.text(x + w / 2, y + h / 2 + 4.5, label, 12.5, color, weight=600 if strong else 500, anchor="middle", mono=mono)

    def lines(self, x, y, items, size=13, gap=22, color=None):
        for i, item in enumerate(items):
            self.add(f'<circle cx="{x + 3}" cy="{y + i * gap - 4}" r="2" fill="{self.c["faint"]}"/>')
            self.text(x + 14, y + i * gap, item, size, color or self.c["muted"])

    def render(self):
        defs = (f'<defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
                f'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{self.c["faint"]}"/></marker></defs>')
        return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" '
                f'role="img" aria-label="Architecture of Hatchlock">{defs}' + "".join(self.parts) + "</svg>\n")


def diagram(c):
    s = Svg(c)
    s.rect(0, 0, W, H, c["bg"], r=16)

    # boundary: everything runs locally
    s.rect(20, 20, 1160, 600, "none", c["strong"], r=16, dash="6 6")
    s.text(40, 48, "YOUR COMPUTER  ·  NOTHING LEAVES IT", 11.5, c["faint"], weight=600, spacing=1.2)

    # left: clients
    s.card(40, 80, 230, 230, "Browser", "React UI")
    s.lines(56, 136, ["Served by the app itself", "Session token in a header", "Strict CSP, no external code",
                      "Passwords only on click", "Clipboard cleared after 20 s"])
    s.card(40, 340, 230, 140, "Terminal", "hatch")
    s.lines(56, 396, ["hatch get · list · add · rotate", "Same vault as the browser", "Fully in the hardened JVM"])

    # middle: hardened JVM
    s.rect(370, 70, 460, 520, c["sunken"], c["accent"], r=16, width=1.2)
    s.text(394, 96, "Hardened JVM", 13, c["soft_text"], weight=700)
    s.text(806, 96, "Epsilon GC · no attach · no core dumps", 12, c["muted"], anchor="end")

    s.card(394, 120, 412, 104, "Local web server", "127.0.0.1 · random port")
    s.pill(414, 168, 172, "Request guard")
    s.arrow([(588, 186), (612, 186)])
    s.pill(614, 168, 172, "JSON API")

    s.arrow([(600, 224), (600, 248)])
    s.card(394, 250, 412, 90, "Vault service", "lock / unlock")
    s.text(414, 318, "Entries · rotate · history · auto-lock", 13, c["muted"])

    s.arrow([(600, 340), (600, 358)])
    s.card(394, 360, 412, 210, "Crypto core")
    s.pill(414, 404, 118, "master passphrase")
    s.arrow([(534, 422), (552, 422)])
    s.pill(554, 404, 110, "Argon2id · 1 GiB", strong=True)
    s.arrow([(666, 422), (684, 422)])
    s.pill(686, 404, 100, "512-bit key")
    s.arrow([(736, 440), (736, 466), (473, 466), (473, 494)])
    s.pill(414, 496, 118, "HKDF-SHA-512", strong=True)
    s.arrow([(534, 514), (552, 514)])
    s.pill(554, 496, 232, "passwords  ·  record keys")
    s.text(414, 556, "Exactly uniform passwords · secrets wiped after use", 12, c["faint"])

    # right: storage and tokens
    s.card(900, 80, 260, 260, "vault.db", "SQLite · file 600")
    rows = [("Encrypted entries", "encrypt-then-MAC, bound to id"),
            ("Manifest", "detects rollback and deletion"),
            ("Salt · Argon2 parameters", "no password, no key")]
    for i, (title, sub) in enumerate(rows):
        y = 124 + i * 68
        s.rect(916, y, 228, 56, c["sunken"], c["border"], r=8)
        s.text(930, y + 23, title, 13, weight=600)
        s.text(930, y + 42, sub, 11.5, c["muted"])

    s.card(900, 370, 260, 150, "Token", "public")
    s.text(916, 428, "spm1:AQAQAAAC…", 13, c["accent"], mono=True)
    s.lines(916, 458, ["Contains no secret", "token + master = password"], gap=24)

    # connections
    s.arrow([(270, 186), (392, 186)], "HTTP 127.0.0.1", (320, 176), "token in header")
    s.arrow([(270, 400), (334, 400), (334, 300), (392, 300)], "same vault", (302, 390))
    s.arrow([(270, 462), (392, 462)], "hatch token", (320, 454), dashed=True)
    s.arrow([(806, 295), (898, 295)], "encrypted", (852, 285), "records only")
    s.arrow([(898, 480), (808, 480)], "token", (853, 470))
    return s.render()


if __name__ == "__main__":
    out = Path(__file__).parent
    for name, colours in THEMES.items():
        (out / f"architecture-{name}.svg").write_text(diagram(colours), encoding="utf-8")
        print(f"wrote misc/architecture-{name}.svg")
