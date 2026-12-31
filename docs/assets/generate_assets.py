"""Generate docs/assets/logo.png and AWS-style white-background docs/assets/architecture.png."""

from __future__ import annotations

import base64
import subprocess
from pathlib import Path
import cairosvg

OUT_DIR = Path(__file__).resolve().parent
ICON_DIR = Path("/tmp/mantis-icons")
FONT = "DejaVu Sans"

LOGO_SVG = """<svg viewBox="0 0 64 64" width="512" height="512" fill="none" xmlns="http://www.w3.org/2000/svg">
  <path d="M24 18L13 7M40 18L51 7" stroke="#0F766E" stroke-width="3.2" stroke-linecap="round"/>
  <path d="M12 22L32 14L52 22L44 43L32 56L20 43L12 22Z" fill="#0F766E"/>
  <path d="M32 14L52 22L44 43L32 56V14Z" fill="#0D9488"/>
  <path d="M16 25L26 29L22 36L15 31L16 25Z" fill="#CCFBF1"/>
  <path d="M48 25L38 29L42 36L49 31L48 25Z" fill="#CCFBF1"/>
  <path d="M32 34V49" stroke="#99F6E4" stroke-width="2.4" stroke-linecap="round"/>
</svg>"""

# Official Semgrep triple-ring emblem + generic colored vector icons (no colored box behind icons)
CUSTOM_ICONS = {
    "semgrep": """<svg viewBox="0 0 48 48" fill="none" xmlns="http://www.w3.org/2000/svg">
      <circle cx="14" cy="24" r="9" stroke="#10B981" stroke-width="4.5"/>
      <circle cx="24" cy="24" r="9" stroke="#059669" stroke-width="4.5"/>
      <circle cx="34" cy="24" r="9" stroke="#047857" stroke-width="4.5"/>
    </svg>""",
    "target": """<svg viewBox="0 0 24 24" fill="none" stroke="#0284C7" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" xmlns="http://www.w3.org/2000/svg">
      <circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/>
      <path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>
    </svg>""",
    "gate": """<svg viewBox="0 0 24 24" fill="none" stroke="#059669" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" xmlns="http://www.w3.org/2000/svg">
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
      <path d="m9 12 2 2 4-4"/>
    </svg>""",
    "pdf": """<svg viewBox="0 0 24 24" fill="none" stroke="#DC2626" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" xmlns="http://www.w3.org/2000/svg">
      <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/>
      <polyline points="14 2 14 8 20 8"/>
      <line x1="8" y1="13" x2="16" y2="13"/>
      <line x1="8" y1="17" x2="13" y2="17"/>
    </svg>""",
}


def svg_to_data_uri(svg_text: str, size: int = 84) -> str:
    png = cairosvg.svg2png(bytestring=svg_text.encode("utf-8"), output_width=size, output_height=size)
    return "data:image/png;base64," + base64.b64encode(png).decode("ascii")


def load_icon_uri(name: str, size: int = 76) -> str:
    p = ICON_DIR / f"{name}.svg"
    if p.exists():
        return svg_to_data_uri(p.read_text(encoding="utf-8"), size)
    if name in CUSTOM_ICONS:
        return svg_to_data_uri(CUSTOM_ICONS[name], size)
    return svg_to_data_uri(LOGO_SVG, size)


def esc(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def boundary(x: int, y: int, w: int, h: int, label: str, stroke: str = "#94A3B8", fill: str = "#F8FAFC", dashed: bool = False) -> str:
    dash = ' stroke-dasharray="8 6"' if dashed else ""
    return (
        f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="14" fill="{fill}" stroke="{stroke}" stroke-width="1.8"{dash}/>'
        f'<text x="{x + 18}" y="{y + 28}" font-family="{FONT}" font-size="13" font-weight="bold" letter-spacing="1.1" fill="{stroke}">{esc(label.upper())}</text>'
    )


def card(x: int, y: int, w: int, h: int, icon_name: str, title: str, subtitle: str, border: str = "#CBD5E1", step: str | None = None) -> str:
    cx = x + w / 2
    uri = load_icon_uri(icon_name, 104)
    step_svg = ""
    if step:
        step_svg = (
            f'<circle cx="{x + 21}" cy="{y + 21}" r="12" fill="#0F766E"/>'
            f'<text x="{x + 21}" y="{y + 25.5}" text-anchor="middle" font-family="{FONT}" font-size="12" font-weight="bold" fill="#FFFFFF">{esc(step)}</text>'
        )
    return (
        f'<g filter="url(#shadow)">'
        f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="12" fill="#FFFFFF" stroke="{border}" stroke-width="1.5"/>'
        f'</g>'
        f'{step_svg}'
        f'<image x="{cx - 26}" y="{y + 18}" width="52" height="52" href="{uri}"/>'
        f'<text x="{cx}" y="{y + 98}" text-anchor="middle" font-family="{FONT}" font-size="17" font-weight="bold" fill="#0F172A">{esc(title)}</text>'
        f'<text x="{cx}" y="{y + 122}" text-anchor="middle" font-family="{FONT}" font-size="13" fill="#475569">{esc(subtitle)}</text>'
    )


def arrow(x1: float, y1: float, x2: float, y2: float, label: str = "", color: str = "#475569", label_dy: float = -10) -> str:
    mx, my = (x1 + x2) / 2, (y1 + y2) / 2
    lbl = ""
    if label:
        pw = len(label) * 6.8 + 18
        lbl = (
            f'<rect x="{mx - pw/2}" y="{my + label_dy - 11}" width="{pw}" height="20" rx="10" fill="#FFFFFF" stroke="#CBD5E1" stroke-width="1"/>'
            f'<text x="{mx}" y="{my + label_dy + 3}" text-anchor="middle" font-family="{FONT}" font-size="10.5" font-weight="bold" fill="#334155">{esc(label)}</text>'
        )
    return (
        f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="2" marker-end="url(#arr)"/>'
        f'{lbl}'
    )


def poly_arrow(points: list[tuple[float, float]], label: str = "", lx: float = 0, ly: float = 0, color: str = "#475569") -> str:
    pts = " ".join(f"{x},{y}" for x, y in points)
    lbl = ""
    if label:
        pw = len(label) * 6.8 + 18
        lbl = (
            f'<rect x="{lx - pw/2}" y="{ly - 11}" width="{pw}" height="20" rx="10" fill="#FFFFFF" stroke="#CBD5E1" stroke-width="1"/>'
            f'<text x="{lx}" y="{ly + 3}" text-anchor="middle" font-family="{FONT}" font-size="10.5" font-weight="bold" fill="#334155">{esc(label)}</text>'
        )
    return (
        f'<polyline points="{pts}" fill="none" stroke="{color}" stroke-width="2" stroke-linejoin="round" marker-end="url(#arr)"/>'
        f'{lbl}'
    )


def build_architecture_svg() -> str:
    W, H = 2220, 1418
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
        '<defs>'
        '<filter id="shadow" x="-10%" y="-10%" width="120%" height="130%">'
        '<feDropShadow dx="0" dy="2" stdDeviation="3" flood-color="#0F172A" flood-opacity="0.08"/>'
        '</filter>'
        '<marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">'
        '<path d="M0 0L10 5L0 10z" fill="#475569"/>'
        '</marker>'
        '</defs>',
        f'<rect width="{W}" height="{H}" fill="#FFFFFF"/>',
        f'<text x="72" y="46" font-family="{FONT}" font-size="28" font-weight="bold" fill="#0F172A">Mantis System Architecture</text>',
        f'<text x="72" y="73" font-family="{FONT}" font-size="15" fill="#475569">Autonomous DevSecOps assessment pipeline with authorization gating, ephemeral Docker toolkits, and live SSE streaming</text>',
    ]

    flows: list[tuple[list[tuple[float, float]], bool]] = []
    labels: list[tuple[float, float, float, str]] = []
    try:
        from PIL import ImageFont
        font_path = subprocess.check_output(["fc-match", "-f", "%{file}", f"{FONT}:bold"], text=True).strip()
        label_font = ImageFont.truetype(font_path, 130)
    except Exception:
        label_font = None

    def line(points: list[tuple[float, float]], head: bool = True) -> None:
        for (x1, y1), (x2, y2) in zip(points, points[1:]):
            assert x1 == x2 or y1 == y2, points
        flows.append((points, head))

    def pill(lx: float, ly: float, label: str) -> None:
        width = label_font.getlength(label) / 10 if label_font is not None else len(label) * 8.5
        labels.append((lx, ly, round(width + 26), label))

    # Top row: Target Surface -> Orchestration Core
    parts.append(boundary(72, 140, 740, 590, "1. Target Surface", stroke="#0284C7", fill="#F0F9FF"))
    parts.append(boundary(1076, 140, 1076, 514, "2. Mantis Orchestration Core", stroke="#0F766E", fill="#F0FDFA"))
    # Bottom row: Ephemeral Docker Boundary <- Orchestration Core; outputs go to Operator Delivery
    parts.append(boundary(1076, 756, 1076, 580, "3. Ephemeral Docker Boundary", stroke="#2563EB", fill="#EFF6FF", dashed=True))
    parts.append(boundary(72, 756, 740, 580, "4. Operator Delivery", stroke="#475569", fill="#F8FAFC"))

    parts.append(card(94, 192, 216, 140, "target", "Web Application", "Local lab or owned URL", border="#7DD3FC", step="1"))
    parts.append(card(94, 360, 216, 140, "docker", "Container Target", "Image or running container", border="#7DD3FC", step="1"))
    parts.append(card(94, 536, 216, 140, "github", "Git Repository", "Owned repo or Dockerfile", border="#7DD3FC", step="1"))
    parts.append(card(574, 360, 216, 140, "gate", "Authorization Gate", "Enforces ownership policy", border="#34D399", step="2"))

    parts.append(card(1104, 192, 370, 140, "fastapi", "FastAPI & CLI Engine", "Recon, classifier, and SSE broker", border="#5EEAD4", step="3"))
    parts.append(card(1104, 470, 370, 140, "gemini", "Gemini Agent Loop", "Plans tools and deduplicates CVEs", border="#C4B5FD", step="4"))
    parts.append(card(1754, 470, 370, 140, "sqlite", "SQLite History Store", "Persists scans, events, and findings", border="#94A3B8", step="6"))

    parts.append(card(1434, 800, 360, 140, "docker", "Container Provisioner", "Spawns and destroys throwaway runners", border="#93C5FD", step="5"))
    parts.append(card(1104, 1100, 320, 140, "owasp", "OWASP ZAP Runner", "Headless baseline web DAST scan", border="#93C5FD"))
    parts.append(card(1454, 1100, 320, 140, "trivy", "Trivy & Grype SCA", "CVEs, IaC, Hadolint, Dockle", border="#93C5FD"))
    parts.append(card(1804, 1100, 320, 140, "semgrep", "Semgrep & Gitleaks", "SAST rules and secret detection", border="#93C5FD"))

    parts.append(card(242, 820, 440, 140, "react", "React Dashboard", "Live thoughts, terminal, history", border="#CBD5E1", step="7"))
    parts.append(card(242, 1110, 440, 140, "pdf", "PDF Report", "Charts, findings, remediation", border="#FCA5A5", step="7"))

    # Targets merge into the single Authorization Gate
    line([(310, 262), (442, 262)], head=False)
    line([(310, 430), (442, 430)], head=False)
    line([(310, 606), (442, 606)], head=False)
    line([(442, 262), (442, 606)], head=False)
    line([(442, 430), (574, 430)])
    pill(442, 342, "Submitted web app URL")
    pill(442, 404, "Image ref or container:name")
    pill(442, 518, "Repository URL or path")

    # Gate -> FastAPI
    line([(790, 430), (944, 430), (944, 236), (1104, 236)])
    pill(944, 333, "Approved scan scope")

    # Core
    line([(1289, 332), (1289, 470)])
    pill(1289, 401, "Detected technology stack")
    line([(1474, 540), (1754, 540)])
    pill(1614, 540, "Deduped findings + events")

    # Gemini -> Docker provisioner through the middle gutter
    line([(1289, 610), (1289, 705), (1614, 705), (1614, 800)])
    pill(1452, 705, "Selected scanner toolkit plan")

    # Provisioner -> web scanner and read-only repository scanners
    line([(1434, 850), (1264, 850), (1264, 1100)])
    pill(1264, 1018, "ZAP baseline target URL")
    line([(1614, 940), (1614, 984), (1964, 984)], head=False)
    line([(1614, 984), (1614, 1100)])
    line([(1964, 984), (1964, 1100)])
    pill(1614, 1042, "Read-only repo or image tar")
    pill(1964, 1042, "Read-only source files")

    # Findings from all scanners return to Gemini without crossing other routes
    line([(1964, 1240), (1964, 1290), (1008, 1290)], head=False)
    line([(1264, 1240), (1264, 1290)], head=False)
    line([(1614, 1240), (1614, 1290)], head=False)
    line([(1008, 1290), (1008, 514), (1104, 514)])
    pill(1439, 1290, "Normalized JSON findings")

    # SSE: outer top and left gutters
    line([(1436, 192), (1436, 108), (34, 108), (34, 864), (242, 864)])
    pill(740, 108, "Live SSE agent events")

    # PDF: outer right and bottom gutters
    line([(2124, 540), (2186, 540), (2186, 1378), (462, 1378), (462, 1250)])
    pill(1300, 1378, "Generated PDF report")

    # Stop each arrow at the edges of its own label so no line runs through text.
    for points, head in flows:
        segments: list[list[tuple[float, float]]] = [[points[0]]]
        for a, b in zip(points, points[1:]):
            ax, ay = a
            bx, by = b
            cuts: list[tuple[float, float]] = []
            length = abs(bx - ax) + abs(by - ay)
            for lx, ly, pw, _ in labels:
                if ay == by and abs(ay - ly) < 0.01 and min(ax, bx) < lx < max(ax, bx):
                    lo, hi = lx - pw / 2, lx + pw / 2
                    cuts.append(tuple(sorted((abs(lo - ax), abs(hi - ax)))))
                elif ax == bx and abs(ax - lx) < 0.01 and min(ay, by) < ly < max(ay, by):
                    lo, hi = ly - 13, ly + 13
                    cuts.append(tuple(sorted((abs(lo - ay), abs(hi - ay)))))
            def at(d: float) -> tuple[float, float]:
                t = d / length if length else 0
                return (ax + (bx - ax) * t, ay + (by - ay) * t)
            for lo, hi in sorted(cuts):
                segments[-1].append(at(lo))
                segments.append([at(hi)])
            segments[-1].append(b)
        for i, seg in enumerate(segments):
            pts = " ".join(f"{x:g},{y:g}" for x, y in seg)
            marker = ' marker-end="url(#arr)"' if head and i == len(segments) - 1 else ""
            parts.append(f'<polyline class="flow" points="{pts}" fill="none" stroke="#475569" stroke-width="2" stroke-linejoin="round"{marker}/>')

    for lx, ly, pw, label in labels:
        parts.append(
            f'<g class="arrow-label">'
            f'<rect x="{lx - pw/2:g}" y="{ly - 13:g}" width="{pw:g}" height="26" rx="13" fill="#FFFFFF" stroke="#CBD5E1" stroke-width="1"/>'
            f'<text x="{lx:g}" y="{ly + 4.3:g}" text-anchor="middle" font-family="{FONT}" font-size="13" font-weight="bold" fill="#334155">{esc(label)}</text>'
            f'</g>'
        )

    parts.append("</svg>")
    return "".join(parts)


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    cairosvg.svg2png(bytestring=LOGO_SVG.encode("utf-8"), write_to=str(OUT_DIR / "logo.png"), output_width=512, output_height=512)
    arch_svg = build_architecture_svg()
    (OUT_DIR / "architecture.svg").write_text(arch_svg, encoding="utf-8")
    cairosvg.svg2png(bytestring=arch_svg.encode("utf-8"), write_to=str(OUT_DIR / "architecture.png"), output_width=2220, output_height=1418)
    print("Regenerated logo.png and architecture.png")


if __name__ == "__main__":
    main()
