"""Generate docs/assets/logo.png and AWS-style white-background docs/assets/architecture.png."""

from __future__ import annotations

import base64
from pathlib import Path
import cairosvg

OUT_DIR = Path("/workspace/mantis/docs/assets")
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
    uri = load_icon_uri(icon_name, 76)
    step_svg = ""
    if step:
        step_svg = (
            f'<circle cx="{x + 18}" cy="{y + 18}" r="11" fill="#0F766E"/>'
            f'<text x="{x + 18}" y="{y + 22}" text-anchor="middle" font-family="{FONT}" font-size="11" font-weight="bold" fill="#FFFFFF">{esc(step)}</text>'
        )
    return (
        f'<g filter="url(#shadow)">'
        f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="12" fill="#FFFFFF" stroke="{border}" stroke-width="1.5"/>'
        f'</g>'
        f'{step_svg}'
        f'<image x="{cx - 23}" y="{y + 16}" width="46" height="46" href="{uri}"/>'
        f'<text x="{cx}" y="{y + 82}" text-anchor="middle" font-family="{FONT}" font-size="14.5" font-weight="bold" fill="#0F172A">{esc(title)}</text>'
        f'<text x="{cx}" y="{y + 102}" text-anchor="middle" font-family="{FONT}" font-size="11.5" fill="#475569">{esc(subtitle)}</text>'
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
    W, H = 1600, 910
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
        # Header
        f'<text x="44" y="46" font-family="{FONT}" font-size="24" font-weight="bold" fill="#0F172A">Mantis System Architecture</text>',
        f'<text x="44" y="70" font-family="{FONT}" font-size="13.5" fill="#475569">Autonomous DevSecOps assessment pipeline with authorization gating, ephemeral Docker toolkits, and live SSE streaming</text>',
    ]

    # Boundary 1: Target Surface (y=124..818)
    parts.append(boundary(40, 124, 270, 694, "1. Target Surface", stroke="#0284C7", fill="#F0F9FF"))
    parts.append(card(68, 190, 214, 120, "target", "Web Application", "Local lab or owned URL", border="#7DD3FC", step="1"))
    parts.append(card(68, 390, 214, 120, "github", "Git Repository", "Owned repo or Dockerfile", border="#7DD3FC", step="1"))
    parts.append(card(68, 600, 214, 120, "gate", "Authorization Gate", "Enforces ownership policy", border="#34D399", step="2"))

    # Boundary 2: Mantis Orchestration Core
    parts.append(boundary(368, 124, 412, 694, "2. Mantis Orchestration Core", stroke="#0F766E", fill="#F0FDFA"))
    parts.append(card(398, 186, 352, 120, "fastapi", "FastAPI & CLI Engine", "Recon, classifier, and SSE broker", border="#5EEAD4", step="3"))
    parts.append(card(398, 385, 352, 120, "gemini", "Gemini Agent Loop", "Plans tools and deduplicates CVEs", border="#C4B5FD", step="4"))
    parts.append(card(398, 600, 352, 120, "sqlite", "SQLite History Store", "Persists scans, events, and findings", border="#94A3B8", step="6"))

    # Boundary 3: Ephemeral Docker Isolation Boundary (dashed trust boundary)
    parts.append(boundary(848, 124, 356, 694, "3. Ephemeral Docker Boundary", stroke="#2563EB", fill="#EFF6FF", dashed=True))
    parts.append(card(880, 186, 292, 120, "docker", "Container Provisioner", "Spawns and destroys throwaway runners", border="#93C5FD", step="5"))
    parts.append(card(880, 368, 292, 118, "owasp", "OWASP ZAP Runner", "Headless baseline web DAST scan", border="#93C5FD"))
    parts.append(card(880, 520, 292, 118, "trivy", "Trivy & Grype SCA", "CVEs, IaC, Hadolint, Dockle", border="#93C5FD"))
    parts.append(card(880, 672, 292, 118, "semgrep", "Semgrep & Gitleaks", "SAST rules and secret detection", border="#93C5FD"))

    # Boundary 4: Operator Outputs
    parts.append(boundary(1264, 124, 296, 694, "4. Operator Delivery", stroke="#475569", fill="#F8FAFC"))
    parts.append(card(1294, 240, 236, 124, "react", "React Dashboard", "Live thoughts, terminal, history", border="#CBD5E1", step="7"))
    parts.append(card(1294, 535, 236, 124, "pdf", "PDF Report", "Charts, findings, remediation", border="#FCA5A5", step="7"))

    # Arrows (all routed cleanly in gutters with zero box/header overlaps)
    parts.append(arrow(282, 246, 398, 246, "HTTP target", label_dy=-14))
    parts.append(arrow(282, 445, 398, 268, "Repo path", label_dy=16))
    parts.append(poly_arrow([(398, 290), (338, 290), (338, 660), (282, 660)], "Check policy", 338, 515))
    parts.append(arrow(282, 635, 398, 455, "Auth decision", label_dy=16))
    parts.append(arrow(574, 306, 574, 385, "Recon profile", label_dy=0))
    parts.append(arrow(750, 425, 880, 246, "Toolkit plan", label_dy=-14))
    parts.append(arrow(1026, 306, 1026, 368, "Web DAST", label_dy=0))
    parts.append(poly_arrow([(1172, 246), (1222, 246), (1222, 579), (1172, 579)], "Repo mount", 1222, 440))
    parts.append(poly_arrow([(880, 579), (814, 579), (814, 460), (750, 460)], "JSON findings", 814, 520))
    parts.append(arrow(574, 505, 574, 600, "Deduped results", label_dy=0))

    # Top gutter SSE stream arrow (above boundaries at y=98)
    parts.append(poly_arrow([(574, 186), (574, 98), (1412, 98), (1412, 240)], "Live SSE stream", 1020, 98))

    # Bottom gutter PDF generation arrow (below boundaries at y=858)
    parts.append(poly_arrow([(574, 720), (574, 858), (1412, 858), (1412, 659)], "Render PDF report", 1020, 858))

    parts.append("</svg>")
    return "".join(parts)


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    cairosvg.svg2png(bytestring=LOGO_SVG.encode("utf-8"), write_to=str(OUT_DIR / "logo.png"), output_width=512, output_height=512)
    arch_svg = build_architecture_svg()
    (OUT_DIR / "architecture.svg").write_text(arch_svg, encoding="utf-8")
    cairosvg.svg2png(bytestring=arch_svg.encode("utf-8"), write_to=str(OUT_DIR / "architecture.png"), output_width=1600, output_height=910)
    print("Regenerated logo.png and architecture.png")


if __name__ == "__main__":
    main()
