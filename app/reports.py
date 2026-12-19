from __future__ import annotations

import html as html_lib
import json
import math
from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Image, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from xlsxwriter import Workbook

from .models import Finding, RiskScore


LANGUAGE_TITLES = {
    "es": {
        "report": "Informe de auditoría defensiva de IA",
        "executive": "Resumen ejecutivo",
        "scope": "Alcance",
        "limitations": "Limitaciones",
        "findings": "Hallazgos prioritarios",
        "recommendations": "Recomendaciones",
        "evidence": "Evidencias",
        "client": "Cliente",
        "project": "Proyecto",
        "system": "Sistema",
        "score": "Puntuación",
        "coverage": "Cobertura",
        "severity": "Gravedad",
        "control": "Control",
        "status": "Estado",
        "impact": "Impacto",
        "description": "Descripción",
        "dimension": "Dimensión",
        "controls_eval": "Controles evaluados",
        "confidence": "Confianza",
        "grade": "Grado",
        "disclaimer": "Este informe refleja exclusivamente la evidencia técnica disponible en el motor local y no constituye una certificación legal, regulatoria, ISO, SOC 2 ni bancaria independiente.",
        "sev_labels": {"critical": "Crítico", "high": "Alto", "medium": "Medio", "low": "Bajo", "info": "Informativo"},
    },
    "pt": {
        "report": "Relatório de auditoria defensiva de IA",
        "executive": "Resumo executivo",
        "scope": "Escopo",
        "limitations": "Limitações",
        "findings": "Constatações prioritárias",
        "recommendations": "Recomendações",
        "evidence": "Evidências",
        "client": "Cliente",
        "project": "Projeto",
        "system": "Sistema",
        "score": "Pontuação",
        "coverage": "Cobertura",
        "severity": "Gravidade",
        "control": "Controle",
        "status": "Status",
        "impact": "Impacto",
        "description": "Descrição",
        "dimension": "Dimensão",
        "controls_eval": "Controles avaliados",
        "confidence": "Confiança",
        "grade": "Grau",
        "disclaimer": "Este relatório reflete exclusivamente a evidência técnica disponível no motor local e não constitui certificação legal, regulatória, ISO, SOC 2 ou bancária independente.",
        "sev_labels": {"critical": "Crítico", "high": "Alto", "medium": "Médio", "low": "Baixo", "info": "Informativo"},
    },
    "en": {
        "report": "Defensive AI audit report",
        "executive": "Executive summary",
        "scope": "Scope",
        "limitations": "Limitations",
        "findings": "Priority findings",
        "recommendations": "Recommendations",
        "evidence": "Evidence",
        "client": "Client",
        "project": "Project",
        "system": "System",
        "score": "Score",
        "coverage": "Coverage",
        "severity": "Severity",
        "control": "Control",
        "status": "Status",
        "impact": "Impact",
        "description": "Description",
        "dimension": "Dimension",
        "controls_eval": "Controls evaluated",
        "confidence": "Confidence",
        "grade": "Grade",
        "disclaimer": "This report reflects only the technical evidence provided to the local engine and does not constitute an independent legal, regulatory, ISO, SOC 2, or banking certification.",
        "sev_labels": {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Informational"},
    },
}

SEVERITY_COLORS = {
    "critical": "#dc2626",
    "high": "#ea580c",
    "medium": "#2563eb",
    "low": "#059669",
    "info": "#64748b",
}


def _language(language: str) -> dict[str, Any]:
    return LANGUAGE_TITLES.get(language, LANGUAGE_TITLES["es"])


def _esc(val: Any) -> str:
    return html_lib.escape(str(val if val is not None else ""))


def _svg_gauge(value: int, label: str, accent: str = "#0ea5e9") -> str:
    clamped = max(0, min(100, int(value)))
    radius = 52
    circumference = 2 * math.pi * radius
    offset = circumference * (1 - clamped / 100.0)
    color = "#10b981" if clamped >= 80 else "#0ea5e9" if clamped >= 65 else "#f59e0b" if clamped >= 45 else "#ef4444"
    return f"""<svg viewBox="0 0 140 140" width="140" height="140" aria-label="{_esc(label)} {clamped}">
      <circle cx="70" cy="70" r="{radius}" fill="none" stroke="rgba(255,255,255,0.16)" stroke-width="12"/>
      <circle cx="70" cy="70" r="{radius}" fill="none" stroke="{color}" stroke-width="12"
        stroke-linecap="round" stroke-dasharray="{circumference:.2f}" stroke-dashoffset="{offset:.2f}"
        transform="rotate(-90 70 70)"/>
      <text x="70" y="68" text-anchor="middle" fill="#ffffff" font-size="30" font-weight="800">{clamped}</text>
      <text x="70" y="87" text-anchor="middle" fill="#94a3b8" font-size="10.5" font-weight="600">/ 100</text>
    </svg>"""


def generate_json(evaluation: dict[str, Any], findings: list[Finding], path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {"evaluation": evaluation, "findings": [finding.model_dump() for finding in findings]},
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        ) + "\n",
        encoding="utf-8",
    )
    return path


def generate_sarif(evaluation: dict[str, Any], findings: list[Finding], path: Path) -> Path:
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "AEGIS INFINITY DEFENSE ENTERPRISE", "version": "2.1.0"}},
                "results": [
                    {
                        "ruleId": finding.control.split(" · ")[0],
                        "level": {
                            "critical": "error",
                            "high": "error",
                            "medium": "warning",
                            "low": "note",
                            "info": "note",
                        }[finding.severity.value],
                        "message": {"text": finding.title},
                        "properties": {
                            "confidence": finding.confidence.value,
                            "impact": finding.impact,
                            "recommendation": finding.recommendation,
                        },
                    }
                    for finding in findings
                ],
            }
        ],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(sarif, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return path


def generate_html(
    evaluation: dict[str, Any],
    findings: list[Finding],
    *,
    language: str,
    client: dict[str, Any],
    project: dict[str, Any],
    path: Path,
    audience: str = "executive",
    branding: dict[str, Any] | None = None,
) -> Path:
    labels = _language(language)
    branding = branding or {}
    brand_name = branding.get("brand_name", "Mario Belmonte Consulting Group")
    primary = branding.get("primary_color", "#0ea5e9")
    trust = (evaluation.get("summary") or {}).get("trust_index", {}) if isinstance(evaluation.get("summary"), dict) else {}
    trust_score = int(trust.get("index", evaluation.get("score", 0)) or 0)
    trust_rows = "".join(
        f"""<tr>
          <td><strong>{_esc(d.get('name', ''))}</strong></td>
          <td>
            <div class="bar-wrap"><div class="bar-fill" style="width:{max(0, min(100, int(d.get('score', 0) or 0)))}%;background:{primary}"></div></div>
          </td>
          <td class="num"><strong>{_esc(d.get('score', 0))}</strong>/100</td>
          <td class="num">{_esc(d.get('controls_evaluated', 0))}</td>
          <td><span class="chip">{_esc(d.get('confidence', '-'))}</span></td>
        </tr>"""
        for d in trust.get("dimensions", [])
    )
    severity_counts = {k: 0 for k in ("critical", "high", "medium", "low", "info")}
    for finding in findings:
        severity_counts[finding.severity.value] = severity_counts.get(finding.severity.value, 0) + 1
    max_sev = max(1, *severity_counts.values())
    sev_bars = "".join(
        f"""<div class="sev-row">
          <span class="sev-name">{_esc(labels['sev_labels'][k])}</span>
          <div class="bar-wrap"><div class="bar-fill" style="width:{int(round((severity_counts[k] / max_sev) * 100))}%;background:{SEVERITY_COLORS[k]}"></div></div>
          <strong class="num">{severity_counts[k]}</strong>
        </div>"""
        for k in ("critical", "high", "medium", "low", "info")
    )
    rows = "\n".join(
        f"""<tr>
          <td><strong>{_esc(finding.id)}</strong></td>
          <td><span class="badge" style="background:{SEVERITY_COLORS[finding.severity.value]}">{_esc(labels['sev_labels'][finding.severity.value].upper())}</span></td>
          <td><strong>{_esc(finding.title)}</strong><div class="sub">{_esc(finding.description)}</div></td>
          <td class="mono">{_esc(finding.control)}</td>
          <td>{_esc(finding.recommendation)}</td>
        </tr>"""
        for finding in findings
    ) or f'<tr><td colspan="5" style="text-align:center;color:#64748b;padding:24px">—</td></tr>'
    gauge_svg = _svg_gauge(trust_score, "Trust Index", primary)
    html = f"""<!doctype html>
<html lang="{_esc(language)}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{_esc(labels['report'])} · {_esc(project.get('name', ''))}</title>
<style>
:root{{--ink:#0f172a;--muted:#64748b;--line:#e2e8f0;--brand:{_esc(primary)};--surface:#ffffff;--bg:#eef2f7;--navy:#091122}}
*{{box-sizing:border-box}}
body{{margin:0;background:var(--bg);color:var(--ink);font:14px/1.55 "Segoe UI",system-ui,-apple-system,sans-serif;-webkit-font-smoothing:antialiased}}
.page{{max-width:1120px;margin:28px auto;background:var(--surface);border-radius:18px;overflow:hidden;box-shadow:0 24px 60px rgba(15,23,42,.12)}}
.hero{{background:linear-gradient(135deg,#070e1d 0%,#0f1f3d 55%,#123156 100%);color:#f8fafc;padding:48px 52px;display:grid;grid-template-columns:1fr auto;gap:32px;align-items:center}}
.eyebrow{{text-transform:uppercase;letter-spacing:.22em;color:#38bdf8;font-weight:700;font-size:11px;margin-bottom:10px}}
.hero h1{{font-size:34px;line-height:1.15;margin:0 0 14px;letter-spacing:-.02em}}
.meta{{display:flex;flex-wrap:wrap;gap:10px;margin-top:14px}}
.meta span{{background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.14);padding:6px 12px;border-radius:999px;font-size:12px;color:#dbeafe}}
.gauge-box{{text-align:center;background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.12);border-radius:16px;padding:18px 22px}}
.gauge-box small{{display:block;color:#94a3b8;font-size:11px;margin-top:6px}}
.body{{padding:38px 52px 48px}}
h2{{font-size:18px;margin:28px 0 14px;padding-bottom:8px;border-bottom:2px solid #e2e8f0;color:#0f172a;letter-spacing:-.01em}}
.grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin:18px 0}}
.two{{display:grid;grid-template-columns:1.15fr .85fr;gap:18px;margin-top:18px}}
.card{{border:1px solid var(--line);border-radius:14px;padding:18px 20px;background:#fff;position:relative;overflow:hidden}}
.card.kpi::before{{content:"";position:absolute;left:0;right:0;top:0;height:3px;background:var(--brand)}}
.card span.lbl{{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.08em;color:var(--muted)}}
.card strong.big{{display:block;font-size:28px;margin-top:6px;letter-spacing:-.03em;font-variant-numeric:tabular-nums}}
table{{width:100%;border-collapse:collapse;margin-top:8px;font-size:13px}}
th,td{{padding:11px 12px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}}
th{{background:#0f172a;color:#f8fafc;font-size:11px;text-transform:uppercase;letter-spacing:.07em}}
tbody tr:nth-child(even){{background:#f8fafc}}
.sub{{color:#64748b;font-size:12px;margin-top:3px}}
.mono{{font-family:ui-monospace,Consolas,monospace;font-size:12px;color:#334155}}
.num{{text-align:right;font-variant-numeric:tabular-nums}}
.badge{{color:#fff;padding:3px 9px;border-radius:999px;font-size:10px;font-weight:800;letter-spacing:.05em;white-space:nowrap}}
.chip{{background:#e0f2fe;color:#0369a1;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600}}
.bar-wrap{{height:9px;border-radius:999px;background:#e2e8f0;overflow:hidden;min-width:110px}}
.bar-fill{{height:100%;border-radius:999px}}
.sev-row{{display:grid;grid-template-columns:100px 1fr 34px;gap:10px;align-items:center;margin:9px 0;font-size:13px}}
.sev-name{{color:#334155;font-weight:600}}
.note{{background:#f1f5f9;border-left:4px solid var(--brand);padding:16px 20px;margin-top:30px;border-radius:0 12px 12px 0;font-size:13px;color:#334155}}
.footer{{display:flex;justify-content:space-between;margin-top:26px;padding-top:16px;border-top:1px solid var(--line);font-size:11px;color:#64748b}}
@media print{{body{{background:#fff}}.page{{margin:0;box-shadow:none;border-radius:0}}}}
</style></head><body><div class="page">
<section class="hero">
  <div>
    <div class="eyebrow">{_esc(brand_name)} · AEGIS INFINITY DEFENSE ENTERPRISE v2.1.0</div>
    <h1>{_esc(labels['report'])}</h1>
    <div class="meta">
      <span>{_esc(labels['client'])}: <strong>{_esc(client.get('name', ''))}</strong></span>
      <span>{_esc(labels['project'])}: <strong>{_esc(project.get('name', ''))}</strong></span>
      <span>{_esc(labels['system'])}: <strong>{_esc(evaluation.get('system', ''))}</strong></span>
      <span>Audiencia: <strong>{_esc(audience.upper())}</strong></span>
    </div>
  </div>
  <div class="gauge-box">
    {gauge_svg}
    <small>Trust Index · {_esc(labels['grade'])} {_esc(evaluation.get('grade', '-'))} · {_esc(trust.get('version', 'ATI-1.0'))}</small>
  </div>
</section>
<div class="body">
  <h2>{_esc(labels['executive'])}</h2>
  <div class="grid">
    <div class="card kpi"><span class="lbl">{_esc(labels['score'])}</span><strong class="big">{_esc(evaluation.get('score', 0))}/100</strong></div>
    <div class="card kpi"><span class="lbl">{_esc(labels['coverage'])}</span><strong class="big">{_esc(evaluation.get('coverage', 0))}%</strong></div>
    <div class="card kpi"><span class="lbl">{_esc(labels['findings'])}</span><strong class="big">{len(findings)}</strong></div>
    <div class="card kpi"><span class="lbl">Trust Index</span><strong class="big">{_esc(trust.get('index', '-'))}</strong></div>
  </div>
  <div class="two">
    <div class="card">
      <h3 style="margin:0 0 12px;font-size:15px">AEGIS Trust Index · {_esc(trust.get('version', '1.0'))}</h3>
      <table><thead><tr><th>{_esc(labels['dimension'])}</th><th>Progreso</th><th class="num">{_esc(labels['score'])}</th><th class="num">{_esc(labels['controls_eval'])}</th><th>{_esc(labels['confidence'])}</th></tr></thead><tbody>{trust_rows}</tbody></table>
    </div>
    <div class="card">
      <h3 style="margin:0 0 12px;font-size:15px">Distribución por {_esc(labels['severity'].lower())}</h3>
      {sev_bars}
    </div>
  </div>
  <h2>{_esc(labels['findings'])}</h2>
  <table><thead><tr><th>ID</th><th>{_esc(labels['severity'])}</th><th>{_esc(labels['description'])}</th><th>{_esc(labels['control'])}</th><th>{_esc(labels['recommendations'])}</th></tr></thead><tbody>{rows}</tbody></table>
  <section class="note"><strong>{_esc(labels['limitations'])}</strong><br>{_esc(labels['disclaimer'])}</section>
  <div class="footer"><span>{_esc(brand_name)} · AEGIS INFINITY DEFENSE ENTERPRISE</span><span>ID: {_esc(evaluation.get('id', '-'))} · {_esc(evaluation.get('performed_at', '-'))}</span></div>
</div></div></body></html>"""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(html, encoding="utf-8")
    return path


def _chart(score: RiskScore, path: Path) -> Path:
    from PIL import Image as PILImage, ImageDraw

    width, height = 820, 290
    image = PILImage.new("RGB", (width, height), "#f8fafc")
    draw = ImageDraw.Draw(image)
    draw.rectangle((0, 0, width - 1, height - 1), outline="#cbd5e1", width=2)
    draw.rectangle((0, 0, width, 44), fill="#0f172a")
    draw.text((20, 14), f"AEGIS SEVERITY PROFILE   |   Risk Score: {score.score}/100 ({score.grade})   |   Coverage: {score.coverage}%", fill="#f8fafc")
    labels = ["Critical", "High", "Medium", "Low", "Info"]
    values = [score.critical, score.high, score.medium, score.low, score.info]
    bar_colors = ["#dc2626", "#ea580c", "#2563eb", "#059669", "#64748b"]
    max_value = max(values + [1])
    bar_height = 24
    track_x0, track_x1 = 140, width - 80
    for index, label in enumerate(labels):
        y = 66 + index * 42
        draw.text((24, y + 5), label, fill="#0f172a")
        draw.rounded_rectangle((track_x0, y, track_x1, y + bar_height), radius=6, fill="#e2e8f0")
        bar_w = int((track_x1 - track_x0) * values[index] / max_value)
        if bar_w > 0:
            draw.rounded_rectangle((track_x0, y, track_x0 + max(bar_w, 12), y + bar_height), radius=6, fill=bar_colors[index])
        draw.text((track_x1 + 16, y + 5), str(values[index]), fill="#0f172a")
    path.parent.mkdir(parents=True, exist_ok=True)
    image.save(path)
    return path


def generate_pdf(
    evaluation: dict[str, Any],
    findings: list[Finding],
    *,
    language: str,
    client: dict[str, Any],
    project: dict[str, Any],
    path: Path,
    audience: str = "executive",
    branding: dict[str, Any] | None = None,
) -> Path:
    labels = _language(language)
    branding = branding or {}
    brand_name = branding.get("brand_name", "Mario Belmonte Consulting Group")
    trust = (evaluation.get("summary") or {}).get("trust_index", {}) if isinstance(evaluation.get("summary"), dict) else {}
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="AegisEyebrow", parent=styles["Normal"], fontSize=9, textColor=colors.HexColor("#38bdf8"), alignment=TA_LEFT))
    styles.add(ParagraphStyle(name="AegisCoverTitle", parent=styles["Title"], fontSize=24, leading=28, textColor=colors.white, alignment=TA_LEFT))
    styles.add(ParagraphStyle(name="AegisCoverSub", parent=styles["Normal"], fontSize=10, leading=14, textColor=colors.HexColor("#cbd5e1"), alignment=TA_LEFT))
    styles.add(ParagraphStyle(name="AegisSmall", parent=styles["Normal"], fontSize=9, leading=12, textColor=colors.HexColor("#475569"), alignment=TA_CENTER))
    styles.add(ParagraphStyle(name="AegisFindingHead", parent=styles["Heading2"], fontSize=11, textColor=colors.HexColor("#0f172a"), spaceBefore=8, spaceAfter=2))
    path.parent.mkdir(parents=True, exist_ok=True)
    document = SimpleDocTemplate(
        str(path), pagesize=A4, rightMargin=16 * mm, leftMargin=16 * mm, topMargin=16 * mm, bottomMargin=16 * mm,
        title=labels["report"], author=brand_name,
    )
    chart_path = path.with_suffix(".chart.png")
    _chart(RiskScore(**{key: evaluation[key] for key in (
        "score", "grade", "coverage", "weighted_risk", "critical", "high", "medium", "low", "info"
    )}), chart_path)

    cover = Table(
        [[
            Paragraph(f"{brand_name.upper()} · AEGIS INFINITY DEFENSE v2.1.0", styles["AegisEyebrow"]),
        ], [
            Paragraph(labels["report"], styles["AegisCoverTitle"]),
        ], [
            Paragraph(
                f"{labels['client']}: {client.get('name', '')}  |  {labels['project']}: {project.get('name', '')}<br/>"
                f"{labels['system']}: {evaluation.get('system', '')}  |  {evaluation.get('performed_at', '')}  |  {audience.upper()}",
                styles["AegisCoverSub"],
            ),
        ]],
        colWidths=[176 * mm],
    )
    cover.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#0f172a")),
        ("LEFTPADDING", (0, 0), (-1, -1), 18),
        ("RIGHTPADDING", (0, 0), (-1, -1), 18),
        ("TOPPADDING", (0, 0), (0, 0), 28),
        ("BOTTOMPADDING", (0, -1), (-1, -1), 28),
        ("TOPPADDING", (0, 1), (-1, -1), 8),
        ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#0ea5e9")),
    ]))

    kpi_table = Table(
        [
            [labels["score"], labels["coverage"], labels["findings"], "Trust Index", labels["grade"]],
            [
                f"{evaluation.get('score', 0)}/100",
                f"{evaluation.get('coverage', 0)}%",
                str(len(findings)),
                str(trust.get("index", "-")),
                str(evaluation.get("grade", "-")),
            ],
        ],
        colWidths=[35 * mm] * 5,
    )
    kpi_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0ea5e9")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#f1f5f9")),
        ("TEXTCOLOR", (0, 1), (-1, 1), colors.HexColor("#0f172a")),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 1), (-1, 1), 13),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))

    elements = [
        Spacer(1, 22 * mm),
        cover,
        Spacer(1, 14 * mm),
        kpi_table,
        Spacer(1, 12 * mm),
        Image(str(chart_path), width=174 * mm, height=62 * mm),
        Spacer(1, 8 * mm),
        Paragraph(f"AEGIS Trust Index {trust.get('version', '1.0')}: {trust.get('index', '-')}/100 · {labels['disclaimer']}", styles["AegisSmall"]),
        PageBreak(),
        Paragraph(labels["findings"], styles["Heading1"]),
    ]

    summary_rows = [["ID", labels["severity"], labels["description"], labels["control"]]]
    for finding in findings[:40]:
        summary_rows.append([
            finding.id,
            labels["sev_labels"][finding.severity.value].upper(),
            finding.title[:60],
            finding.control[:28],
        ])
    if len(summary_rows) > 1:
        f_table = Table(summary_rows, colWidths=[24 * mm, 24 * mm, 82 * mm, 46 * mm], repeatRows=1)
        f_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        elements.extend([f_table, Spacer(1, 10)])

    for finding in findings:
        elements.extend([
            Paragraph(f"{finding.id} · {finding.severity.value.upper()} · {finding.title}", styles["AegisFindingHead"]),
            Paragraph(f"<b>{labels['description']}:</b> {_esc(finding.description)}", styles["Normal"]),
            Paragraph(f"<b>{labels['control']}:</b> {_esc(finding.control)} | <b>{labels['impact']}:</b> {_esc(finding.impact)}", styles["Normal"]),
            Paragraph(f"<b>{labels['recommendations']}:</b> {_esc(finding.recommendation)}", styles["Normal"]),
            Paragraph(f"<b>{labels['evidence']}:</b> {_esc(finding.evidence[:280])}", styles["Normal"]),
            Spacer(1, 4),
        ])
    elements.extend([
        PageBreak(),
        Paragraph(labels["limitations"], styles["Heading1"]),
        Paragraph(labels["disclaimer"], styles["Normal"]),
    ])
    document.build(elements)
    chart_path.unlink(missing_ok=True)
    return path


def generate_xlsx(
    evaluation: dict[str, Any],
    findings: list[Finding],
    *,
    language: str,
    path: Path,
) -> Path:
    labels = _language(language)
    path.parent.mkdir(parents=True, exist_ok=True)
    workbook = Workbook(str(path))
    header_format = workbook.add_format({"bold": True, "bg_color": "#0f172a", "font_color": "white", "border": 1, "valign": "vcenter"})
    title_format = workbook.add_format({"bold": True, "font_size": 14, "font_color": "#0f172a"})
    label_format = workbook.add_format({"bold": True, "bg_color": "#f1f5f9", "border": 1})
    value_format = workbook.add_format({"border": 1})
    text_wrap = workbook.add_format({"text_wrap": True, "valign": "top", "border": 1, "border_color": "#e2e8f0"})
    formats = {
        "critical": workbook.add_format({"bg_color": "#dc2626", "font_color": "white", "bold": True, "align": "center", "valign": "vcenter", "border": 1}),
        "high": workbook.add_format({"bg_color": "#ea580c", "font_color": "white", "bold": True, "align": "center", "valign": "vcenter", "border": 1}),
        "medium": workbook.add_format({"bg_color": "#2563eb", "font_color": "white", "bold": True, "align": "center", "valign": "vcenter", "border": 1}),
        "low": workbook.add_format({"bg_color": "#059669", "font_color": "white", "bold": True, "align": "center", "valign": "vcenter", "border": 1}),
        "info": workbook.add_format({"bg_color": "#64748b", "font_color": "white", "bold": True, "align": "center", "valign": "vcenter", "border": 1}),
    }

    summary = workbook.add_worksheet("Summary")
    summary.write(0, 0, "AEGIS INFINITY DEFENSE ENTERPRISE · v2.1.0", title_format)
    summary.write(2, 0, labels["score"], label_format)
    summary.write(2, 1, evaluation.get("score", 0), value_format)
    summary.write(3, 0, labels["coverage"], label_format)
    summary.write(3, 1, f"{evaluation.get('coverage', 0)}%", value_format)
    summary.write(4, 0, labels["grade"], label_format)
    summary.write(4, 1, evaluation.get("grade", "-"), value_format)
    summary.write(5, 0, labels["findings"], label_format)
    summary.write(5, 1, len(findings), value_format)
    summary.write(6, 0, labels["system"], label_format)
    summary.write(6, 1, evaluation.get("system", "-"), value_format)
    summary.write(8, 0, labels["limitations"], label_format)
    summary.write(8, 1, labels["disclaimer"], text_wrap)
    summary.set_column(0, 0, 26)
    summary.set_column(1, 1, 70)

    sheet = workbook.add_worksheet("Findings")
    headers = ["ID", labels["severity"], labels["description"], labels["control"], labels["impact"], labels["recommendations"], labels["status"]]
    for column, header in enumerate(headers):
        sheet.write(0, column, header, header_format)
    sheet.set_row(0, 24)
    for row, finding in enumerate(findings, start=1):
        sheet.write(row, 0, finding.id, text_wrap)
        sheet.write(row, 1, finding.severity.value.upper(), formats[finding.severity.value])
        sheet.write(row, 2, finding.title, text_wrap)
        sheet.write(row, 3, finding.control, text_wrap)
        sheet.write(row, 4, finding.impact, text_wrap)
        sheet.write(row, 5, finding.recommendation, text_wrap)
        sheet.write(row, 6, finding.status, text_wrap)
    sheet.set_column(0, 0, 18)
    sheet.set_column(1, 1, 14)
    sheet.set_column(2, 3, 40)
    sheet.set_column(4, 5, 52)
    sheet.set_column(6, 6, 16)
    sheet.autofilter(0, 0, len(findings), len(headers) - 1)
    sheet.freeze_panes(1, 0)
    workbook.close()
    return path


def generate_all(
    evaluation: dict[str, Any],
    findings: list[Finding],
    *,
    language: str,
    client: dict[str, Any],
    project: dict[str, Any],
    output_dir: Path,
    audience: str = "executive",
    branding: dict[str, Any] | None = None,
) -> dict[str, Path]:
    stem = f"{evaluation['id']}_{language}_{audience}"
    return {
        "json": generate_json(evaluation, findings, output_dir / f"{stem}.json"),
        "html": generate_html(evaluation, findings, language=language, client=client, project=project, path=output_dir / f"{stem}.html", audience=audience, branding=branding),
        "pdf": generate_pdf(evaluation, findings, language=language, client=client, project=project, path=output_dir / f"{stem}.pdf", audience=audience, branding=branding),
        "xlsx": generate_xlsx(evaluation, findings, language=language, path=output_dir / f"{stem}.xlsx"),
        "sarif": generate_sarif(evaluation, findings, output_dir / f"{stem}.sarif"),
    }
