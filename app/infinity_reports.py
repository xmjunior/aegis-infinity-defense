"""Executive and technical SOC reports for AEGIS Infinity Defense."""

from __future__ import annotations

import html as html_lib
import json
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from xlsxwriter import Workbook

from .config import REPORT_DIR
from .soc import list_events, list_incidents, soc_summary

_SEV_COLORS = {
    "critical": "#dc2626",
    "high": "#ea580c",
    "medium": "#2563eb",
    "low": "#059669",
    "info": "#64748b",
}


def _esc(val: object) -> str:
    return html_lib.escape(str(val if val is not None else ""))


def _write_html(summary: dict, events: list, incidents: list, path: Path, language: str) -> None:
    by_sev = summary.get("by_severity") or {}
    max_sev = max(1, *(int(by_sev.get(k, 0) or 0) for k in ("critical", "high", "medium", "low", "info")))
    sev_bars = "".join(
        f"""<div class="sev-row">
          <span class="sev-lbl">{k.upper()}</span>
          <div class="bar-wrap"><div class="bar-fill" style="width:{int(round((int(by_sev.get(k, 0) or 0) / max_sev) * 100))}%;background:{_SEV_COLORS[k]}"></div></div>
          <strong>{int(by_sev.get(k, 0) or 0)}</strong>
        </div>"""
        for k in ("critical", "high", "medium", "low", "info")
    )
    rows = "".join(
        f"<tr><td>{_esc(e['created_at'])}</td><td><span class='badge' style='background:{_SEV_COLORS.get(e['severity'], '#64748b')}'>{_esc(str(e['severity']).upper())}</span></td><td>{_esc(e['source'])}</td><td>{_esc(e['title'])}</td><td>{_esc(e['status'])}</td></tr>"
        for e in events[:100]
    ) or "<tr><td colspan='5' style='text-align:center;color:#64748b'>Sin eventos registrados</td></tr>"
    inc_rows = "".join(
        f"<tr><td><strong>{_esc(i['id'])}</strong></td><td><span class='badge' style='background:{_SEV_COLORS.get(i['severity'], '#64748b')}'>{_esc(str(i['severity']).upper())}</span></td><td>{_esc(i['status'])}</td><td>{_esc(i['title'])}</td></tr>"
        for i in incidents[:100]
    ) or "<tr><td colspan='4' style='text-align:center;color:#64748b'>Sin incidentes registrados</td></tr>"
    html = f"""<!doctype html><html lang="{_esc(language)}"><head><meta charset="utf-8"><title>AEGIS INFINITY DEFENSE · SOC Report</title>
<style>
body{{font:14px/1.55 "Segoe UI",system-ui,sans-serif;margin:0;background:#eef2f7;color:#0f172a}}
.page{{max-width:1120px;margin:28px auto;background:#fff;border-radius:18px;overflow:hidden;box-shadow:0 24px 60px rgba(15,23,42,.12)}}
.hero{{background:linear-gradient(135deg,#070e1d 0%,#0f1f3d 60%,#123156 100%);color:#fff;padding:42px 48px}}
.eyebrow{{color:#38bdf8;text-transform:uppercase;letter-spacing:.2em;font-weight:700;font-size:11px;margin-bottom:8px}}
h1{{font-size:32px;margin:0 0 8px}}
.hero p{{color:#cbd5e1;margin:0;max-width:740px}}
.body{{padding:34px 48px 46px}}
.grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin:18px 0 24px}}
.card{{border:1px solid #e2e8f0;border-radius:14px;padding:18px;background:#fff;border-top:3px solid #0ea5e9}}
.card span{{font-size:11px;font-weight:700;text-transform:uppercase;color:#64748b;letter-spacing:.08em}}
.card strong{{display:block;font-size:28px;margin-top:4px;font-variant-numeric:tabular-nums}}
.sev-box{{border:1px solid #e2e8f0;border-radius:14px;padding:18px 22px;margin-bottom:24px;background:#f8fafc}}
.sev-row{{display:grid;grid-template-columns:90px 1fr 36px;gap:12px;align-items:center;margin:8px 0;font-size:12px}}
.sev-lbl{{font-weight:700;color:#334155}}
.bar-wrap{{height:9px;background:#e2e8f0;border-radius:999px;overflow:hidden}}
.bar-fill{{height:100%;border-radius:999px}}
table{{width:100%;border-collapse:collapse;margin:12px 0 24px;font-size:13px}}
th,td{{padding:10px 12px;border-bottom:1px solid #e2e8f0;text-align:left;vertical-align:top}}
th{{background:#0f172a;color:#f8fafc;font-size:11px;text-transform:uppercase;letter-spacing:.06em}}
tbody tr:nth-child(even){{background:#f8fafc}}
.badge{{color:#fff;padding:2px 8px;border-radius:999px;font-size:10px;font-weight:800}}
h2{{font-size:18px;margin:24px 0 10px;border-bottom:2px solid #e2e8f0;padding-bottom:6px}}
.note{{background:#f1f5f9;border-left:4px solid #0ea5e9;padding:14px 18px;font-size:12px;color:#475569;border-radius:0 10px 10px 0}}
</style></head><body><div class="page">
<div class="hero">
  <div class="eyebrow">Mario Belmonte Consulting Group · AEGIS INFINITY DEFENSE v2.1.0</div>
  <h1>Informe SOC de seguridad IA</h1>
  <p>Resumen ejecutivo y técnico de telemetría local, alertas correlacionadas e incidentes defensivos. Datos locales; no constituye certificación independiente.</p>
</div>
<div class="body">
  <div class="grid">
    <div class="card"><span>Eventos</span><strong>{summary['events_total']}</strong></div>
    <div class="card"><span>Incidentes</span><strong>{summary['incidents_total']}</strong></div>
    <div class="card"><span>Abiertos</span><strong>{summary['open_incidents']}</strong></div>
    <div class="card"><span>Críticos</span><strong>{by_sev.get('critical', 0)}</strong></div>
  </div>
  <div class="sev-box"><h3 style="margin:0 0 10px;font-size:14px">Distribución por severidad</h3>{sev_bars}</div>
  <h2>Incidentes</h2><table><thead><tr><th>ID</th><th>Severidad</th><th>Estado</th><th>Título</th></tr></thead><tbody>{inc_rows}</tbody></table>
  <h2>Eventos recientes</h2><table><thead><tr><th>Fecha</th><th>Severidad</th><th>Fuente</th><th>Título</th><th>Estado</th></tr></thead><tbody>{rows}</tbody></table>
  <div class="note">Generado localmente por AEGIS INFINITY DEFENSE ENTERPRISE. Sin telemetría externa ni certificaciones independientes implícitas.</div>
</div></div></body></html>"""
    path.write_text(html, encoding="utf-8")


def _write_pdf(summary: dict, events: list, incidents: list, path: Path) -> None:
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="SocCover", parent=styles["Title"], fontSize=20, textColor=colors.white))
    styles.add(ParagraphStyle(name="SocSub", parent=styles["Normal"], fontSize=9, textColor=colors.HexColor("#cbd5e1")))
    document = SimpleDocTemplate(str(path), pagesize=A4, rightMargin=16 * mm, leftMargin=16 * mm, topMargin=16 * mm, bottomMargin=16 * mm)
    banner = Table(
        [[Paragraph("AEGIS INFINITY DEFENSE · Informe SOC", styles["SocCover"])],
         [Paragraph("Resumen ejecutivo y técnico de eventos, alertas e incidentes (v2.1.0)", styles["SocSub"])]],
        colWidths=[176 * mm],
    )
    banner.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#0f172a")),
        ("LEFTPADDING", (0, 0), (-1, -1), 16),
        ("RIGHTPADDING", (0, 0), (-1, -1), 16),
        ("TOPPADDING", (0, 0), (0, 0), 18),
        ("BOTTOMPADDING", (0, -1), (-1, -1), 18),
        ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#0ea5e9")),
    ]))
    data = [
        ["Eventos", "Incidentes", "Abiertos", "Críticos"],
        [summary["events_total"], summary["incidents_total"], summary["open_incidents"], summary["by_severity"].get("critical", 0)],
    ]
    table = Table(data, colWidths=[44 * mm] * 4)
    table.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0ea5e9")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, -1), "Helvetica-Bold"),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("FONTSIZE", (0, 1), (-1, 1), 14),
        ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#f1f5f9")),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))
    story = [banner, Spacer(1, 14), table, Spacer(1, 14), Paragraph("Incidentes", styles["Heading2"])]
    if incidents:
        inc_data = [["ID", "Severidad", "Estado", "Título"]] + [
            [i["id"], str(i["severity"]).upper(), i["status"], str(i["title"])[:65]] for i in incidents[:20]
        ]
        inc_tbl = Table(inc_data, colWidths=[28 * mm, 24 * mm, 24 * mm, 100 * mm], repeatRows=1)
        inc_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ]))
        story.append(inc_tbl)
    else:
        story.append(Paragraph("Sin incidentes registrados.", styles["Normal"]))
    story.append(Spacer(1, 12))
    story.append(Paragraph("Eventos recientes", styles["Heading2"]))
    if events:
        ev_data = [["Fecha", "Severidad", "Fuente", "Título"]] + [
            [str(e["created_at"])[:19], str(e["severity"]).upper(), str(e["source"]), str(e["title"])[:58]] for e in events[:30]
        ]
        ev_tbl = Table(ev_data, colWidths=[34 * mm, 22 * mm, 30 * mm, 90 * mm], repeatRows=1)
        ev_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ]))
        story.append(ev_tbl)
    else:
        story.append(Paragraph("Sin eventos registrados.", styles["Normal"]))
    document.build(story)


def _write_xlsx(events: list, incidents: list, path: Path) -> None:
    wb = Workbook(str(path))
    hdr = wb.add_format({"bold": True, "bg_color": "#0f172a", "font_color": "white", "border": 1})
    cell = wb.add_format({"border": 1, "border_color": "#e2e8f0", "text_wrap": True, "valign": "top"})
    ws = wb.add_worksheet("Events")
    headers = ["ID", "created_at", "client_id", "source", "severity", "category", "title", "status"]
    for col, header in enumerate(headers):
        ws.write(0, col, header, hdr)
    for row, event in enumerate(events, start=1):
        for col, key in enumerate(headers):
            ws.write(row, col, event.get(key, ""), cell)
    ws.set_column(0, 0, 20)
    ws.set_column(1, 1, 22)
    ws.set_column(6, 6, 48)
    ws.autofilter(0, 0, len(events), len(headers) - 1)
    ws.freeze_panes(1, 0)

    inc = wb.add_worksheet("Incidents")
    iheaders = ["ID", "created_at", "client_id", "severity", "status", "priority", "title", "summary"]
    for col, header in enumerate(iheaders):
        inc.write(0, col, header, hdr)
    for row, item in enumerate(incidents, start=1):
        for col, key in enumerate(iheaders):
            inc.write(row, col, item.get(key, ""), cell)
    inc.set_column(0, 0, 20)
    inc.set_column(6, 7, 45)
    inc.autofilter(0, 0, len(incidents), len(iheaders) - 1)
    inc.freeze_panes(1, 0)
    wb.close()


def generate_soc_report(language: str = "es", client_id: str | None = None) -> dict[str, str]:
    summary = soc_summary(client_id)
    events = list_events(client_id=client_id, limit=500)
    incidents = list_incidents(client_id)
    stem = f"AEGIS_INFINITY_SOC_{language}"
    paths = {
        "json": REPORT_DIR / f"{stem}.json",
        "html": REPORT_DIR / f"{stem}.html",
        "pdf": REPORT_DIR / f"{stem}.pdf",
        "xlsx": REPORT_DIR / f"{stem}.xlsx",
    }
    paths["json"].write_text(json.dumps({"summary": summary, "events": events, "incidents": incidents}, ensure_ascii=False, indent=2), encoding="utf-8")
    _write_html(summary, events, incidents, paths["html"], language)
    _write_pdf(summary, events, incidents, paths["pdf"])
    _write_xlsx(events, incidents, paths["xlsx"])
    return {key: str(value) for key, value in paths.items()}
