"""Self-contained HTML: no scripts, no external resources, printable.

Everything from the export is untrusted (comments and names are free text), so
every value goes through `_e`. The content security policy is a second barrier.
"""

from __future__ import annotations

from html import escape

from ..model.findings import Certainty, Severity
from .content import Diagram, FindingBlock, Notice, Report, Section, Table, Text
from .diagram import layout

_CSS = """
:root{color-scheme:light dark;--bg:light-dark(#fff,#0f1517);--ink:light-dark(#14191b,#e7ecec);--soft:light-dark(#566064,#9fabae);
--rule:light-dark(#d5dbdc,#2d383b);--field:light-dark(#f2f5f5,#182124);--brand:light-dark(#0b5d63,#6fc3c8);
--critical:light-dark(#a3122a,#ff8a96);--high:light-dark(#b04a00,#ffac6b);--medium:light-dark(#7a6200,#e3c65a);--low:light-dark(#41606b,#a4c3ce)}
*{box-sizing:border-box;min-width:0}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif}
main{max-width:1000px;margin:auto;padding:clamp(24px,5vw,56px) max(16px,4vw)}
h1{font-size:clamp(30px,5vw,42px);line-height:1.1;margin:0 0 16px;text-wrap:balance;overflow-wrap:anywhere}
h2{font-size:24px;line-height:1.2;margin:48px 0 8px;overflow-wrap:anywhere}h2.router{font-size:32px;margin-top:72px;color:var(--brand)}
h3{font-size:18px;line-height:1.3;margin:4px 0 6px;overflow-wrap:anywhere}p{margin:0 0 10px;max-width:72ch;overflow-wrap:anywhere}
.lead{font-size:20px;line-height:1.45}.notice{border:2px solid var(--high);padding:12px 16px;max-width:none}
dl{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:2px 18px;font-size:14px;color:var(--soft);margin:24px 0}
dt{overflow-wrap:anywhere;max-width:40vw}dd{margin:0;overflow-wrap:anywhere}
.wrap{overflow-x:auto;margin:12px 0 20px}table{border-collapse:collapse;width:100%;font-size:14px}
th,td{text-align:left;vertical-align:top;padding:8px 14px 8px 0;border-bottom:1px solid var(--rule);overflow-wrap:anywhere}
th{font-weight:600;color:var(--soft)}.wrap table{min-width:560px}
.matrix table{min-width:0}.matrix th,.matrix td{overflow-wrap:normal;padding-right:10px}.matrix td{font-size:28px;font-weight:650;font-variant-numeric:tabular-nums;line-height:1.2}
.matrix tbody th{font-size:15px;color:var(--ink);vertical-align:middle}.matrix .zero{color:var(--soft);font-weight:400;opacity:.6}
@media(max-width:480px){.matrix th,.matrix tbody th{font-size:13px}.matrix td{font-size:22px}}
article{border-top:1px solid var(--rule);padding:18px 0 14px;break-inside:avoid}
.tag{font-size:14px;font-weight:650}.id{color:var(--soft);font-size:14px;margin-left:10px}
.critical{color:var(--critical)}.high{color:var(--high)}.medium{color:var(--medium)}.low{color:var(--low)}
ul{margin:6px 0 10px;padding-left:20px;max-width:72ch}
figure{margin:12px 0}figcaption{font-size:14px;color:var(--soft)}code{display:block;background:var(--field);padding:7px 10px;margin:2px 0 8px;font:13px/1.5 ui-monospace,Consolas,monospace;overflow-wrap:anywhere}
svg{display:block;width:100%;height:auto;min-width:560px}svg text{fill:var(--ink);font-size:13px}svg .soft{fill:var(--soft);font-size:12px}
svg rect{fill:var(--field);stroke:var(--rule)}svg path{stroke:var(--rule);fill:none;stroke-width:1.5}svg rect.hub{fill:var(--brand);stroke:none}svg text.hub{fill:var(--bg);font-weight:650}
svg rect.critical{stroke:var(--critical);stroke-width:2}svg rect.high{stroke:var(--high);stroke-width:2}svg rect.medium{stroke:var(--medium);stroke-width:2}svg rect.low{stroke:var(--low);stroke-width:2}
@media print{:root{color-scheme:light}main{max-width:none;padding:0}h2{break-after:avoid}body{font-size:11pt}}
"""


def _e(text: object) -> str:
    """Escape, and make control characters visible instead of passing them on."""
    return escape("".join(c if c.isprintable() else "�" for c in str(text)), quote=True)


def render_html(report: Report) -> str:
    parts = [
        '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">",
        f"<title>{_e(report.title)}</title><style>{_CSS}</style></head><body><main>",
        f'<h1>{_e(report.title)}</h1><p class="lead">{_e(report.conclusion)}</p>',
        *(f'<p class="notice">{_e(text)}</p>' for text in report.notices),
        _matrix(report),
        "<dl>" + "".join(f"<dt>{_e(k)}</dt><dd>{_e(v)}</dd>" for k, v in report.facts) + "</dl>",
        *(_section(s) for s in report.sections),
        "</main></body></html>\n",
    ]
    return "\n".join(parts)


def _matrix(report: Report) -> str:
    names = {Certainty.CONFIRMED: "Confirmed errors", Certainty.POTENTIAL: "Potential risks"}
    head = "".join(f'<th scope="col" class="{s.value}">{s.value.capitalize()}</th>' for s in Severity)
    rows = "".join(
        f'<tr><th scope="row">{names[c]}</th>'
        + "".join(f'<td class="{s.value if n else "zero"}">{n}</td>' for s, n in counts.items())
        + "</tr>"
        for c, counts in report.matrix.items()
    )
    return f'<div class="wrap matrix"><table><thead><tr><td></td>{head}</tr></thead><tbody>{rows}</tbody></table></div>'


def _section(section: Section) -> str:
    heading = f'<h2{" class=router" if section.level == 1 else ""}>{_e(section.title)}</h2>'
    return f"<section>{heading}{''.join(_block(b) for b in section.blocks)}</section>"


def _block(block) -> str:
    match block:
        case Text(text):
            return f"<p>{_e(text)}</p>"
        case Notice(text):
            return f'<p class="notice">{_e(text)}</p>'
        case Table():
            head = "".join(f'<th scope="col">{_e(h)}</th>' for h in block.headers)
            rows = "".join("<tr>" + "".join(f"<td>{_e(c)}</td>" for c in row) + "</tr>" for row in block.rows)
            return f'<div class="wrap"><table><thead><tr>{head}</tr></thead><tbody>{rows}</tbody></table></div>'
        case FindingBlock():
            return _finding(block)
        case Diagram():
            return _diagram(block)
    raise TypeError(type(block))


def _finding(block: FindingBlock) -> str:
    f = block.finding
    out = [
        f'<article><span class="tag {f.severity.value}">{f.severity.value.capitalize()}, {f.certainty.value}</span>'
        f'<span class="id">{_e(f.rule_id)}</span><h3>{_e(f.title)}</h3><p>{_e(f.description)}</p>'
    ]
    if f.assumptions:
        out.append("<p><strong>True only if:</strong></p><ul>" + "".join(f"<li>{_e(a)}</li>" for a in f.assumptions) + "</ul>")
    if f.recommendation:
        out.append(f"<p><strong>Recommended:</strong> {_e(f.recommendation)}</p>")
    for item in block.evidence:
        code = f"<code>{_e(item.excerpt)}</code>" if item.excerpt else ""
        out.append(f"<figure><figcaption>{_e(item.where)}</figcaption>{code}</figure>")
    if block.omitted:
        out.append(f"<p>{block.omitted} more locations.</p>")
    return "".join(out) + "</article>"


def _diagram(diagram: Diagram) -> str:
    drawing = layout(diagram)
    out = [f'<div class="wrap"><svg viewBox="0 0 {drawing.width} {drawing.height}" role="img" aria-label="Uplinks, router and internal networks">']
    out += [f'<path d="M{x1} {y1}C{(x1 + x2) / 2} {y1} {(x1 + x2) / 2} {y2} {x2} {y2}"/>' for x1, y1, x2, y2 in drawing.lines]
    for box in drawing.boxes:
        kind = "hub" if box.hub else box.severity.value if box.severity else ""
        out.append(f'<rect class="{kind}" x="{box.x}" y="{box.y}" width="{box.w}" height="{box.h}" rx="4"/>')
        out.append(f'<text class="{"hub" if box.hub else ""}" x="{box.x + 10}" y="{box.y + 17}">{_e(box.label)}</text>')
        if box.detail:
            out.append(f'<text class="soft" x="{box.x + 10}" y="{box.y + 32}">{_e(box.detail)}</text>')
    return "".join(out) + "</svg></div>" + (
        "<p>Outlined boxes are part of a finding. The colour is that of the most severe one.</p>" if drawing.marked else ""
    )
