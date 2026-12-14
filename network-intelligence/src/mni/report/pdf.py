"""PDF output with the standard library only.

Uses the fonts every PDF viewer provides (Helvetica, Courier). Their glyph set
covers Latin scripts including Central European letters; anything else is shown
as "?" and the document says so.
"""

from __future__ import annotations

import zlib

from ..model.findings import Certainty, Severity
from .content import Diagram, FindingBlock, Notice, Report, Section, Table, Text
from .diagram import layout
from .metrics import GLYPHS

_PAGE_W, _PAGE_H, _MARGIN = 595.0, 842.0, 50.0
_WIDTH = _PAGE_W - 2 * _MARGIN
_BOTTOM = 56.0
_CODE = {glyph[0]: 32 + i for i, glyph in enumerate(GLYPHS)}
_WIDTHS = {"R": {g[0]: g[2] for g in GLYPHS}, "B": {g[0]: g[3] for g in GLYPHS}}

_INK, _SOFT, _RULE, _FIELD, _BRAND = (0.08, 0.1, 0.11), (0.34, 0.38, 0.39), (0.82, 0.85, 0.85), (0.95, 0.96, 0.96), (0.04, 0.36, 0.39)
_COLORS = {
    Severity.CRITICAL: (0.64, 0.07, 0.16),
    Severity.HIGH: (0.69, 0.29, 0.0),
    Severity.MEDIUM: (0.48, 0.38, 0.0),
    Severity.LOW: (0.25, 0.38, 0.42),
}


def text_width(text: str, font: str, size: float) -> float:
    if font == "M":
        return len(text) * 0.6 * size
    widths = _WIDTHS[font]
    return sum(widths.get(c, 556) for c in text) * size / 1000


def wrap(text: str, font: str, size: float, width: float) -> list[str]:
    """Break at spaces; break inside a word only if it does not fit on a line."""
    lines, line = [], ""
    for word in text.split(" "):
        candidate = f"{line} {word}" if line else word
        if text_width(candidate, font, size) <= width:
            line = candidate
            continue
        if line:
            lines.append(line)
        while text_width(word, font, size) > width and len(word) > 1:
            cut = len(word) - 1
            while cut > 1 and text_width(word[:cut], font, size) > width:
                cut -= 1
            lines.append(word[:cut])
            word = word[cut:]
        line = word
    return [*lines, line]


class _Document:
    """Pages of drawing operators, with a cursor that moves down."""

    def __init__(self) -> None:
        self.pages: list[list[str]] = []
        self.outline: list[tuple[str, int, float]] = []
        self.missing = False
        self.y = 0.0
        self.new_page()

    def new_page(self) -> None:
        self.pages.append([])
        self.y = _PAGE_H - _MARGIN

    def ensure(self, height: float) -> None:
        if self.y - height < _BOTTOM and self.pages[-1]:
            self.new_page()

    def encode(self, text: str) -> str:
        codes = []
        for c in text:
            if c not in _CODE:
                self.missing = True
                c = "?"
            codes.append(f"{_CODE[c]:02X}")
        return "".join(codes)

    def put(self, x: float, y: float, text: str, font: str = "R", size: float = 10, color=_INK) -> None:
        red, green, blue = color
        self.pages[-1].append(
            f"BT {red} {green} {blue} rg /{font} {size} Tf {x:.2f} {y:.2f} Td <{self.encode(text)}> Tj ET"
        )

    def rect(self, x: float, y: float, w: float, h: float, fill=None, stroke=None, line: float = 0.8) -> None:
        paint = [f"{' '.join(map(str, fill))} rg"] if fill else []
        paint += [f"{' '.join(map(str, stroke))} RG {line} w"] if stroke else []
        mode = "B" if fill and stroke else "f" if fill else "S"
        self.pages[-1].append(f"{' '.join(paint)} {x:.2f} {y:.2f} {w:.2f} {h:.2f} re {mode}")

    def rule(self, y: float) -> None:
        self.pages[-1].append(f"{' '.join(map(str, _RULE))} RG 0.7 w {_MARGIN} {y:.2f} m {_PAGE_W - _MARGIN} {y:.2f} l S")

    def paragraph(self, text: str, font="R", size=10.0, color=_INK, indent=0.0, after=5.0, lead=1.4) -> None:
        for line in wrap(text, font, size, _WIDTH - indent):
            self.ensure(size * lead)
            self.y -= size * lead
            self.put(_MARGIN + indent, self.y + size * 0.3, line, font, size, color)
        self.y -= after

    # -- file ---------------------------------------------------------------

    def save(self, title: str) -> bytes:
        objects: list[bytes] = []

        def add(body: str | bytes) -> int:
            objects.append(body if isinstance(body, bytes) else body.encode("ascii"))
            return len(objects)

        def stream(text: str) -> int:
            data = zlib.compress(text.encode("ascii"))
            return add(b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(data) + data + b"\nendstream")

        names = " ".join(f"/{g[1]}" for g in GLYPHS)
        encoding = add(f"<< /Type /Encoding /Differences [32 {names}] >>")
        # Lets viewers copy and search text in spite of the custom encoding.
        pairs = [f"<{code:02X}> <{c.encode('utf-16-be').hex().upper()}>" for c, code in _CODE.items()]
        blocks = [pairs[i : i + 100] for i in range(0, len(pairs), 100)]
        unicode_map = stream(
            "/CIDInit /ProcSet findresource begin 12 dict begin begincmap /CMapName /Mni def /CMapType 2 def\n"
            "1 begincodespacerange <00> <FF> endcodespacerange\n"
            + "\n".join(f"{len(b)} beginbfchar\n" + "\n".join(b) + "\nendbfchar" for b in blocks)
            + "\nendcmap CMapName currentdict /CMap defineresource pop end end"
        )
        fonts = []
        for name, base in (("R", "Helvetica"), ("B", "Helvetica-Bold"), ("M", "Courier")):
            widths = " ".join("600" if name == "M" else str(_WIDTHS[name][g[0]]) for g in GLYPHS)
            number = add(
                f"<< /Type /Font /Subtype /Type1 /BaseFont /{base} /Encoding {encoding} 0 R /ToUnicode {unicode_map} 0 R "
                f"/FirstChar 32 /LastChar {31 + len(GLYPHS)} /Widths [{widths}] >>"
            )
            fonts.append(f"/{name} {number} 0 R")

        first_page = len(objects) + 1  # each page is a content stream and a page object
        tree = first_page + 2 * len(self.pages)
        kids = []
        for operators in self.pages:
            content = stream("\n".join(operators))
            page = add(
                f"<< /Type /Page /Parent {tree} 0 R /MediaBox [0 0 {_PAGE_W:g} {_PAGE_H:g}] "
                f"/Resources << /Font << {' '.join(fonts)} >> >> /Contents {content} 0 R >>"
            )
            kids.append(page)
        assert add(f"<< /Type /Pages /Count {len(kids)} /Kids [{' '.join(f'{k} 0 R' for k in kids)}] >>") == tree

        root = len(objects) + 1
        for i, (text, page, y) in enumerate(self.outline):
            links = f"/Prev {root + i} 0 R " if i else ""
            links += f"/Next {root + i + 2} 0 R " if i + 1 < len(self.outline) else ""
            if i == 0:
                last = root + len(self.outline)
                add(f"<< /Type /Outlines /First {root + 1} 0 R /Last {last} 0 R /Count {len(self.outline)} >>")
            add(f"<< /Title {_utf16(text)} /Parent {root} 0 R {links}/Dest [{kids[page]} 0 R /XYZ 0 {y:.0f} null] >>")
        outlines = f" /Outlines {root} 0 R /PageMode /UseOutlines" if self.outline else ""
        catalog = add(f"<< /Type /Catalog /Pages {tree} 0 R /Lang (en) /ViewerPreferences << /DisplayDocTitle true >>{outlines} >>")
        info = add(f"<< /Title {_utf16(title)} /Producer (MikroTik Network Intelligence) >>")

        out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
        offsets = []
        for number, body in enumerate(objects, 1):
            offsets.append(len(out))
            out += b"%d 0 obj\n" % number + body + b"\nendobj\n"
        start = len(out)
        out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
        out += b"".join(b"%010d 00000 n \n" % offset for offset in offsets)
        out += b"trailer\n<< /Size %d /Root %d 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, catalog, info, start)
        return bytes(out)


def _utf16(text: str) -> str:
    return f"<FEFF{text.encode('utf-16-be', 'replace').hex().upper()}>"


def render_pdf(report: Report) -> bytes:
    doc = _Document()
    doc.paragraph(report.title, "B", 24, after=8, lead=1.15)
    doc.paragraph(report.conclusion, size=12.5, after=10)
    for notice in report.notices:
        _notice(doc, notice)
    _matrix(doc, report)
    for key, value in report.facts:
        lines = wrap(value, "R", 8.5, _WIDTH - 150)
        for i, line in enumerate(lines):
            doc.ensure(12)
            doc.y -= 12
            if i == 0:
                doc.put(_MARGIN, doc.y, wrap(key, "R", 8.5, 145)[0], "R", 8.5, _SOFT)
            doc.put(_MARGIN + 150, doc.y, line, "R", 8.5, _SOFT)
    doc.y -= 8
    for section in report.sections:
        _section(doc, section)
    if doc.missing:
        doc.paragraph("Some characters are not available in the PDF fonts and appear as \"?\". The HTML report shows them.", size=9, color=_SOFT)
    total = len(doc.pages)
    for number, page in enumerate(doc.pages, 1):
        text = f"Page {number} of {total}"
        x = _PAGE_W - _MARGIN - text_width(text, "R", 8)
        title = wrap(report.title, "R", 8, _WIDTH - 90)[0]
        for where, part in ((x, text), (_MARGIN, title)):
            page.append(f"BT {' '.join(map(str, _SOFT))} rg /R 8 Tf {where:.2f} 32 Td <{doc.encode(part)}> Tj ET")
    return doc.save(report.title)


def _notice(doc: _Document, text: str) -> None:
    lines = wrap(text, "R", 10, _WIDTH - 24)
    height = len(lines) * 14 + 14
    doc.ensure(height + 10)
    doc.rect(_MARGIN, doc.y - height, _WIDTH, height, stroke=_COLORS[Severity.HIGH], line=1.5)
    for i, line in enumerate(lines):
        doc.put(_MARGIN + 12, doc.y - 18 - i * 14, line)
    doc.y -= height + 10


def _matrix(doc: _Document, report: Report) -> None:
    names = {Certainty.CONFIRMED: "Confirmed errors", Certainty.POTENTIAL: "Potential risks"}
    doc.ensure(90)
    columns = {s: _MARGIN + 150 + i * 86 for i, s in enumerate(Severity)}
    doc.y -= 16
    for severity, x in columns.items():
        doc.put(x, doc.y, severity.value.capitalize(), "B", 9.5, _COLORS[severity])
    for certainty, counts in report.matrix.items():
        doc.rule(doc.y - 6)
        doc.y -= 30
        doc.put(_MARGIN, doc.y + 3, names[certainty], "B", 10.5)
        for severity, count in counts.items():
            color = _COLORS[severity] if count else _RULE
            doc.put(columns[severity], doc.y, str(count), "B" if count else "R", 19, color)
    doc.rule(doc.y - 8)
    doc.y -= 22


def _section(doc: _Document, section: Section) -> None:
    size = 20 if section.level == 1 else 15
    # A heading never stands alone at the foot of a page.
    findings = any(isinstance(b, FindingBlock) for b in section.blocks)
    need = 190 if findings else 70
    if section.blocks and isinstance(section.blocks[0], Diagram):
        need = layout(section.blocks[0]).height * _WIDTH / layout(section.blocks[0]).width + 60
    doc.ensure(size + need)
    doc.y -= 14
    doc.outline.append((section.title, len(doc.pages) - 1, doc.y))
    doc.paragraph(section.title, "B", size, _BRAND if section.level == 1 else _INK, after=5, lead=1.25)
    for block in section.blocks:
        match block:
            case Text(text):
                doc.paragraph(text, after=6)
            case Notice(text):
                _notice(doc, text)
            case Table():
                _table(doc, block)
            case FindingBlock():
                _finding(doc, block)
            case Diagram():
                _diagram(doc, block)


def _finding(doc: _Document, block: FindingBlock) -> None:
    f = block.finding
    doc.ensure(110)  # keeps the heading together with the start of the text
    doc.y -= 6
    doc.rule(doc.y)
    doc.y -= 17
    tag = f"{f.severity.value.capitalize()}, {f.certainty.value}"
    doc.put(_MARGIN, doc.y, tag, "B", 9, _COLORS[f.severity])
    doc.put(_MARGIN + text_width(tag, "B", 9) + 10, doc.y, f.rule_id, "R", 9, _SOFT)
    doc.y -= 3
    doc.paragraph(f.title, "B", 12, after=3)
    doc.paragraph(f.description)
    if f.assumptions:
        doc.paragraph("True only if:", "B", after=1)
        for item in f.assumptions:
            doc.ensure(14)
            doc.put(_MARGIN + 4, doc.y - 11, "•")
            doc.paragraph(item, indent=14, after=2)
        doc.y -= 3
    if f.recommendation:
        doc.paragraph(f"Recommended: {f.recommendation}")
    for item in block.evidence:
        doc.ensure(30)
        doc.paragraph(item.where, size=8.5, color=_SOFT, after=1)
        if item.excerpt:
            for line in wrap(item.excerpt, "M", 8, _WIDTH - 12):
                doc.ensure(12)
                doc.y -= 12
                doc.rect(_MARGIN, doc.y - 3, _WIDTH, 12, fill=_FIELD)
                doc.put(_MARGIN + 6, doc.y, line, "M", 8)
            doc.y -= 6
    if block.omitted:
        doc.paragraph(f"{block.omitted} more locations.", size=8.5, color=_SOFT)


def _table(doc: _Document, table: Table) -> None:
    size, gap = 8.5, 8.0
    scale = _WIDTH / sum(table.widths)
    starts = [_MARGIN + scale * sum(table.widths[:i]) for i in range(len(table.widths))]

    def row(cells: tuple[str, ...], font: str, color) -> None:
        wrapped = [wrap(c, font, size, w * scale - gap) for c, w in zip(cells, table.widths)]
        rest = max(map(len, wrapped))
        offset = 0
        while rest > 0:  # a very tall row continues on the next page
            if doc.y - 20 < _BOTTOM:
                doc.new_page()
            fit = min(rest, max(1, int((doc.y - _BOTTOM - 6) // 11.5)))
            if offset == 0 and fit < rest and rest * 11.5 < _PAGE_H / 2:
                doc.new_page()
                continue
            for x, lines in zip(starts, wrapped):
                for i, line in enumerate(lines[offset : offset + fit]):
                    doc.put(x, doc.y - 11 - i * 11.5, line, font, size, color)
            doc.y -= fit * 11.5 + 6
            offset, rest = offset + fit, rest - fit
        doc.rule(doc.y)

    doc.ensure(50)
    row(table.headers, "B", _SOFT)
    for cells in table.rows:
        if doc.y - 24 < _BOTTOM:
            doc.new_page()
            row(table.headers, "B", _SOFT)
        row(cells, "R", _INK)
    doc.y -= 12


def _diagram(doc: _Document, diagram: Diagram) -> None:
    drawing = layout(diagram)
    scale = min(_WIDTH / drawing.width, (_PAGE_H - _MARGIN - _BOTTOM - 80) / drawing.height)
    doc.ensure(drawing.height * scale + 30)
    top = doc.y - 6

    def at(x: float, y: float) -> tuple[float, float]:
        return _MARGIN + x * scale, top - y * scale

    for x1, y1, x2, y2 in drawing.lines:
        middle = (x1 + x2) / 2
        points = [at(x1, y1), at(middle, y1), at(middle, y2), at(x2, y2)]
        (ax, ay), *curve = points
        numbers = " ".join(f"{x:.2f} {y:.2f}" for x, y in curve)
        doc.pages[-1].append(f"{' '.join(map(str, _RULE))} RG 1 w {ax:.2f} {ay:.2f} m {numbers} c S")
    for box in drawing.boxes:
        x, y = at(box.x, box.y + box.h)
        color = _COLORS[box.severity] if box.severity else _RULE
        doc.rect(x, y, box.w * scale, box.h * scale, _BRAND if box.hub else _FIELD, None if box.hub else color, 1.5 if box.severity else 0.8)
        tx, ty = at(box.x + 10, box.y + 17)
        doc.put(tx, ty, box.label, "B" if box.hub else "R", 12.5 * scale, (1, 1, 1) if box.hub else _INK)
        if box.detail:
            tx, ty = at(box.x + 10, box.y + 32)
            doc.put(tx, ty, box.detail, "R", 11 * scale, _SOFT)
    doc.y = top - drawing.height * scale - 8
    if drawing.marked:
        doc.paragraph("Outlined boxes are part of a finding. The colour is that of the most severe one.", size=8.5, color=_SOFT)
