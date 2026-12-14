"""The audit report: content, escaping, secrets, PDF structure, output safety."""

import contextlib
import io
import re
import tempfile
import unittest
import zlib
from datetime import datetime
from html.parser import HTMLParser
from pathlib import Path

from . import EXAMPLES
from mni import parse_file, parse_text
from mni.analysis import audit, double_nat_between
from mni.cli import main
from mni.report import build_report, render_html, render_pdf
from mni.report.metrics import GLYPHS
from mni.report.pdf import text_width, wrap

WHEN = datetime(2026, 1, 2, 3, 4)
HOSTILE = (
    '/interface l2tp-client add name=vpn password=TOPSECRET connect-to=1.1.1.1\n'
    '/ip address add address=10.0.0.1/24 interface=ether1 comment="<script>alert(1)</script>"\n'
    '/ip address add address=10.0.0.1/24 interface=ether2 comment="\\"><img src=x onerror=a()>"\n'
    '/interface wireguard add name=wg private-key="TOPSECRET2="\n'
    '/system identity set name="</title><script>x</script> \\C4\\8Da\\C4\\8Di\\C4\\87 \\D0\\96"\n'
)


def report(*names):
    results = [audit(parse_file(EXAMPLES / f"{n}.rsc")) for n in names]
    return build_report(results, double_nat_between(results) if len(results) > 1 else [], WHEN)


def pdf_text(data: bytes) -> str:
    """Decode the text operators, line by line."""
    chars = [g[0] for g in GLYPHS]
    out = []
    for raw in re.findall(rb"stream\n(.*?)\nendstream", data, re.S):
        for code in re.findall(rb"<([0-9A-F]*)> Tj", zlib.decompress(raw)):
            out.append("".join(chars[b - 32] for b in bytes.fromhex(code.decode())))
    return "\n".join(out)


class Tags(HTMLParser):
    def __init__(self, text):
        super().__init__()
        self.open, self.seen, self.data = [], set(), []
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        self.seen.add(tag)
        if tag not in ("meta", "rect", "path"):
            self.open.append(tag)

    def handle_startendtag(self, tag, attrs):
        self.seen.add(tag)

    def handle_endtag(self, tag):
        assert self.open.pop() == tag, tag

    def handle_data(self, data):
        self.data.append(data)


class Content(unittest.TestCase):
    def test_both_formats_hold_every_finding(self):
        result = audit(parse_file(EXAMPLES / "branch_problems.rsc"))
        document = report("branch_problems")
        page = "".join(Tags(render_html(document)).data)
        text = re.sub(r"\s+", " ", pdf_text(render_pdf(document)))
        for finding in result.findings:
            for body in (page, text):
                self.assertIn(finding.title, body)
                for assumption in finding.assumptions:
                    self.assertIn(assumption, body)

    def test_certainty_is_separated(self):
        page = render_html(report("branch_problems"))
        confirmed, potential = page.split("<h2>Potential risks</h2>")
        self.assertNotIn(", potential</span>", confirmed)
        self.assertNotIn(", confirmed</span>", potential)
        self.assertEqual((confirmed.count("<article>"), potential.count("<article>")), (11, 5))

    def test_clean_report_does_not_promise_security(self):
        document = report("office_clean")
        self.assertIn("does not prove", document.conclusion)
        self.assertIn("None found.", render_html(document))

    def test_damaged_export_carries_a_notice(self):
        document = report("malformed")
        self.assertEqual(len(document.notices), 1)
        self.assertIn('class="notice"', render_html(document))
        self.assertIn("could not be read", pdf_text(render_pdf(document)))

    def test_several_routers(self):
        page = render_html(report("double_nat_inner", "double_nat_outer"))
        self.assertIn("Between the routers", page)
        self.assertIn("NAT-006", page)
        self.assertIn("add action=masquerade chain=srcnat", page.split("Between the routers")[1])
        self.assertNotIn(str(EXAMPLES), page)  # no local paths


class Safety(unittest.TestCase):
    def setUp(self):
        self.document = build_report([audit(parse_text(HOSTILE))], created=WHEN)

    def test_html_is_inert_and_balanced(self):
        for document in (self.document, report("branch_problems"), report("malformed")):
            tags = Tags(render_html(document))
            self.assertEqual(tags.open, [])
            self.assertFalse(tags.seen & {"script", "img", "link", "iframe", "a"})
            self.assertNotRegex(render_html(document), r"(src|href)=['\"]?http|url\(")

    def test_secrets_and_identifiers(self):
        page, text = render_html(self.document), pdf_text(render_pdf(self.document))
        self.assertNotIn("TOPSECRET", page + text)
        for name in ("office_clean", "edge_bgp", "branch_problems"):
            config = parse_file(EXAMPLES / f"{name}.rsc")
            for secret in (config.metadata.serial_number, config.metadata.software_id):
                if secret:
                    self.assertNotIn(secret, render_html(report(name)))

    def test_excerpts_mask_secrets(self):
        config = parse_text(HOSTILE)
        self.assertTrue(config.excerpts)
        self.assertNotIn("TOPSECRET", " ".join(config.excerpts.values()))


class Pdf(unittest.TestCase):
    def test_structure(self):
        for name in ("branch_problems", "office_clean", "edge_bgp", "malformed"):
            data = render_pdf(report(name))
            self.assertTrue(data.startswith(b"%PDF-1.7") and data.endswith(b"%%EOF\n"))
            start = int(data.rsplit(b"startxref\n", 1)[1].split()[0])
            self.assertTrue(data[start:].startswith(b"xref"))
            for number, offset in enumerate(re.findall(rb"(\d{10}) 00000 n", data[start:]), 1):
                self.assertTrue(data[int(offset) :].startswith(b"%d 0 obj" % number))

    def test_same_input_gives_same_file(self):
        self.assertEqual(render_pdf(report("edge_bgp")), render_pdf(report("edge_bgp")))

    def test_letters(self):
        document = build_report([audit(parse_text(HOSTILE))], created=WHEN)
        text = pdf_text(render_pdf(document))
        self.assertIn("čačić", text)
        self.assertIn("Some characters are not available", text)
        self.assertIn("Ж", render_html(document))

    def test_text_stays_on_the_page(self):
        long = "x" * 900
        text = "".join(f'/ip address add address=10.0.{i}.1/24 interface={long}{i}\n' for i in range(30))
        data = render_pdf(build_report([audit(parse_text(text))], created=WHEN))
        for raw in re.findall(rb"stream\n(.*?)\nendstream", data, re.S):
            for x, y in re.findall(rb"([-\d.]+) ([-\d.]+) Td", zlib.decompress(raw)):
                self.assertTrue(0 < float(x) < 595 and 25 < float(y) < 842, (x, y))

    def test_wrap(self):
        for font in "RBM":
            lines = wrap("one two " + "w" * 200 + " end", font, 10, 100)
            self.assertTrue(all(text_width(line, font, 10) <= 100 for line in lines))
            self.assertEqual("".join(lines).replace(" ", ""), "onetwo" + "w" * 200 + "end")


class Command(unittest.TestCase):
    def run_cli(self, *args):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            try:
                return main([str(a) for a in args])
            except SystemExit as stop:
                return stop.code

    def test_writes_files(self):
        with tempfile.TemporaryDirectory() as folder:
            page, document = Path(folder, "r.html"), Path(folder, "r.pdf")
            self.assertEqual(self.run_cli("report", EXAMPLES / "edge_bgp.rsc", "--html", page, "--pdf", document), 0)
            self.assertIn("edge", page.read_text("utf-8"))
            self.assertTrue(document.read_bytes().startswith(b"%PDF"))
            self.assertEqual(self.run_cli("report", EXAMPLES / "edge_bgp.rsc", "--html", Path(folder, "no", "r.html")), 2)

    def test_never_overwrites_an_export(self):
        with tempfile.TemporaryDirectory() as folder:
            for name in ("a.rsc", "a.html"):
                export = Path(folder, name)
                export.write_text("/ip address\n")
                self.assertEqual(self.run_cli("report", export, "--html", export), 2)
                self.assertEqual(export.read_text(), "/ip address\n")

    def test_needs_an_output(self):
        self.assertEqual(self.run_cli("report", EXAMPLES / "edge_bgp.rsc"), 2)
