"""Audit report. One content model, rendered as HTML and as PDF."""

from .content import Report, build_report
from .html import render_html
from .pdf import render_pdf

__all__ = ["Report", "build_report", "render_html", "render_pdf"]
