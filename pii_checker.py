"""
PII Checker
===========
Scans files for Personal Identifiable Information (PII), reports every hit
with its page/slide/sheet and line number, saves annotated screenshots,
and writes summary reports in plain-text and/or JSON format.

Usage
-----
  python pii_checker.py [OPTIONS]

Options
-------
  --input-dir DIR        Folder with files to scan (default: Samples/)
  --output-dir DIR       Output folder for reports & screenshots (default: output/)
  --types TYPE[,TYPE]    Comma-separated PII types to detect (default: all)
  --format FMT           Output format: txt, json, both (default: both)
  --recursive            Scan input directory recursively
  --allowlist FILE       File with values to ignore (one per line)
  --no-screenshots       Skip screenshot generation (faster)
  --workers N            Parallel file processing workers (default: 1)
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import email as email_mod
import json
import logging
import re
import sys
import time
import traceback
from dataclasses import dataclass, field
from datetime import datetime
from email import policy as email_policy
from pathlib import Path
from typing import Callable, Optional

# ── Module-level logger (configured in main via setup_logging) ────────────────

LOG: logging.Logger = logging.getLogger("pii_checker")
LOG_PATH: Optional[Path] = None

# ── Logging setup ─────────────────────────────────────────────────────────────

def setup_logging(log_dir: Path) -> Path:
    """Configure the module-level LOG and create a timestamped log file."""
    global LOG_PATH
    log_dir.mkdir(exist_ok=True)
    timestamp = datetime.now().strftime("%Y-%m-%d_%H%M%S")
    log_path  = log_dir / f"run_{timestamp}.log"

    LOG.setLevel(logging.DEBUG)
    LOG.handlers.clear()

    fh = logging.FileHandler(log_path, encoding="utf-8")
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(logging.Formatter(
        "%(asctime)s  %(levelname)-8s  %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    ))

    ch = logging.StreamHandler(sys.stdout)
    ch.setLevel(logging.WARNING)
    ch.setFormatter(logging.Formatter("  [%(levelname)s] %(message)s"))

    LOG.addHandler(fh)
    LOG.addHandler(ch)
    LOG_PATH = log_path
    LOG.info("Log file: %s", log_path)
    return log_path

# ── Dependency check ──────────────────────────────────────────────────────────

REQUIRED_PACKAGES = {
    "fitz":           ("pymupdf",        "PDF support"),
    "pptx":           ("python-pptx",    "PowerPoint support"),
    "PIL":            ("pillow",          "image rendering"),
    "openpyxl":       ("openpyxl",        "Excel support"),
    "striprtf":       ("striprtf",        "RTF support"),
    "bs4":            ("beautifulsoup4",  "HTML/XML support"),
    "lxml":           ("lxml",            "HTML/XML parsing"),
    "extract_msg":    ("extract-msg",     "Outlook .msg support"),
    "odf":            ("odfpy",           "OpenDocument support"),
}

OPTIONAL_PACKAGES = {
    "docx": ("python-docx", "Word .docx support"),
}


def check_dependencies() -> bool:
    """
    Verify all required packages are importable.
    Prints a grouped install command if anything is missing.
    Returns True if all required packages are present.
    """
    missing_required: list[tuple[str, str]] = []
    missing_optional: list[tuple[str, str]] = []

    for module, (pkg, desc) in REQUIRED_PACKAGES.items():
        try:
            __import__(module)
            LOG.debug("Dependency OK: %s (%s)", module, pkg)
        except ImportError:
            missing_required.append((pkg, desc))
            LOG.warning("Missing required package: %s (%s)", pkg, desc)

    for module, (pkg, desc) in OPTIONAL_PACKAGES.items():
        try:
            __import__(module)
            LOG.debug("Optional dependency OK: %s (%s)", module, pkg)
        except ImportError:
            missing_optional.append((pkg, desc))
            LOG.info("Missing optional package: %s (%s)", pkg, desc)

    if missing_optional:
        pkgs = " ".join(p for p, _ in missing_optional)
        descs = ", ".join(d for _, d in missing_optional)
        print(f"\n  [INFO] Optional packages not installed ({descs}).")
        print(f"         To enable: pip install {pkgs}\n")

    if missing_required:
        pkgs = " ".join(p for p, _ in missing_required)
        print("\n  [ERROR] The following required packages are missing:\n")
        for pkg, desc in missing_required:
            print(f"    - {pkg:<20} ({desc})")
        print(f"\n  Install them with:\n    pip install {pkgs}\n")
        LOG.error("Startup aborted — missing required packages: %s",
                  [p for p, _ in missing_required])
        return False

    LOG.info("All required dependencies present.")
    return True


# ── Luhn algorithm for credit-card validation ─────────────────────────────────

def _luhn_check(number: str) -> bool:
    """Return True if the digit string passes the Luhn checksum."""
    digits = [int(d) for d in number if d.isdigit()]
    if len(digits) < 12:
        return False
    checksum = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


# ── PII value masking for safe logging ────────────────────────────────────────

def _mask_value(pii_type: str, value: str) -> str:
    """Partially mask a PII value so log files don't contain raw sensitive data."""
    if len(value) <= 4:
        return "****"
    if pii_type == "Email Address":
        parts = value.split("@", 1)
        if len(parts) == 2:
            return f"{parts[0][0]}***@{parts[1]}"
    if pii_type in ("Credit Card", "SSN", "Phone Number"):
        digits_only = re.sub(r"\D", "", value)
        if len(digits_only) >= 4:
            return f"****{digits_only[-4:]}"
    if pii_type == "IP Address":
        octets = value.split(".")
        if len(octets) == 4:
            return f"{octets[0]}.***.***.{octets[3]}"
    # Generic: keep first 2 and last 2
    return f"{value[:2]}{'*' * max(len(value) - 4, 1)}{value[-2:]}"


# ── IP-address exclusion (non-PII ranges) ────────────────────────────────────

def _is_excluded_ip(ip: str) -> bool:
    """Return True if the IP is a well-known non-PII address."""
    octets = ip.split(".")
    if len(octets) != 4:
        return False
    try:
        nums = [int(o) for o in octets]
    except ValueError:
        return False
    first = nums[0]
    if first == 0:          return True   # "this network"
    if first == 127:        return True   # loopback
    if 224 <= first <= 239: return True   # multicast
    if first >= 240:        return True   # reserved / broadcast
    return False


# ── Allowlist loading ─────────────────────────────────────────────────────────

DEFAULT_ALLOWLIST: frozenset[str] = frozenset({
    "0.0.0.0", "127.0.0.1", "255.255.255.0", "255.255.255.255",
})

ALLOWLIST: set[str] = set()   # populated in main()


def load_allowlist(path: Optional[Path]) -> set[str]:
    """Load an allowlist file (one value per line, # comments)."""
    values: set[str] = set(DEFAULT_ALLOWLIST)
    if path is None:
        return values
    try:
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if line and not line.startswith("#"):
                values.add(line)
        LOG.info("Loaded %d allowlist entries from %s", len(values), path)
    except Exception as exc:
        LOG.warning("Cannot read allowlist %s: %s", path, exc)
    return values


# ── PII regex patterns ────────────────────────────────────────────────────────

PII_PATTERNS: dict[str, re.Pattern] = {
    "Email Address": re.compile(
        r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"
    ),
    "Phone Number": re.compile(
        r"\b(?:\+?1[\s\-.]?)?(?:\(?\d{3}\)?[\s\-.]?)\d{3}[\s\-.]?\d{4}\b"
    ),
    "SSN": re.compile(
        r"\b(?!000|666|9\d{2})\d{3}[\s\-](?!00)\d{2}[\s\-](?!0000)\d{4}\b"
    ),
    "Credit Card": re.compile(
        r"\b(?:4\d{3}|5[1-5]\d{2}|6011|3[47]\d{2})"
        r"[\s\-]?\d{4}[\s\-]?\d{4}[\s\-]?\d{4,7}\b"
    ),
    "IP Address": re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}"
        r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
    ),
    "Date of Birth": re.compile(
        r"\b(?:DOB|Date of Birth|Born)[:\s]+\d{1,2}[/\-]\d{1,2}[/\-]\d{2,4}\b",
        re.IGNORECASE,
    ),
    "Passport Number": re.compile(
        r"\b(?:passport|pp|travel\s+doc(?:ument)?)[:\s#]*[A-Z]{1,2}\d{6,9}\b",
        re.IGNORECASE,
    ),
    "Driver License": re.compile(
        r"\b(?:DL|Driver(?:'s)? Lic(?:ense)?)[:\s#]*[A-Z0-9]{5,15}\b",
        re.IGNORECASE,
    ),
    "Street Address": re.compile(
        r"\b\d{1,5}\s+(?:[A-Za-z]+\s){1,4}"
        r"(?:St(?:reet)?|Ave(?:nue)?|Blvd|Dr(?:ive)?|Rd|Road|Ln|Lane|"
        r"Ct|Court|Way|Pl(?:ace)?)\b",
        re.IGNORECASE,
    ),
    "ZIP Code": re.compile(r"\b\d{5}(?:-\d{4})?\b"),
    "National ID / NI Number": re.compile(
        r"\b[A-CEGHJ-PR-TW-Z]{2}\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D]\b"
    ),
}

# Highlight colours for PDF page screenshots
HIGHLIGHT_COLOUR = (255, 50, 50, 80)
BORDER_COLOUR    = (200, 0, 0)

# ── Data structures ────────────────────────────────────────────────────────────

@dataclass
class PIIMatch:
    pii_type:   str
    value:      str
    page:       int             # 1-based (page / slide / sheet)
    line:       int             # 1-based within the page
    char_start: int
    char_end:   int
    bbox:       Optional[tuple] = None   # PDF only: (x0, y0, x1, y1)
    context:    Optional[str]   = None   # surrounding text snippet


@dataclass
class FileReport:
    path:        Path
    matches:     list[PIIMatch] = field(default_factory=list)
    screenshots: list[Path]     = field(default_factory=list)
    error:       Optional[str]  = None
    duration_s:  float          = 0.0


# ── Post-processing filter ────────────────────────────────────────────────────

def _post_filter_matches(report: FileReport) -> FileReport:
    """Apply Luhn check, IP exclusion, and allowlist filtering after scanning."""
    filtered = []
    for m in report.matches:
        if m.value in ALLOWLIST:
            LOG.debug("  SKIP (allowlist) %s: %s",
                      m.pii_type, _mask_value(m.pii_type, m.value))
            continue
        if m.pii_type == "Credit Card" and not _luhn_check(m.value):
            LOG.debug("  SKIP (Luhn fail) Credit Card: %s",
                      _mask_value("Credit Card", m.value))
            continue
        if m.pii_type == "IP Address" and _is_excluded_ip(m.value):
            LOG.debug("  SKIP (excluded IP) %s", m.value)
            continue
        filtered.append(m)
    report.matches = filtered
    return report


# ── Context-line helper ──────────────────────────────────────────────────────

def _build_context(lines: list[str], line_idx_1based: int,
                   window: int = 1) -> str:
    """Return a snippet with ±window surrounding lines for a match."""
    idx   = line_idx_1based - 1   # 0-based
    start = max(0, idx - window)
    end   = min(len(lines), idx + window + 1)
    parts = []
    for i in range(start, end):
        prefix = ">>>" if i == idx else "   "
        parts.append(f"{prefix} {i+1:4d}  {lines[i]}")
    return "\n".join(parts)


# ── Dedup summary helper ─────────────────────────────────────────────────────

def _dedup_summary(matches: list[PIIMatch]) -> dict[str, dict[str, int]]:
    """Build {pii_type: {value: count}} for deduplicated reporting."""
    summary: dict[str, dict[str, int]] = {}
    for m in matches:
        summary.setdefault(m.pii_type, {})
        summary[m.pii_type][m.value] = summary[m.pii_type].get(m.value, 0) + 1
    return summary


# ── Shared image renderers ────────────────────────────────────────────────────

def _render_text_image(lines: list[str], matched_lines: set[int],
                       img_path: Path) -> None:
    """Render plain-text lines to a PNG, colouring matched lines red."""
    from PIL import Image, ImageDraw
    W      = 1000
    line_h = 20
    H      = max(400, len(lines) * line_h + 60)
    img    = Image.new("RGB", (W, H), (255, 255, 255))
    draw   = ImageDraw.Draw(img)
    for i, line in enumerate(lines, start=1):
        y      = 40 + (i - 1) * line_h
        colour = (200, 0, 0) if i in matched_lines else (30, 30, 30)
        draw.text((10, y), f"{i:4d}  {line[:130]}", fill=colour)
    img.save(img_path)
    LOG.debug("Screenshot saved: %s", img_path)


def _render_sheet_image(rows: list[list[str]], sheet_name: str,
                        matched_rows: set[int], output_path: Path) -> None:
    """Render spreadsheet rows to a PNG, highlighting PII rows."""
    from PIL import Image, ImageDraw
    col_w       = 28
    row_h       = 18
    padding_top = 40
    max_cols    = min(max((len(r) for r in rows), default=1), 12)
    img_w       = max(1000, max_cols * col_w * 7)
    img_h       = padding_top + len(rows) * row_h + 20
    img  = Image.new("RGB", (img_w, img_h), (255, 255, 255))
    draw = ImageDraw.Draw(img)
    draw.text((10, 10), f"Sheet: {sheet_name}", fill=(60, 60, 60))
    for row_idx, row in enumerate(rows, start=1):
        y      = padding_top + (row_idx - 1) * row_h
        is_hit = row_idx in matched_rows
        if is_hit:
            draw.rectangle([0, y, img_w, y + row_h], fill=(255, 220, 220))
        colour = (200, 0, 0) if is_hit else (30, 30, 30)
        cell_x = 10
        for cell in row[:max_cols]:
            draw.text((cell_x, y + 2), str(cell)[:col_w], fill=colour)
            cell_x += col_w * 7
    img.save(output_path)
    LOG.debug("Screenshot saved: %s", output_path)


def _process_plain_text(path: Path, screenshots_dir: Optional[Path],
                        text: str) -> FileReport:
    """Shared logic for any format that reduces to a single block of text."""
    report = FileReport(path=path)
    lines  = text.splitlines()
    LOG.debug("%s: %d lines to scan", path.name, len(lines))
    for line_idx, line in enumerate(lines, start=1):
        for pii_type, pattern in PII_PATTERNS.items():
            for m in pattern.finditer(line):
                report.matches.append(PIIMatch(
                    pii_type=pii_type, value=m.group(),
                    page=1, line=line_idx,
                    char_start=m.start(), char_end=m.end(),
                    context=_build_context(lines, line_idx),
                ))
                LOG.debug("  HIT  %-22s line %4d  %s",
                          pii_type, line_idx,
                          _mask_value(pii_type, m.group()))
    if report.matches and screenshots_dir:
        matched_lines = {m.line for m in report.matches}
        img_path = screenshots_dir / f"{path.stem}_annotated.png"
        _render_text_image(lines, matched_lines, img_path)
        report.screenshots.append(img_path)
    return report


# ── PDF ───────────────────────────────────────────────────────────────────────

def process_pdf(path: Path, screenshots_dir: Optional[Path]) -> FileReport:
    import fitz
    report = FileReport(path=path)
    LOG.debug("Opening PDF: %s", path.name)
    try:
        doc = fitz.open(str(path))
    except Exception as exc:
        report.error = f"Cannot open PDF: {exc}"
        LOG.error("%s: %s", path.name, report.error)
        return report

    for page_num, page in enumerate(doc, start=1):
        page_matches: list[PIIMatch] = []
        blocks = page.get_text("dict", flags=fitz.TEXT_PRESERVE_WHITESPACE)["blocks"]
        global_line = 1
        for block in blocks:
            if block.get("type") != 0:
                continue
            for line in block.get("lines", []):
                line_text = "".join(s["text"] for s in line.get("spans", []))
                line_bbox = line.get("bbox")
                for pii_type, pattern in PII_PATTERNS.items():
                    for m in pattern.finditer(line_text):
                        if line_bbox and len(line_text) > 0:
                            r0 = m.start() / len(line_text)
                            r1 = m.end()   / len(line_text)
                            x0, y0, x1, y1 = line_bbox
                            w = x1 - x0
                            match_bbox = (x0 + r0*w, y0, x0 + r1*w, y1)
                        else:
                            match_bbox = line_bbox
                        page_matches.append(PIIMatch(
                            pii_type=pii_type, value=m.group(),
                            page=page_num, line=global_line,
                            char_start=m.start(), char_end=m.end(),
                            bbox=match_bbox,
                        ))
                        LOG.debug("  PDF p%-3d line %4d  %-22s  %s",
                                  page_num, global_line, pii_type,
                                  _mask_value(pii_type, m.group()))
                global_line += 1

        report.matches.extend(page_matches)
        if page_matches and screenshots_dir:
            from PIL import Image, ImageDraw
            mat = fitz.Matrix(2, 2)
            pix = page.get_pixmap(matrix=mat, alpha=False)
            img  = Image.frombytes("RGB", [pix.width, pix.height], pix.samples)
            draw = ImageDraw.Draw(img, "RGBA")
            for pm in page_matches:
                if pm.bbox:
                    x0, y0, x1, y1 = [c * 2 for c in pm.bbox]
                    draw.rectangle([x0, y0, x1, y1],
                                   fill=HIGHLIGHT_COLOUR, outline=BORDER_COLOUR, width=2)
            img_path = screenshots_dir / f"{path.stem}_page{page_num:03d}.png"
            img.save(img_path)
            report.screenshots.append(img_path)
            LOG.debug("Screenshot saved: %s", img_path)

    doc.close()
    return report


# ── PPTX ─────────────────────────────────────────────────────────────────────

def _pptx_slide_to_image(pptx_path: Path, slide_index: int,
                         output_path: Path) -> bool:
    try:
        import win32com.client, pythoncom
        pythoncom.CoInitialize()
        ppt  = win32com.client.Dispatch("PowerPoint.Application")
        ppt.Visible = True
        prs  = ppt.Presentations.Open(str(pptx_path.resolve()),
                                       ReadOnly=True, WithWindow=False)
        prs.Slides(slide_index + 1).Export(str(output_path.resolve()), "PNG")
        prs.Close()
        ppt.Quit()
        pythoncom.CoUninitialize()
        LOG.debug("PPTX COM export OK: slide %d -> %s", slide_index+1, output_path)
        return True
    except Exception as exc:
        LOG.debug("PPTX COM export failed (slide %d): %s", slide_index+1, exc)
        return False


def process_pptx(path: Path, screenshots_dir: Optional[Path]) -> FileReport:
    from pptx import Presentation
    report = FileReport(path=path)
    LOG.debug("Opening PPTX: %s", path.name)
    try:
        prs = Presentation(str(path))
    except Exception as exc:
        report.error = f"Cannot open PPTX: {exc}"
        LOG.error("%s: %s", path.name, report.error)
        return report

    for slide_idx, slide in enumerate(prs.slides):
        slide_num     = slide_idx + 1
        slide_matches: list[PIIMatch] = []
        text_lines: list[str] = []
        for shape in slide.shapes:
            if not shape.has_text_frame:
                continue
            for para in shape.text_frame.paragraphs:
                text_lines.append(para.text)

        for line_idx, line_text in enumerate(text_lines, start=1):
            for pii_type, pattern in PII_PATTERNS.items():
                for m in pattern.finditer(line_text):
                    slide_matches.append(PIIMatch(
                        pii_type=pii_type, value=m.group(),
                        page=slide_num, line=line_idx,
                        char_start=m.start(), char_end=m.end(),
                        context=_build_context(text_lines, line_idx),
                    ))
                    LOG.debug("  PPTX slide%-3d line %4d  %-22s  %s",
                              slide_num, line_idx, pii_type,
                              _mask_value(pii_type, m.group()))

        report.matches.extend(slide_matches)
        if slide_matches and screenshots_dir:
            from PIL import Image, ImageDraw
            img_path = screenshots_dir / f"{path.stem}_slide{slide_num:03d}.png"
            if not _pptx_slide_to_image(path, slide_idx, img_path):
                # Fallback text image
                W, H = 1280, 720
                img  = Image.new("RGB", (W, H), (30, 30, 30))
                draw = ImageDraw.Draw(img)
                draw.text((20, 20), f"{path.name}  -  Slide {slide_num}",
                          fill=(220, 220, 220))
                y = 60
                for pm in slide_matches:
                    draw.text((20, y),
                              f"[Line {pm.line}] {pm.pii_type}: {pm.value!r}",
                              fill=(255, 100, 100))
                    y += 30
                img.save(img_path)
                LOG.debug("PPTX fallback image saved: %s", img_path)
            report.screenshots.append(img_path)

    return report


# ── DOCX ─────────────────────────────────────────────────────────────────────

def process_docx(path: Path, screenshots_dir: Optional[Path]) -> FileReport:
    try:
        from docx import Document
    except ImportError:
        r = FileReport(path=path)
        r.error = "python-docx not installed  ->  pip install python-docx"
        LOG.warning("%s: %s", path.name, r.error)
        return r

    LOG.debug("Opening DOCX: %s", path.name)
    try:
        doc = Document(str(path))
    except Exception as exc:
        r = FileReport(path=path)
        r.error = f"Cannot open DOCX: {exc}"
        LOG.error("%s: %s", path.name, r.error)
        return r

    report    = FileReport(path=path)
    all_lines = [p.text for p in doc.paragraphs]
    for line_idx, para in enumerate(doc.paragraphs, start=1):
        for pii_type, pattern in PII_PATTERNS.items():
            for m in pattern.finditer(para.text):
                report.matches.append(PIIMatch(
                    pii_type=pii_type, value=m.group(),
                    page=1, line=line_idx,
                    char_start=m.start(), char_end=m.end(),
                    context=_build_context(all_lines, line_idx),
                ))
                LOG.debug("  DOCX line %4d  %-22s  %s",
                          line_idx, pii_type,
                          _mask_value(pii_type, m.group()))

    if report.matches and screenshots_dir:
        matched_lines = {m.line for m in report.matches}
        img_path      = screenshots_dir / f"{path.stem}_annotated.png"
        _render_text_image(all_lines, matched_lines, img_path)
        report.screenshots.append(img_path)

    return report


# ── Excel ─────────────────────────────────────────────────────────────────────

def process_xlsx(path: Path, screenshots_dir: Optional[Path]) -> FileReport:
    import openpyxl
    report = FileReport(path=path)
    LOG.debug("Opening XLSX: %s", path.name)
    try:
        wb = openpyxl.load_workbook(str(path), data_only=True)
    except Exception as exc:
        report.error = f"Cannot open XLSX: {exc}"
        LOG.error("%s: %s", path.name, report.error)
        return report

    for sheet_idx, sheet_name in enumerate(wb.sheetnames, start=1):
        ws        = wb[sheet_name]
        rows_data: list[list[str]] = []
        for row_idx, row in enumerate(ws.iter_rows(), start=1):
            cells = [str(c.value) if c.value is not None else "" for c in row]
            rows_data.append(cells)
            line_text = "  ".join(cells)
            for pii_type, pattern in PII_PATTERNS.items():
                for m in pattern.finditer(line_text):
                    report.matches.append(PIIMatch(
                        pii_type=pii_type, value=m.group(),
                        page=sheet_idx, line=row_idx,
                        char_start=m.start(), char_end=m.end(),
                    ))
                    LOG.debug("  XLSX sheet%d row %4d  %-22s  %s",
                              sheet_idx, row_idx, pii_type,
                              _mask_value(pii_type, m.group()))

        # Add context (header + matched row) after all rows are collected
        for m in report.matches:
            if m.page == sheet_idx and m.context is None:
                header   = "  ".join(rows_data[0]) if rows_data else ""
                row_text = "  ".join(rows_data[m.line - 1]) if m.line <= len(rows_data) else ""
                m.context = f"   [Header] {header}\n>>> [Row {m.line}] {row_text}"

        sheet_matches = [m for m in report.matches if m.page == sheet_idx]
        if sheet_matches and screenshots_dir:
            matched_rows = {m.line for m in sheet_matches}
            # Sanitise sheet name for use in filename
            safe_name = re.sub(r'[\\/*?:"<>|]', "_", sheet_name)
            img_path  = screenshots_dir / f"{path.stem}_sheet{sheet_idx:02d}_{safe_name}.png"
            _render_sheet_image(rows_data, sheet_name, matched_rows, img_path)
            report.screenshots.append(img_path)

    wb.close()
    return report


# ── CSV ───────────────────────────────────────────────────────────────────────

def process_csv(path: Path, screenshots_dir: Optional[Path]) -> FileReport:
    report    = FileReport(path=path)
    rows_data: list[list[str]] = []
    LOG.debug("Opening CSV: %s", path.name)
    try:
        with path.open(encoding="utf-8", errors="replace", newline="") as f:
            for row_idx, row in enumerate(csv.reader(f), start=1):
                rows_data.append(row)
                line_text = "  ".join(row)
                for pii_type, pattern in PII_PATTERNS.items():
                    for m in pattern.finditer(line_text):
                        report.matches.append(PIIMatch(
                            pii_type=pii_type, value=m.group(),
                            page=1, line=row_idx,
                            char_start=m.start(), char_end=m.end(),
                        ))
                        LOG.debug("  CSV  row  %4d  %-22s  %s",
                                  row_idx, pii_type,
                                  _mask_value(pii_type, m.group()))
    except Exception as exc:
        report.error = f"Cannot read CSV: {exc}"
        LOG.error("%s: %s", path.name, report.error)
        return report

    # Add context (header + matched row)
    for m in report.matches:
        if m.context is None:
            header   = "  ".join(rows_data[0]) if rows_data else ""
            row_text = "  ".join(rows_data[m.line - 1]) if m.line <= len(rows_data) else ""
            m.context = f"   [Header] {header}\n>>> [Row {m.line}] {row_text}"

    if report.matches and screenshots_dir:
        matched_rows = {m.line for m in report.matches}
        img_path     = screenshots_dir / f"{path.stem}_annotated.png"
        _render_sheet_image(rows_data, path.name, matched_rows, img_path)
        report.screenshots.append(img_path)

    return report


# ── TSV ───────────────────────────────────────────────────────────────────────

def process_tsv(path: Path, screenshots_dir: Optional[Path]) -> FileReport:
    report    = FileReport(path=path)
    rows_data: list[list[str]] = []
    LOG.debug("Opening TSV: %s", path.name)
    try:
        with path.open(encoding="utf-8", errors="replace", newline="") as f:
            for row_idx, row in enumerate(csv.reader(f, delimiter="\t"), start=1):
                rows_data.append(row)
                line_text = "  ".join(row)
                for pii_type, pattern in PII_PATTERNS.items():
                    for m in pattern.finditer(line_text):
                        report.matches.append(PIIMatch(
                            pii_type=pii_type, value=m.group(),
                            page=1, line=row_idx,
                            char_start=m.start(), char_end=m.end(),
                        ))
    except Exception as exc:
        report.error = f"Cannot read TSV: {exc}"
        LOG.error("%s: %s", path.name, report.error)
        return report

    # Add context (header + matched row)
    for m in report.matches:
        if m.context is None:
            header   = "  ".join(rows_data[0]) if rows_data else ""
            row_text = "  ".join(rows_data[m.line - 1]) if m.line <= len(rows_data) else ""
            m.context = f"   [Header] {header}\n>>> [Row {m.line}] {row_text}"

    if report.matches and screenshots_dir:
        matched_rows = {m.line for m in report.matches}
        img_path     = screenshots_dir / f"{path.stem}_annotated.png"
        _render_sheet_image(rows_data, path.name, matched_rows, img_path)
        report.screenshots.append(img_path)

    return report


# ── RTF ───────────────────────────────────────────────────────────────────────

def process_rtf(path: Path, screenshots_dir: Optional[Path]) -> FileReport:
    from striprtf.striprtf import rtf_to_text
    LOG.debug("Opening RTF: %s", path.name)
    try:
        raw  = path.read_text(encoding="utf-8", errors="replace")
        text = rtf_to_text(raw)
    except Exception as exc:
        r = FileReport(path=path)
        r.error = f"Cannot read RTF: {exc}"
        LOG.error("%s: %s", path.name, r.error)
        return r
    return _process_plain_text(path, screenshots_dir, text)


# ── HTML ──────────────────────────────────────────────────────────────────────

def process_html(path: Path, screenshots_dir: Optional[Path]) -> FileReport:
    from bs4 import BeautifulSoup
    LOG.debug("Opening HTML: %s", path.name)
    try:
        raw  = path.read_text(encoding="utf-8", errors="replace")
        text = BeautifulSoup(raw, "lxml").get_text(separator="\n")
    except Exception as exc:
        r = FileReport(path=path)
        r.error = f"Cannot parse HTML: {exc}"
        LOG.error("%s: %s", path.name, r.error)
        return r
    return _process_plain_text(path, screenshots_dir, text)


# ── EML ───────────────────────────────────────────────────────────────────────

def process_eml(path: Path, screenshots_dir: Optional[Path]) -> FileReport:
    LOG.debug("Opening EML: %s", path.name)
    try:
        raw = path.read_bytes()
        msg = email_mod.message_from_bytes(raw, policy=email_policy.default)
        parts: list[str] = []
        for header in ("From", "To", "Cc", "Bcc", "Subject", "Reply-To"):
            val = msg.get(header, "")
            if val:
                parts.append(f"{header}: {val}")
        for part in msg.walk():
            ct = part.get_content_type()
            if ct in ("text/plain", "text/html"):
                payload = part.get_content()
                if ct == "text/html":
                    from bs4 import BeautifulSoup
                    payload = BeautifulSoup(payload, "lxml").get_text(separator="\n")
                parts.append(payload)
        text = "\n".join(parts)
    except Exception as exc:
        r = FileReport(path=path)
        r.error = f"Cannot parse EML: {exc}"
        LOG.error("%s: %s", path.name, r.error)
        return r
    return _process_plain_text(path, screenshots_dir, text)


# ── MSG ───────────────────────────────────────────────────────────────────────

def process_msg(path: Path, screenshots_dir: Optional[Path]) -> FileReport:
    import extract_msg
    LOG.debug("Opening MSG: %s", path.name)
    try:
        msg    = extract_msg.openMsg(str(path))
        parts: list[str] = []
        for attr in ("sender", "to", "cc", "bcc", "subject"):
            val = getattr(msg, attr, None)
            if val:
                parts.append(f"{attr.capitalize()}: {val}")
        if msg.body:
            parts.append(msg.body)
        msg.close()
        text = "\n".join(p for p in parts if p)
    except Exception as exc:
        r = FileReport(path=path)
        r.error = f"Cannot parse MSG: {exc}"
        LOG.error("%s: %s", path.name, r.error)
        return r
    return _process_plain_text(path, screenshots_dir, text)


# ── OpenDocument ──────────────────────────────────────────────────────────────

def _odf_collect_text(node) -> str:
    chunks = []
    if hasattr(node, "data"):
        chunks.append(node.data)
    for child in node.childNodes:
        chunks.append(_odf_collect_text(child))
    return "".join(chunks)


def process_odf(path: Path, screenshots_dir: Optional[Path]) -> FileReport:
    from odf.opendocument import load as odf_load
    report = FileReport(path=path)
    suffix = path.suffix.lower()
    LOG.debug("Opening ODF (%s): %s", suffix, path.name)
    try:
        doc = odf_load(str(path))
    except Exception as exc:
        report.error = f"Cannot open ODF file: {exc}"
        LOG.error("%s: %s", path.name, report.error)
        return report

    sections: list[tuple[int, str]] = []
    try:
        if suffix == ".ods":
            from odf.table import Table
            for i, tbl in enumerate(doc.spreadsheet.getElementsByType(Table), start=1):
                sections.append((i, _odf_collect_text(tbl)))
        elif suffix == ".odp":
            from odf.draw import Page
            for i, pg in enumerate(doc.presentation.getElementsByType(Page), start=1):
                sections.append((i, _odf_collect_text(pg)))
        else:
            sections.append((1, _odf_collect_text(doc.text)))
    except Exception as exc:
        report.error = f"Cannot extract text from ODF: {exc}"
        LOG.error("%s: %s", path.name, report.error)
        return report

    for page_num, text in sections:
        lines = text.splitlines()
        for line_idx, line in enumerate(lines, start=1):
            for pii_type, pattern in PII_PATTERNS.items():
                for m in pattern.finditer(line):
                    report.matches.append(PIIMatch(
                        pii_type=pii_type, value=m.group(),
                        page=page_num, line=line_idx,
                        char_start=m.start(), char_end=m.end(),
                        context=_build_context(lines, line_idx),
                    ))
                    LOG.debug("  ODF  section%-3d line %4d  %-22s  %s",
                              page_num, line_idx, pii_type,
                              _mask_value(pii_type, m.group()))

    if report.matches and screenshots_dir:
        affected = {m.page for m in report.matches}
        for page_num, text in sections:
            if page_num not in affected:
                continue
            lines         = text.splitlines()
            matched_lines = {m.line for m in report.matches if m.page == page_num}
            img_path      = screenshots_dir / f"{path.stem}_section{page_num:03d}.png"
            _render_text_image(lines, matched_lines, img_path)
            report.screenshots.append(img_path)

    return report


# ── JSON ──────────────────────────────────────────────────────────────────────

def process_json(path: Path, screenshots_dir: Optional[Path]) -> FileReport:
    LOG.debug("Opening JSON: %s", path.name)
    try:
        raw    = path.read_text(encoding="utf-8", errors="replace")
        pretty = json.dumps(json.loads(raw), indent=2, ensure_ascii=False)
    except json.JSONDecodeError:
        LOG.warning("%s: not valid JSON — scanning raw text", path.name)
        pretty = path.read_text(encoding="utf-8", errors="replace")
    except Exception as exc:
        r = FileReport(path=path)
        r.error = f"Cannot read JSON: {exc}"
        LOG.error("%s: %s", path.name, r.error)
        return r
    return _process_plain_text(path, screenshots_dir, pretty)


# ── XML ───────────────────────────────────────────────────────────────────────

def process_xml(path: Path, screenshots_dir: Optional[Path]) -> FileReport:
    from bs4 import BeautifulSoup
    LOG.debug("Opening XML: %s", path.name)
    try:
        raw  = path.read_text(encoding="utf-8", errors="replace")
        text = BeautifulSoup(raw, "lxml-xml").get_text(separator="\n")
    except Exception as exc:
        r = FileReport(path=path)
        r.error = f"Cannot parse XML: {exc}"
        LOG.error("%s: %s", path.name, r.error)
        return r
    return _process_plain_text(path, screenshots_dir, text)


# ── TXT / LOG / MD ────────────────────────────────────────────────────────────

def process_txt(path: Path, screenshots_dir: Optional[Path]) -> FileReport:
    LOG.debug("Opening text file: %s", path.name)
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except Exception as exc:
        r = FileReport(path=path)
        r.error = f"Cannot read file: {exc}"
        LOG.error("%s: %s", path.name, r.error)
        return r
    return _process_plain_text(path, screenshots_dir, text)


# ── Dispatch ──────────────────────────────────────────────────────────────────

PROCESSORS: dict[str, Callable] = {
    # Microsoft Office (XML-based only — legacy .ppt/.doc/.xls not supported)
    ".pdf":  process_pdf,
    ".pptx": process_pptx,
    ".docx": process_docx,
    ".xlsx": process_xlsx,
    ".rtf":  process_rtf,
    # OpenDocument
    ".odt":  process_odf,
    ".ods":  process_odf,
    ".odp":  process_odf,
    # Email
    ".eml":  process_eml,
    ".msg":  process_msg,
    # Web / markup
    ".html": process_html,  ".htm": process_html,
    ".xml":  process_xml,
    # Data
    ".csv":  process_csv,
    ".tsv":  process_tsv,
    ".json": process_json,
    # Plain text
    ".txt":  process_txt,
    ".log":  process_txt,
    ".md":   process_txt,
}


def process_file(path: Path, screenshots_dir: Optional[Path]) -> FileReport:
    suffix    = path.suffix.lower()
    processor = PROCESSORS.get(suffix)
    if processor is None:
        r = FileReport(path=path)
        r.error = f"Unsupported file type: '{suffix}'"
        LOG.warning("Skipped unsupported file: %s", path.name)
        return r

    # Guard: zero-byte file
    if path.stat().st_size == 0:
        r = FileReport(path=path)
        r.error = "File is empty (0 bytes)"
        LOG.warning("Skipped empty file: %s", path.name)
        return r

    t0 = time.perf_counter()
    try:
        report = processor(path, screenshots_dir)
    except Exception as exc:
        report       = FileReport(path=path)
        report.error = f"Unexpected error: {exc}"
        LOG.error("%s: unexpected exception:\n%s", path.name, traceback.format_exc())

    report.duration_s = time.perf_counter() - t0

    # Apply post-processing filters (Luhn, IP exclusion, allowlist)
    _post_filter_matches(report)

    LOG.info("%-45s  hits=%-4d  time=%.2fs%s",
             path.name, len(report.matches), report.duration_s,
             f"  ERROR: {report.error}" if report.error else "")
    return report


# ── Console report ────────────────────────────────────────────────────────────

def _page_label(path: Path) -> str:
    s = path.suffix.lower()
    if s == ".pptx":  return "Slide"
    if s == ".xlsx":  return "Sheet"
    return "Page"


def print_report(reports: list[FileReport]) -> None:
    BOLD   = "\033[1m"
    RED    = "\033[91m"
    YELLOW = "\033[93m"
    GREEN  = "\033[92m"
    CYAN   = "\033[96m"
    DIM    = "\033[2m"
    RESET  = "\033[0m"

    total   = sum(len(r.matches) for r in reports)
    errors  = sum(1 for r in reports if r.error)
    elapsed = sum(r.duration_s for r in reports)

    print(f"\n{'='*70}")
    print(f"{BOLD}  PII SCAN REPORT{RESET}")
    print(f"  Files scanned  : {len(reports)}")
    print(f"  PII hits total : {RED if total else GREEN}{total}{RESET}")
    print(f"  Files with errors: {RED if errors else GREEN}{errors}{RESET}")
    print(f"  Total scan time  : {elapsed:.1f}s")
    print(f"{'='*70}\n")

    for report in reports:
        icon   = "X"  if report.error else ("!" if report.matches else "OK")
        colour = RED  if report.matches or report.error else GREEN
        print(f"{colour}{BOLD}[{icon}] {report.path.name}{RESET}"
              f"  {DIM}({report.duration_s:.2f}s){RESET}")

        if report.error:
            print(f"     {YELLOW}Error: {report.error}{RESET}\n")
            continue

        if not report.matches:
            print(f"     {GREEN}No PII detected.{RESET}\n")
            continue

        label  = _page_label(report.path)
        pages: dict[int, list[PIIMatch]] = {}
        for m in report.matches:
            pages.setdefault(m.page, []).append(m)

        for page_num in sorted(pages):
            print(f"  {CYAN}{label} {page_num}{RESET}")
            for m in pages[page_num]:
                print(f"    Line {m.line:>4}  | "
                      f"{YELLOW}{m.pii_type:<25}{RESET} -> "
                      f"{RED}{m.value!r}{RESET}")

        # Dedup summary for this file
        dedup = _dedup_summary(report.matches)
        print(f"  {CYAN}Unique values:{RESET}")
        for pii_type, vals in dedup.items():
            unique     = len(vals)
            total_hits = sum(vals.values())
            print(f"    {pii_type}: {unique} unique "
                  f"({total_hits} occurrence{'s' if total_hits != 1 else ''})")

        if report.screenshots:
            print(f"  {GREEN}Screenshots:{RESET}")
            for s in report.screenshots:
                print(f"    {s}")
        print()


# ── Text summary report ───────────────────────────────────────────────────────

def _type_summary(r: FileReport) -> str:
    if r.error:
        # Truncate long errors so the table stays readable
        msg = r.error if len(r.error) <= 50 else r.error[:47] + "..."
        return f"Error: {msg}"
    if not r.matches:
        return "Clean"
    s = r.path.suffix.lower()
    if s == ".pptx":   page_label = "slide"
    elif s == ".xlsx": page_label = "sheet"
    else:               page_label = "page"
    type_counts: dict[str, int] = {}
    for m in r.matches:
        type_counts[m.pii_type] = type_counts.get(m.pii_type, 0) + 1
    pages   = {m.page for m in r.matches}
    n_pages = len(pages)
    page_str = (f"{page_label} {next(iter(pages))}"
                if n_pages == 1 else f"across {n_pages} {page_label}s")
    type_str = ", ".join(
        f"{t}es" if (c > 1 and t.endswith("s")) else
        f"{t}s"  if c > 1 else t
        for t, c in type_counts.items()
    )
    return f"{type_str} ({page_str})"


def write_summary(reports: list[FileReport], summary_path: Path,
                  log_path: Path) -> None:
    lines: list[str] = []
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines += [
        "PII SCAN SUMMARY",
        "=" * 70,
        f"Run date      : {now}",
        f"Files scanned : {len(reports)}",
        f"PII hits total: {sum(len(r.matches) for r in reports)}",
        f"Log file      : {log_path}",
        "",
    ]

    # Summary table
    col1 = max(max(len(r.path.name) for r in reports), len("File"))
    col2 = max(max(len(str(len(r.matches))) for r in reports), len("PII Hits"))
    col3 = max(max(len(_type_summary(r)) for r in reports), len("Type"))
    sep  = f"+-{'-'*col1}-+-{'-'*col2}-+-{'-'*col3}-+"
    lines += [
        sep,
        f"| {'File':<{col1}} | {'PII Hits':<{col2}} | {'Type':<{col3}} |",
        sep,
    ]
    for r in reports:
        lines.append(
            f"| {r.path.name:<{col1}} | {len(r.matches):<{col2}} | {_type_summary(r):<{col3}} |"
        )
    lines += [sep, ""]

    # Per-file details
    seen_context: set[tuple[str, str]] = set()   # (pii_type, value) already shown
    for r in reports:
        lines.append("-" * 70)
        lines.append(f"File       : {r.path}")
        lines.append(f"Scan time  : {r.duration_s:.2f}s")
        if r.error:
            lines.append(f"Error      : {r.error}")
            lines.append("")
            continue
        lines.append(f"PII hits   : {len(r.matches)}")
        if r.screenshots:
            lines.append("Screenshots:")
            for s in r.screenshots:
                lines.append(f"  {s}")
        if r.matches:
            label  = _page_label(r.path)
            pages: dict[int, list] = {}
            for m in r.matches:
                pages.setdefault(m.page, []).append(m)
            lines.append("Findings:")
            for page_num in sorted(pages):
                lines.append(f"  {label} {page_num}:")
                for m in pages[page_num]:
                    lines.append(f"    Line {m.line:>4}  | {m.pii_type:<25} -> {m.value!r}")
                    # Show context only for the first occurrence of each unique value
                    key = (m.pii_type, m.value)
                    if m.context and key not in seen_context:
                        seen_context.add(key)
                        for ctx_line in m.context.splitlines():
                            lines.append(f"               {ctx_line}")

            # Dedup summary
            dedup = _dedup_summary(r.matches)
            lines.append("Unique value summary:")
            for pii_type, vals in dedup.items():
                unique     = len(vals)
                total_hits = sum(vals.values())
                lines.append(f"  {pii_type}: {unique} unique value(s), "
                             f"{total_hits} occurrence(s)")
        else:
            lines.append("  No PII detected.")
        lines.append("")

    summary_path.write_text("\n".join(lines), encoding="utf-8")
    LOG.info("Summary written: %s", summary_path)


# ── JSON summary report ──────────────────────────────────────────────────────

def write_json_summary(reports: list[FileReport], json_path: Path,
                       log_path: Path) -> None:
    """Write a structured JSON report."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    data = {
        "run_date": now,
        "files_scanned": len(reports),
        "pii_hits_total": sum(len(r.matches) for r in reports),
        "log_file": str(log_path),
        "files": [],
    }
    for r in reports:
        file_entry: dict = {
            "file": str(r.path),
            "error": r.error,
            "duration_s": round(r.duration_s, 3),
            "pii_count": len(r.matches),
            "screenshots": [str(s) for s in r.screenshots],
            "matches": [],
            "unique_summary": {},
        }
        for m in r.matches:
            file_entry["matches"].append({
                "type": m.pii_type,
                "value": m.value,
                "page": m.page,
                "line": m.line,
            })
        # Dedup summary
        dedup = _dedup_summary(r.matches)
        for pii_type, vals in dedup.items():
            file_entry["unique_summary"][pii_type] = {
                "unique_count": len(vals),
                "total_occurrences": sum(vals.values()),
            }
        data["files"].append(file_entry)

    json_path.write_text(json.dumps(data, indent=2, ensure_ascii=False),
                         encoding="utf-8")
    LOG.info("JSON summary written: %s", json_path)


# ── CLI argument parser ──────────────────────────────────────────────────────

def _build_argparser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pii_checker",
        description="Scan files for Personal Identifiable Information (PII).",
    )
    p.add_argument("--input-dir", type=Path, default=Path("Samples"),
                   help="Folder with files to scan (default: Samples/)")
    p.add_argument("--output-dir", type=Path, default=Path("output"),
                   help="Output folder for reports & screenshots (default: output/)")
    p.add_argument("--types", type=str, default=None,
                   help="Comma-separated PII types to detect (default: all). "
                        "Available: " + ", ".join(PII_PATTERNS.keys()))
    p.add_argument("--format", choices=["txt", "json", "both"], default="both",
                   help="Output report format (default: both)")
    p.add_argument("--recursive", action="store_true",
                   help="Scan input directory recursively")
    p.add_argument("--allowlist", type=Path, default=None,
                   help="File with values to ignore (one per line, # comments)")
    p.add_argument("--no-screenshots", action="store_true",
                   help="Skip screenshot generation (faster)")
    p.add_argument("--workers", type=int, default=1,
                   help="Number of parallel workers (default: 1)")
    return p


# ── Entry point ───────────────────────────────────────────────────────────────

def main() -> None:
    global ALLOWLIST, PII_PATTERNS

    args = _build_argparser().parse_args()

    # Directories
    dir_samples     = args.input_dir
    dir_output      = args.output_dir
    dir_screenshots = dir_output / "screenshots"
    dir_logs        = Path("logs")

    # Set up logging (deferred — not at import time)
    log_path = setup_logging(dir_logs)

    LOG.info("=" * 60)
    LOG.info("PII Checker starting")
    LOG.info("Python %s", sys.version.split()[0])

    # 1. Dependency check
    print("\nChecking dependencies ...")
    if not check_dependencies():
        sys.exit(1)
    print("  All required dependencies OK.\n")

    # 2. Load allowlist
    ALLOWLIST = load_allowlist(args.allowlist)
    LOG.info("Allowlist: %d entries", len(ALLOWLIST))

    # 3. Filter PII types if --types specified
    if args.types:
        requested = {t.strip() for t in args.types.split(",")}
        unknown   = requested - set(PII_PATTERNS)
        if unknown:
            print(f"  [WARNING] Unknown PII types ignored: "
                  f"{', '.join(sorted(unknown))}")
            LOG.warning("Unknown PII types: %s", unknown)
        PII_PATTERNS = {k: v for k, v in PII_PATTERNS.items() if k in requested}
        if not PII_PATTERNS:
            print("  [ERROR] No valid PII types selected.\n")
            sys.exit(1)
        LOG.info("Active PII types: %s", list(PII_PATTERNS.keys()))

    # 4. Ensure folder structure
    for d in (dir_samples, dir_output, dir_logs):
        d.mkdir(parents=True, exist_ok=True)

    screenshots_dir: Optional[Path] = None
    if not args.no_screenshots:
        dir_screenshots.mkdir(parents=True, exist_ok=True)
        screenshots_dir = dir_screenshots

    LOG.info("Folder structure ready.")

    if not any(dir_samples.iterdir()):
        print(f"  [INFO] The '{dir_samples}' folder is empty.\n"
              f"         Place files you want to scan there and re-run.\n")
        LOG.info("Input folder is empty — nothing to scan.")
        sys.exit(0)

    # 5. Collect files
    if args.recursive:
        all_files = sorted(f for f in dir_samples.rglob("*") if f.is_file())
    else:
        all_files = sorted(f for f in dir_samples.iterdir() if f.is_file())

    files   = [f for f in all_files if f.suffix.lower() in PROCESSORS]
    skipped = [f for f in all_files if f.suffix.lower() not in PROCESSORS]

    if not files:
        print(f"  [INFO] No supported files found in '{dir_samples}/'.\n"
              f"         Supported extensions: {', '.join(sorted(PROCESSORS))}\n")
        LOG.info("No supported files found.")
        sys.exit(0)

    if skipped:
        print(f"  [INFO] {len(skipped)} unsupported file(s) will be skipped:")
        for f in skipped:
            print(f"         - {f.name}")
        print()
        LOG.info("Skipped %d unsupported file(s): %s",
                 len(skipped), [f.name for f in skipped])

    print(f"Scanning {len(files)} file(s) in '{dir_samples}/' ...\n")
    LOG.info("Files to scan: %s", [f.name for f in files])

    # 6. Process files (sequential or parallel)
    reports: list[FileReport] = []
    workers = max(1, args.workers)

    if workers == 1:
        for f in files:
            print(f"  Processing: {f.name} ...", end=" ", flush=True)
            LOG.info("--- Processing: %s ---", f.name)
            r      = process_file(f, screenshots_dir)
            status = f"ERROR ({r.error})" if r.error else f"{len(r.matches)} hit(s)"
            print(status)
            reports.append(r)
    else:
        print(f"  Using {workers} parallel workers.\n")
        LOG.info("Parallel mode: %d workers", workers)
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {
                pool.submit(process_file, f, screenshots_dir): f
                for f in files
            }
            for future in concurrent.futures.as_completed(futures):
                f = futures[future]
                try:
                    r = future.result()
                except Exception as exc:
                    r = FileReport(path=f, error=f"Worker error: {exc}")
                status = f"ERROR ({r.error})" if r.error else f"{len(r.matches)} hit(s)"
                print(f"  Processed: {f.name} ... {status}")
                reports.append(r)
        # Sort by filename for consistent output
        reports.sort(key=lambda r: r.path.name)

    # 7. Console report
    print_report(reports)

    # 8. Write output reports
    fmt = args.format
    if fmt in ("txt", "both"):
        summary_txt = dir_output / "summary.txt"
        write_summary(reports, summary_txt, log_path)
        print(f"Report (txt) : {summary_txt}")

    if fmt in ("json", "both"):
        summary_json = dir_output / "summary.json"
        write_json_summary(reports, summary_json, log_path)
        print(f"Report (json): {summary_json}")

    print(f"Log          : {log_path}")

    total = sum(len(r.matches) for r in reports)
    LOG.info("Scan complete. %d file(s), %d PII hit(s).", len(reports), total)
    print(f"\nDone. {total} PII hit(s) found across {len(reports)} file(s).\n")

    # Exit code 1 if PII found (useful for CI/CD pipelines)
    sys.exit(1 if total > 0 else 0)


if __name__ == "__main__":
    main()
