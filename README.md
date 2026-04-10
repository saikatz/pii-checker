# PII Checker

A command-line tool that scans files for **Personal Identifiable Information (PII)**, reports exactly where it was found (page/slide/sheet and line number), and saves annotated screenshots highlighting every hit.

---

## Features

- Scans **19 file formats** across Office, email, web, and data categories
- Detects **11 PII types** using pattern matching with smart validation
- **Luhn checksum** validation for credit card numbers (eliminates false positives)
- **IP address filtering** — excludes loopback, multicast, and reserved ranges
- **Passport number** detection now requires keyword context (reduces false positives)
- Reports the exact **page/slide/sheet and line number** for every hit
- **Context window** — shows surrounding lines for each finding
- Saves **annotated PNG screenshots** with PII highlighted in red (or skip with `--no-screenshots`)
- Generates **plain-text and JSON summary reports** with dedup statistics
- **Allowlist support** — ignore known-safe values via a config file
- **CLI arguments** — customise input/output dirs, PII types, format, and more
- **Parallel processing** — scan multiple files concurrently with `--workers`
- **CI/CD friendly** — exits with code 1 when PII is found
- **PII masking in logs** — sensitive values are never written to log files in plaintext
- Works entirely offline — no data ever leaves your machine

---

## Supported File Formats

| Category | Extensions |
|---|---|
| Microsoft Office | `.pdf` `.docx` `.pptx` `.xlsx` `.rtf` |
| OpenDocument (LibreOffice) | `.odt` `.ods` `.odp` |
| Email | `.eml` `.msg` |
| Web / Markup | `.html` `.htm` `.xml` |
| Data | `.csv` `.tsv` `.json` |
| Plain text | `.txt` `.log` `.md` |

---

## PII Types Detected

| Type | Examples |
|---|---|
| Email Address | `john.doe@example.com` |
| Phone Number | `555-867-5309`, `+1 (800) 123-4567` |
| SSN | `123-45-6789` |
| Credit Card | `4111 1111 1111 1111` |
| IP Address | `192.168.1.1`, `10.0.0.1` |
| Date of Birth | `DOB: 01/15/1990` |
| Passport Number | `Passport: AB1234567` |
| Driver License | `DL: A1234567` |
| Street Address | `42 Elm Street`, `100 Main Blvd` |
| ZIP Code | `90210`, `10001-1234` |
| National ID / NI Number | `AB 12 34 56 C` |

---

## Requirements

- Python 3.10+
- Install dependencies:

```bash
pip install pymupdf python-pptx pillow openpyxl striprtf beautifulsoup4 extract-msg odfpy lxml
```

> **Optional:** `python-docx` is required for `.docx` support.
> ```bash
> pip install python-docx
> ```

> **Optional:** `.msg` (Outlook) files require `extract-msg`, which is included above.

> **Note:** Legacy binary Office formats (`.doc`, `.ppt`, `.xls`) are **not supported** — convert them to their modern equivalents first (`.docx`, `.pptx`, `.xlsx`).

> **Note for PPTX screenshots:** If Microsoft PowerPoint is installed on your machine, the tool will use it via COM automation to export slide images. If PowerPoint is not available, a fallback text image is generated instead.

---

## Installation

```bash
git clone https://github.com/saikatz/pii-checker.git
cd pii-checker
pip install -r requirements.txt
```

Or just download `pii_checker.py` and install the dependencies above.

---

## Usage

### Basic

1. Place the files you want to scan in the `Samples/` folder (create it if it does not exist).
2. Run the script from the project directory:

```bash
python pii_checker.py
```

3. Results are printed to the console and saved to the `output/` folder.

### CLI Options

```bash
# Scan a custom directory, output JSON only
python pii_checker.py --input-dir ./data --output-dir ./results --format json

# Only detect emails and credit cards
python pii_checker.py --types "Email Address,Credit Card"

# Recursive scan with 4 parallel workers, no screenshots
python pii_checker.py --recursive --workers 4 --no-screenshots

# Use an allowlist to ignore known-safe values
python pii_checker.py --allowlist allowlist.txt
```

| Option | Description | Default |
|---|---|---|
| `--input-dir DIR` | Folder with files to scan | `Samples/` |
| `--output-dir DIR` | Output folder for reports & screenshots | `output/` |
| `--types TYPE[,TYPE]` | Comma-separated PII types to detect | all |
| `--format FMT` | Output format: `txt`, `json`, `both` | `both` |
| `--recursive` | Scan input directory recursively | off |
| `--allowlist FILE` | File with values to ignore (one per line) | none |
| `--no-screenshots` | Skip screenshot generation (faster) | off |
| `--workers N` | Parallel workers for file processing | `1` |

### Allowlist File Format

Create a text file with one value per line. Lines starting with `#` are comments:

```
# Known safe IPs
10.0.0.1
192.168.1.1

# Test email
test@example.com
```

A built-in allowlist automatically excludes `0.0.0.0`, `127.0.0.1`, `255.255.255.0`, and `255.255.255.255`.

### Exit Codes

| Code | Meaning |
|---|---|
| `0` | No PII found |
| `1` | PII detected (or startup error) |

This makes the tool suitable for CI/CD pipelines:

```bash
python pii_checker.py --no-screenshots --format json || echo "PII found!"
```

---

## Output

### Console

A colour-coded report grouped by file, then by page/slide/sheet, listing the PII type, line number, and matched value.

```
[!] employee_records.xlsx
  Sheet 1:
    Line    2  | Email Address             -> 'john.smith@example.com'
    Line    2  | Phone Number              -> '555-867-5309'
    Line    2  | SSN                       -> '123-45-6789'
  Screenshots:
    pii_output\employee_records_sheet01_Employees.png
```

### output/ folder

| File | Description |
|---|---|
| `summary.txt` | Full plain-text report with summary table and dedup stats |
| `summary.json` | Structured JSON report for programmatic use |
| `screenshots/*_page###.png` | Annotated PDF page with PII highlighted in red |
| `screenshots/*_slide###.png` | Annotated PPTX slide image |
| `screenshots/*_sheet##_<name>.png` | Annotated Excel/ODS sheet with PII rows highlighted |
| `screenshots/*_annotated.png` | Annotated image for text-based formats |

### summary.txt (excerpt)

```
PII SCAN SUMMARY
======================================================================
Files scanned : 3
PII hits total: 12

+------------------------+----------+-------------------------------------+
| File                   | PII Hits | Type                                |
+------------------------+----------+-------------------------------------+
| employee_records.xlsx  | 8        | Email Addresses, SSN (sheet 1)      |
| contact_form.html      | 3        | Email Addresses, Phone Number (p.1) |
| notes.txt              | 1        | IP Address (page 1)                 |
+------------------------+----------+-------------------------------------+
```

---

## Project Structure

```
pii-checker/
├── pii_checker.py       # Main script
├── requirements.txt     # Python dependencies
├── allowlist.txt        # (Optional) values to ignore
├── Samples/             # Place files to scan here
├── output/
│   ├── summary.txt      # Plain-text report
│   ├── summary.json     # JSON report
│   └── screenshots/     # Annotated PNG images
├── logs/                # Timestamped debug logs
└── README.md
```

---

## Limitations

- Detection is **regex-based** — it will catch clearly formatted PII but is not a substitute for a full NLP-based solution (e.g. it won't identify names without a label).
- **ZIP Code** detection matches any 5-digit number, which can produce false positives. Use `--types` to exclude it or add known-safe values to an allowlist.
- **Legacy binary Office formats** (`.doc`, `.ppt`, `.xls`) are not supported — convert to `.docx`, `.pptx`, `.xlsx` first.
- Password-protected or encrypted files cannot be read.
- Very large files (thousands of pages) may take a few minutes to process.
- PPTX slide screenshots require Microsoft PowerPoint to be installed for full fidelity; otherwise a fallback image is used.

---

## Acknowledgements

Sample files used for testing were sourced from **[pii-tools.com](https://pii-tools.com)**.
A big thank you to the team at pii-tools.com for providing realistic PII test samples — they were invaluable in verifying the accuracy of the detectors across a wide range of file types and PII categories.

---

## License

MIT License. See `LICENSE` for details.
