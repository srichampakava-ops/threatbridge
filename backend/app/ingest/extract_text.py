"""Extract text from PDF, DOCX and TXT, keeping a page map.

Pages are joined with a newline (the old backend joined them with nothing).
DOCX and TXT have no real pages, so they count as one page.
No OCR: a PDF with no readable text is rejected with a clear message.
"""
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

MIN_PDF_CHARS = 50
MAX_DOCX_UNCOMPRESSED = 60 * 1024 * 1024
MAX_DOCX_RATIO = 100


class ExtractionError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class Extracted:
    text: str
    page_count: int
    pages: list[dict] = field(default_factory=list)  # {"page", "start", "end"}


def _clean(s: str) -> str:
    s = s.replace("\x00", "").replace("\r\n", "\n").replace("\r", "\n")
    return re.sub(r"[ \t]+\n", "\n", s)


def _join_pages(page_texts: list[str]) -> Extracted:
    text = ""
    pages: list[dict] = []
    for i, t in enumerate(page_texts, start=1):
        if i > 1:
            text += "\n"
        start = len(text)
        text += t
        pages.append({"page": i, "start": start, "end": len(text)})
    return Extracted(text=text, page_count=len(page_texts), pages=pages)


def _pdf(path: Path, max_pages: int) -> Extracted:
    import pdfplumber

    try:
        with pdfplumber.open(path) as pdf:
            if len(pdf.pages) > max_pages:
                raise ExtractionError(
                    "too_many_pages", f"This PDF has {len(pdf.pages)} pages. The limit is {max_pages}."
                )
            texts = [_clean(p.extract_text() or "") for p in pdf.pages]
    except ExtractionError:
        raise
    except Exception as exc:  # encrypted, damaged, not really a PDF
        raise ExtractionError(
            "unreadable_file", "This PDF could not be read. It may be damaged or password-protected."
        ) from exc
    result = _join_pages(texts)
    if len(result.text.strip()) < MIN_PDF_CHARS:
        raise ExtractionError(
            "no_readable_text",
            "This PDF has no readable text. It looks scanned, and OCR is not supported. "
            "Upload a text-based PDF, a DOCX or a TXT file.",
        )
    return result


def _check_docx_zip(path: Path) -> None:
    try:
        with zipfile.ZipFile(path) as z:
            total = sum(i.file_size for i in z.infolist())
            packed = max(sum(i.compress_size for i in z.infolist()), 1)
    except zipfile.BadZipFile as exc:
        raise ExtractionError("unreadable_file", "This DOCX file could not be read.") from exc
    if total > MAX_DOCX_UNCOMPRESSED or total / packed > MAX_DOCX_RATIO:
        raise ExtractionError("unsafe_file", "This DOCX file is not accepted (it expands too much).")


def _docx(path: Path) -> Extracted:
    from docx import Document

    _check_docx_zip(path)
    try:
        doc = Document(str(path))
    except Exception as exc:
        raise ExtractionError("unreadable_file", "This DOCX file could not be read.") from exc
    parts = [p.text for p in doc.paragraphs]
    for table in doc.tables:
        for row in table.rows:
            parts.append(" | ".join(c.text.strip() for c in row.cells))
    return _join_pages([_clean("\n".join(parts))])


def _txt(path: Path) -> Extracted:
    raw = path.read_bytes()
    return _join_pages([_clean(raw.decode("utf-8-sig", errors="replace"))])


def extract_file(path: Path, ext: str, *, max_pages: int, max_chars: int) -> Extracted:
    ext = ext.lower()
    if ext == ".pdf":
        result = _pdf(path, max_pages)
    elif ext == ".docx":
        result = _docx(path)
    elif ext == ".txt":
        result = _txt(path)
    else:
        raise ExtractionError("unsupported_type", "Use a PDF, DOCX or TXT file.")
    if len(result.text.strip()) == 0:
        raise ExtractionError("no_readable_text", "The file has no text in it.")
    if len(result.text) > max_chars:
        raise ExtractionError(
            "too_long", f"The document is too long. The limit is {max_chars:,} characters."
        )
    return result


def extract_typed(text: str, *, max_chars: int) -> Extracted:
    result = _join_pages([_clean(text)])
    if len(result.text) > max_chars:
        raise ExtractionError(
            "too_long", f"The description is too long. The limit is {max_chars:,} characters."
        )
    return result
