"""Find indicators of compromise with code (never the AI). Offsets point into the report text.

Two finders work together and their results are merged:
  1. iocsearcher 3.1.1 (main): URLs, domains, IPv4, hashes, emails, CVE ids, registry keys, many
     defang styles, validated. Only `iocsearcher.searcher` is imported (`.document` needs libmagic,
     which Windows lacks).
  2. Our own regexes (fill the gaps): private and documentation-range IPs that iocsearcher drops,
     domains and other values it missed, and URLs whose scheme it loses (it returns
     `hxxps[:]//evil[.]com/a` as `evil.com/a`).
Where both find the same span, iocsearcher wins, except for that URL repair. If iocsearcher cannot
be imported, our own finder runs alone, so uploads still work (the API reports which finders ran).
"""
import ipaddress
import logging
import re
from dataclasses import dataclass
from functools import lru_cache

log = logging.getLogger("threatbridge.iocs")

KIND_OF = {"ip4": "ip", "fqdn": "domain", "url": "url", "email": "email", "md5": "md5", "sha1": "sha1",
           "sha256": "sha256", "cve": "cve", "registry": "registry"}
TARGETS = set(KIND_OF)
MAX_IOCS = 500

DOT = r"(?:\.|\[\.\]|\(\.\)|\[dot\]|\(dot\))"
SCHEME = r"(?:https?|hxxps?|ftp)"
COLON_SLASH = r"(?:://|\[://\]|\[:\]//)"
IPV4_RE = re.compile(rf"(?<![\w.])(?:\d{{1,3}}{DOT}){{3}}\d{{1,3}}(?![\w]|\.\d)")
URL_RE = re.compile(rf"\b{SCHEME}{COLON_SLASH}(?:\[\.\]|\[:\]|[^\s<>\"'`)\]])+", re.I)
EMAIL_RE = re.compile(rf"\b[A-Za-z0-9._%+-]+(?:@|\[at\]|\(at\))(?:[A-Za-z0-9-]+{DOT})+[A-Za-z]{{2,}}\b", re.I)
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
HASH_RE = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})(?![0-9A-Fa-f])")
DOMAIN_RE = re.compile(rf"(?<![\w@/-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{{0,61}}[A-Za-z0-9])?{DOT})+([A-Za-z]{{2,24}})(?![\w-])")

# Our own domain finder only accepts these endings, so file names like cmd.exe never match.
TLDS = set("""com net org io info biz xyz top site online shop club app dev cloud tech store live work
link click pro name mobi asia cc ws tv me co to pw tk ml ga cf gq su ru cn ua ir kp by kz de uk us in br nl fr it es
jp kr au ca ch se no fi dk cz ro bg tr vn id th sg hk tw za ng ke eg sa ae il onion""".split())
# iocsearcher accepts every real country code, so run.py counts as a domain there. Two-part names
# ending in these are file names. Longer names (evil.example.sh) still count.
FILE_LIKE_TLDS = {"py", "sh", "pl", "rs", "zip", "mov", "ps", "md", "pm", "rb"}
INTERNAL_NETS = [ipaddress.ip_network(n) for n in
                 ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16")]


@dataclass
class FoundIoc:
    kind: str
    original: str
    normalized: str
    start: int
    end: int
    internal: bool = False
    count: int = 1


@lru_cache
def _searcher():
    try:
        from iocsearcher.searcher import Searcher
        return Searcher()  # builds its regular expressions once, then is reused
    except Exception:  # not installed, or a dependency failed to load
        log.warning("iocsearcher is not available; using the built-in indicator finder only")
        return None


def extractor_name() -> str:
    return "iocsearcher + built-in" if _searcher() is not None else "built-in only"


def _refang(s: str) -> str:
    s = re.sub(r"\[\.\]|\(\.\)|\[dot\]|\(dot\)", ".", s, flags=re.I)
    s = re.sub(r"\[at\]|\(at\)", "@", s, flags=re.I)
    s = re.sub(r"\[://\]|\[:\]//", "://", s)
    return re.sub(r"^hxxp", "http", s, flags=re.I)


def _overlaps(spans: list[tuple[int, int]], a: int, b: int) -> bool:
    return any(a < e and b > s for s, e in spans)


def _is_internal(ip: str) -> bool:
    try:
        a = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return any(a in n for n in INTERNAL_NETS)


def _from_iocsearcher(text: str) -> list[FoundIoc]:
    searcher = _searcher()
    if searcher is None:
        return []
    out = []
    for m in searcher.search_matches(text, targets=TARGETS):
        kind = KIND_OF.get(m.name)
        original, start = m.raw_value, m.start_offset
        if kind is None:
            continue
        if text[start:start + len(original)] != original:  # never trust an offset we cannot confirm
            start = text.find(original)
            if start == -1:
                continue
        value = m.value
        out.append(FoundIoc(kind, original, value, start, start + len(original)))
    return out


def _from_own_regexes(text: str) -> list[FoundIoc]:
    out: list[FoundIoc] = []
    url_spans, email_spans = [], []
    for m in URL_RE.finditer(text):
        val = m.group(0).rstrip(".,;:!?")
        out.append(FoundIoc("url", val, _refang(val), m.start(), m.start() + len(val)))
        url_spans.append((m.start(), m.start() + len(val)))
    for m in EMAIL_RE.finditer(text):
        out.append(FoundIoc("email", m.group(0), _refang(m.group(0)).lower(), m.start(), m.end()))
        email_spans.append((m.start(), m.end()))
    for m in CVE_RE.finditer(text):
        out.append(FoundIoc("cve", m.group(0), m.group(0).upper(), m.start(), m.end()))
    for m in HASH_RE.finditer(text):
        kind = {32: "md5", 40: "sha1", 64: "sha256"}[len(m.group(0))]
        out.append(FoundIoc(kind, m.group(0), m.group(0).lower(), m.start(), m.end()))
    for m in IPV4_RE.finditer(text):
        try:
            ip = ipaddress.IPv4Address(_refang(m.group(0)))
        except ValueError:
            continue
        out.append(FoundIoc("ip", m.group(0), str(ip), m.start(), m.end(), internal=_is_internal(str(ip))))
    for m in DOMAIN_RE.finditer(text):
        if m.group(1).lower() not in TLDS or _overlaps(email_spans, m.start(), m.end()):
            continue
        norm = _refang(m.group(0)).lower()
        if re.fullmatch(r"[\d.]+", norm):
            continue
        out.append(FoundIoc("domain", m.group(0), norm, m.start(), m.end()))
    return out


def find_iocs(text: str) -> list[FoundIoc]:
    main = _from_iocsearcher(text)

    # A domain that is only the tail of an email address is not its own indicator, and a two-part
    # file name such as run.py is not a domain.
    email_spans = [(f.start, f.end) for f in main if f.kind == "email"]
    main = [f for f in main if not (f.kind == "domain" and _overlaps(email_spans, f.start, f.end))]
    main = [f for f in main if not (f.kind == "domain" and f.normalized.count(".") == 1
                                    and f.normalized.rsplit(".", 1)[1] in FILE_LIKE_TLDS)]

    # Merge: our own finds are added only where iocsearcher found nothing of the same kind there.
    ours = _from_own_regexes(text)
    # URL repair: iocsearcher leaves the scheme off a defanged URL (hxxps[:]//evil[.]com/a becomes
    # evil.com/a). When our URL covers theirs and has the scheme, ours replaces it.
    has_scheme = re.compile(r"(?i)^(https?|ftp)://")
    for u in [f for f in ours if f.kind == "url" and has_scheme.match(f.normalized)]:
        weak = [f for f in main if f.kind == "url" and not has_scheme.match(f.normalized)
                and u.start <= f.start and f.end <= u.end]
        if weak:
            main = [f for f in main if f not in weak] + [u]
    merged = list(main)
    spans: dict[str, list[tuple[int, int]]] = {}
    for f in main:
        spans.setdefault(f.kind, []).append((f.start, f.end))
    for f in ours:
        if not _overlaps(spans.get(f.kind, []), f.start, f.end):
            merged.append(f)
    for f in merged:
        if f.kind == "ip":
            f.internal = _is_internal(f.normalized)

    # One row per value: first position plus a count.
    unique: dict[tuple[str, str], FoundIoc] = {}
    for f in sorted(merged, key=lambda x: x.start):
        key = (f.kind, f.normalized)
        if key in unique:
            unique[key].count += 1
        else:
            unique[key] = f
    return list(unique.values())[:MAX_IOCS]


def page_for(offset: int, page_map: list | None) -> int | None:
    for p in page_map or []:
        if p["start"] <= offset < p["end"]:
            return p["page"]
    return (page_map[-1]["page"] if page_map else None)
