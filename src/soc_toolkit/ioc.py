"""Extract and classify indicators of compromise (IOCs) from free text.

Analysts paste IOCs from emails, tickets and threat reports, where they are usually
"defanged" (hxxp://evil[.]com) so nobody clicks them by accident. This module refangs
the text, pulls out IPs, domains, URLs, hashes and email addresses, and drops the
obvious noise: private IPs are kept but flagged, and file names such as invoice.pdf
are not mistaken for domains.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from enum import Enum


class IocType(str, Enum):
    IPV4 = "ipv4"
    DOMAIN = "domain"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    EMAIL = "email"


@dataclass(frozen=True)
class Ioc:
    value: str
    type: IocType

    @property
    def is_internal(self) -> bool:
        """True for private, loopback, link-local and other non-routable IPv4 addresses."""
        if self.type is not IocType.IPV4:
            return False
        address = ipaddress.ip_address(self.value)
        return not address.is_global


_REFANG_RULES = [
    (re.compile(r"h(?:xx|XX)p(s?)://"), r"http\1://"),
    (re.compile(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[dot\]|\(dot\)", re.IGNORECASE), "."),
    (re.compile(r"\[\s*:\s*\]"), ":"),
    (re.compile(r"\[\s*@\s*\]|\[at\]|\(at\)", re.IGNORECASE), "@"),
    (re.compile(r"\[/\]"), "/"),
]

# Extensions that look like TLDs in text but are almost always file names.
_FILE_EXTENSIONS = {
    "exe", "dll", "sys", "bat", "cmd", "ps1", "vbs", "js", "jse", "hta", "lnk", "msi",
    "pdf", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "rtf", "txt",
    "csv", "log", "zip", "rar", "7z", "iso", "img", "png", "jpg", "jpeg", "gif", "json",
    "xml", "yaml", "yml", "tmp", "dat", "ini", "cfg", "py", "sh", "eml", "msg",
}

_URL_RE = re.compile(r"\bhttps?://[^\s\"'<>\]\)]+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24}\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN_RE = re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b")
_HASH_RES = [
    (IocType.SHA256, re.compile(r"\b[A-Fa-f0-9]{64}\b")),
    (IocType.SHA1, re.compile(r"\b[A-Fa-f0-9]{40}\b")),
    (IocType.MD5, re.compile(r"\b[A-Fa-f0-9]{32}\b")),
]


def refang(text: str) -> str:
    """Undo common defanging so the indicators can be parsed."""
    for pattern, replacement in _REFANG_RULES:
        text = pattern.sub(replacement, text)
    return text


def _valid_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return True


def classify(value: str) -> IocType | None:
    """Return the IOC type of a single value, or None if it is not a supported IOC."""
    value = refang(value.strip())
    if _URL_RE.fullmatch(value):
        return IocType.URL
    if _EMAIL_RE.fullmatch(value):
        return IocType.EMAIL
    if _IPV4_RE.fullmatch(value) and _valid_ipv4(value):
        return IocType.IPV4
    for ioc_type, pattern in _HASH_RES:
        if pattern.fullmatch(value):
            return ioc_type
    if _DOMAIN_RE.fullmatch(value) and value.rsplit(".", 1)[-1].lower() not in _FILE_EXTENSIONS:
        return IocType.DOMAIN
    return None


def extract_iocs(text: str) -> list[Ioc]:
    """Extract unique IOCs from text, in order of first appearance.

    URLs and email addresses are removed from the working text after they are found,
    so their host part is not reported a second time as a separate domain.
    """
    text = refang(text)
    found: dict[tuple[str, IocType], Ioc] = {}

    def add(value: str, ioc_type: IocType) -> None:
        if ioc_type in (IocType.DOMAIN, IocType.EMAIL, IocType.MD5, IocType.SHA1, IocType.SHA256):
            value = value.lower()
        found.setdefault((value, ioc_type), Ioc(value, ioc_type))

    for match in _URL_RE.finditer(text):
        add(match.group().rstrip(".,;:"), IocType.URL)
    remaining = _URL_RE.sub(" ", text)

    for match in _EMAIL_RE.finditer(remaining):
        add(match.group(), IocType.EMAIL)
    remaining = _EMAIL_RE.sub(" ", remaining)

    for match in _IPV4_RE.finditer(remaining):
        if _valid_ipv4(match.group()):
            add(match.group(), IocType.IPV4)
    remaining = _IPV4_RE.sub(" ", remaining)

    for ioc_type, pattern in _HASH_RES:
        for match in pattern.finditer(remaining):
            add(match.group(), ioc_type)
        remaining = pattern.sub(" ", remaining)

    for match in _DOMAIN_RE.finditer(remaining):
        domain = match.group()
        if domain.rsplit(".", 1)[-1].lower() not in _FILE_EXTENSIONS:
            add(domain, IocType.DOMAIN)

    return list(found.values())
