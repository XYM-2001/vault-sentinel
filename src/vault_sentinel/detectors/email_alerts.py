"""Local Google Security / Password Checkup & breach alert email parser."""

from __future__ import annotations

import email
import email.policy
import hashlib
import html
import imaplib
import mailbox
import pathlib
import re
from html.parser import HTMLParser
from typing import Optional
from urllib.parse import urlparse

from ..models import AlertEmailFinding, LeakFinding, utc_now_iso
from ..vault.base import VaultBackend


_ALERT_SENDER_DOMAINS = {
    "accounts.google.com",
    "google.com",
    "haveibeenpwned.com",
}

_ALERT_KEYWORDS = (
    "compromised password",
    "password found in a data breach",
    "data breach",
    "security alert",
    "exposed password",
    "password leak",
    "passwords were exposed",
)

_IGNORED_INFRA_DOMAINS = {
    "google.com",
    "accounts.google.com",
    "myaccount.google.com",
    "passwords.google.com",
    "support.google.com",
    "mail.google.com",
    "policies.google.com",
    "gstatic.com",
    "googleapis.com",
    "googleusercontent.com",
    "w3.org",
    "schema.org",
}

_EMAIL_STRIP_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_URL_RE = re.compile(r"https?://([A-Za-z0-9.-]+)(?::\d+)?(?:/[^\s\"'<>)]*)?", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{1,63})+)\b", re.IGNORECASE)


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self._parts: list[str] = []

    def handle_data(self, data: str) -> None:
        self._parts.append(data)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        for attr, val in attrs:
            if attr in ("href", "src") and val:
                self._parts.append(f" {val} ")

    def text(self) -> str:
        return " ".join(self._parts)


def _strip_html(raw_html: str) -> str:
    parser = _TextExtractor()
    parser.feed(raw_html)
    parser.close()
    return html.unescape(parser.text())


def _is_ignored_domain(domain: str) -> bool:
    d = domain.lower().strip(".")
    if d in _IGNORED_INFRA_DOMAINS:
        return True
    if any(d.endswith("." + infra) for infra in _IGNORED_INFRA_DOMAINS):
        return True
    # Filter obvious non-domain tokens like version numbers or file extensions
    tld = d.rsplit(".", 1)[-1]
    if tld.isdigit() or tld in {"png", "jpg", "jpeg", "gif", "css", "js", "html", "htm", "eml"}:
        return True
    return False


_COMMON_PUBLIC_SUFFIXES = {
    "co.uk",
    "org.uk",
    "ac.uk",
    "com.au",
    "co.jp",
    "com.br",
    "co.nz",
}


def _domain_matches(candidate: str, allowed_domains: list[str]) -> bool:
    c = candidate.lower().strip(".")
    if not c:
        return False
    for allowed in allowed_domains:
        a = allowed.lower().strip(".")
        if not a:
            continue
        if c == a:
            return True
        shorter, longer = (a, c) if len(a) <= len(c) else (c, a)
        if len(shorter.split(".")) >= 2 and shorter not in _COMMON_PUBLIC_SUFFIXES:
            if longer.endswith("." + shorter):
                return True
    return False


def _extract_part_text(part: email.message.Message) -> str:
    try:
        payload = part.get_content()
        if isinstance(payload, str):
            return payload
    except (LookupError, ValueError, KeyError, UnicodeDecodeError):
        pass
    raw_bytes = part.get_payload(decode=True)
    if isinstance(raw_bytes, (bytes, bytearray)):
        charset = part.get_content_charset() or "utf-8"
        try:
            return bytes(raw_bytes).decode(charset, errors="replace")
        except LookupError:
            return bytes(raw_bytes).decode("utf-8", errors="replace")
    return ""


class GoogleAlertEmailParser:
    """Parses alert emails locally, returning only anonymized alert type + affected domains."""

    @staticmethod
    def parse_eml_bytes(raw: bytes) -> Optional[AlertEmailFinding]:
        msg = email.message_from_bytes(raw, policy=email.policy.default)
        subject = str(msg.get("Subject") or "")
        sender = str(msg.get("From") or "")
        date_hdr = str(msg.get("Date") or "") or None
        message_id = str(msg.get("Message-ID") or "")

        sender_domain = ""
        if "@" in sender:
            addr = email.utils.parseaddr(sender)[1]
            if "@" in addr:
                sender_domain = addr.split("@", 1)[1].lower().strip()

        text_chunks: list[str] = []
        if msg.is_multipart():
            for part in msg.walk():
                ctype = part.get_content_type()
                if ctype == "text/plain":
                    txt = _extract_part_text(part)
                    if txt:
                        text_chunks.append(txt)
                elif ctype == "text/html":
                    txt = _extract_part_text(part)
                    if txt:
                        text_chunks.append(_strip_html(txt))
        else:
            txt = _extract_part_text(msg)
            if txt:
                if msg.get_content_type() == "text/html":
                    text_chunks.append(_strip_html(txt))
                else:
                    text_chunks.append(txt)

        combined_body = "\n".join(text_chunks)
        haystack_lower = f"{subject}\n{combined_body}".lower()

        keyword_hit = any(kw in haystack_lower for kw in _ALERT_KEYWORDS)
        sender_hit = sender_domain in _ALERT_SENDER_DOMAINS
        if not (keyword_hit or sender_hit):
            return None

        if "password" in haystack_lower and ("checkup" in haystack_lower or "compromised" in haystack_lower or "breach" in haystack_lower):
            alert_type = "google_password_alert" if "google" in haystack_lower or "google.com" in sender_domain else "breach_password_alert"
        elif "security alert" in haystack_lower:
            alert_type = "google_security_alert" if "google" in haystack_lower or "google.com" in sender_domain else "security_alert"
        else:
            alert_type = "breach_notification"

        # Strip ALL email addresses before extracting domain names so recipient PII never leaks!
        scrubbed_body = _EMAIL_STRIP_RE.sub(" ", f"{subject}\n{combined_body}")

        domains: list[str] = []
        for match in _URL_RE.finditer(scrubbed_body):
            host = match.group(1).lower().strip(".")
            if host and not _is_ignored_domain(host) and host not in domains:
                domains.append(host)

        for match in _DOMAIN_RE.finditer(scrubbed_body):
            host = match.group(1).lower().strip(".")
            if host and not _is_ignored_domain(host) and host not in domains:
                domains.append(host)

        id_seed = (message_id or "").encode("utf-8") or raw
        alert_id_hash = hashlib.sha256(id_seed).hexdigest()[:16]

        return AlertEmailFinding(
            alert_id_hash=alert_id_hash,
            alert_type=alert_type,
            affected_domains=domains,
            received_at=date_hdr,
        )

    @classmethod
    def parse_eml_file(cls, path: str | pathlib.Path) -> Optional[AlertEmailFinding]:
        raw = pathlib.Path(path).read_bytes()
        return cls.parse_eml_bytes(raw)

    @classmethod
    def parse_mbox_file(cls, path: str | pathlib.Path) -> list[AlertEmailFinding]:
        findings: list[AlertEmailFinding] = []
        box = mailbox.mbox(str(path))
        try:
            for msg in box:
                finding = cls.parse_eml_bytes(msg.as_bytes())
                if finding is not None:
                    findings.append(finding)
        finally:
            box.close()
        return findings

    @classmethod
    def scan_directory(cls, directory: str | pathlib.Path) -> list[AlertEmailFinding]:
        root = pathlib.Path(directory)
        if not root.exists():
            return []
        findings: list[AlertEmailFinding] = []
        for item in sorted(root.iterdir()):
            if not item.is_file():
                continue
            suffix = item.suffix.lower()
            if suffix == ".eml":
                found = cls.parse_eml_file(item)
                if found is not None:
                    findings.append(found)
            elif suffix == ".mbox":
                findings.extend(cls.parse_mbox_file(item))
        return findings


class LocalImapAlertSource:
    """Optional read-only IMAP alert fetcher configured solely via local runtime credentials."""

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        *,
        port: int = 993,
        mailbox_name: str = "INBOX",
    ) -> None:
        self.host = host
        self.username = username
        self.password = password
        self.port = port
        self.mailbox_name = mailbox_name

    def fetch_alert_findings(self, *, search_criteria: str = "UNSEEN", limit: int = 50) -> list[AlertEmailFinding]:
        findings: list[AlertEmailFinding] = []
        client = imaplib.IMAP4_SSL(self.host, self.port)
        try:
            client.login(self.username, self.password)
            client.select(self.mailbox_name, readonly=True)
            status, data = client.search(None, search_criteria)
            if status != "OK" or not data:
                return findings
            msg_ids = data[0].split()[-limit:]
            for msg_id in msg_ids:
                f_status, msg_data = client.fetch(msg_id, "(RFC822)")
                if f_status != "OK" or not msg_data:
                    continue
                for part in msg_data:
                    if isinstance(part, tuple) and len(part) >= 2 and isinstance(part[1], (bytes, bytearray)):
                        parsed = GoogleAlertEmailParser.parse_eml_bytes(bytes(part[1]))
                        if parsed is not None:
                            findings.append(parsed)
        finally:
            try:
                client.logout()
            except Exception:
                pass
        return findings


def match_alerts_to_vault(
    alert_findings: list[AlertEmailFinding],
    vault: VaultBackend,
) -> list[LeakFinding]:
    """Match anonymized alert domains to vault entries and flag affected opaque handles."""
    if not alert_findings:
        return []
    now = utc_now_iso()
    entries = list(vault.iter_trusted_entries())
    matched_findings: list[LeakFinding] = []
    seen_handles: set[str] = set()

    with vault.batch_write():
        for alert in alert_findings:
            if not alert.affected_domains:
                continue
            for entry in entries:
                domains = entry.allowed_domains or [
                    (urlparse(entry.login_url).hostname or "").lower()
                ]
                hit_domains = [
                    d
                    for d in alert.affected_domains
                    if _domain_matches(d, [dom for dom in domains if dom])
                ]
                if not hit_domains:
                    continue
                source_tag = f"email_alert:{alert.alert_type}"
                vault.update_scan_status(
                    entry.handle,
                    compromised=True,
                    alert_source=source_tag,
                    scanned_at=now,
                )
                if entry.handle not in seen_handles:
                    seen_handles.add(entry.handle)
                    matched_findings.append(
                        LeakFinding(
                            handle=entry.handle,
                            site_name=entry.site_name,
                            source="email_alert",
                            severity="critical",
                            summary=(
                                f"Alert {alert.alert_id_hash} ({alert.alert_type}) matched domains: "
                                + ", ".join(hit_domains)
                            ),
                            issues=["breach_alerted"],
                        )
                    )
    return matched_findings
