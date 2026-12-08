"""Zero-knowledge Identity Shield: exposure correlation, spam-call defense & broker opt-out workflows.

Security boundary:
- Personal identity assets (full name, phone numbers, email addresses, street address)
  are read exclusively from the encrypted LocalEncryptedVault inside trusted local Python.
- Every sensitive value and phone/name variant is registered in RedactionFirewall.
- All returned reports, plans, exposures, and MCP/CLI/dashboard summaries contain ONLY
  masked labels, opaque IDs, and scrubbed non-PII metadata.
- Formal CCPA/GDPR deletion letters and opt-out form fields are written only to local
  0o600 files or an auto-clearing EphemeralClipboard — NEVER returned to an LLM.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import email
import email.policy
import hashlib
import html
import mailbox
import pathlib
import re
import secrets
from html.parser import HTMLParser
from typing import Any, Literal, Optional
from urllib.parse import urlparse

from .broker import DomainPinningError, SecretBroker, is_url_allowed
from .models import (
    BlindIdentityProfile,
    BrokerOptOutRecord,
    BrokerOptOutStatus,
    IdentityActionItem,
    IdentityDefenseChecklist,
    IdentityExposure,
    IdentityProfile,
    IdentityProtectionPlan,
    IdentityScanReport,
    PiiFieldType,
    SpamIncident,
    compute_identity_health_score,
    normalize_phone_digits,
    phone_redaction_variants,
    utc_now_iso,
)
from .vault.exporters import _write_file_atomic_0600


IdentityCopyField = Literal[
    "full_name",
    "phone_number",
    "email_address",
    "street_address",
    "city_state_zip",
    "ccpa_letter",
    "gdpr_letter",
]


@dataclass(frozen=True)
class DataBrokerEntry:
    broker_id: str
    name: str
    risk_tier: Literal["critical", "high", "medium"]
    opt_out_url: str
    allowed_domains: tuple[str, ...]
    typical_exposed_fields: tuple[PiiFieldType, ...]
    verification_method: str
    estimated_days: int
    recheck_days: int = 90
    spam_call_note: str = ""


# Curated directory of major people-search & data brokers linked to name+phone spam-call exposure.
DATA_BROKER_CATALOG: tuple[DataBrokerEntry, ...] = (
    DataBrokerEntry(
        broker_id="whitepages",
        name="Whitepages",
        risk_tier="critical",
        opt_out_url="https://www.whitepages.com/suppression-requests",
        allowed_domains=("whitepages.com",),
        typical_exposed_fields=("full_name", "phone_number", "home_address"),
        verification_method="automated_phone_call_pin",
        estimated_days=3,
        spam_call_note="Top public reverse-phone and name+phone lookup directory scraped by telemarketers.",
    ),
    DataBrokerEntry(
        broker_id="truepeoplesearch",
        name="TruePeopleSearch",
        risk_tier="critical",
        opt_out_url="https://www.truepeoplesearch.com/removal",
        allowed_domains=("truepeoplesearch.com",),
        typical_exposed_fields=("full_name", "phone_number", "email_address", "home_address"),
        verification_method="captcha_and_email_or_web",
        estimated_days=3,
        spam_call_note="Free high-volume people-search index frequently scraped for name + mobile number.",
    ),
    DataBrokerEntry(
        broker_id="fastpeoplesearch",
        name="FastPeopleSearch",
        risk_tier="critical",
        opt_out_url="https://www.fastpeoplesearch.com/removal",
        allowed_domains=("fastpeoplesearch.com",),
        typical_exposed_fields=("full_name", "phone_number", "email_address", "home_address"),
        verification_method="captcha_and_email_link",
        estimated_days=3,
        spam_call_note="Free reverse-phone & address aggregator widely used by cold-callers and scammers.",
    ),
    DataBrokerEntry(
        broker_id="usphonebook",
        name="USPhoneBook",
        risk_tier="critical",
        opt_out_url="https://www.usphonebook.com/opt-out",
        allowed_domains=("usphonebook.com",),
        typical_exposed_fields=("full_name", "phone_number", "home_address"),
        verification_method="captcha_and_email_link",
        estimated_days=3,
        spam_call_note="Phone-first directory directly linking mobile numbers to full names and cities.",
    ),
    DataBrokerEntry(
        broker_id="spokeo",
        name="Spokeo",
        risk_tier="critical",
        opt_out_url="https://www.spokeo.com/optout",
        allowed_domains=("spokeo.com",),
        typical_exposed_fields=("full_name", "phone_number", "email_address", "home_address"),
        verification_method="captcha_and_email_link",
        estimated_days=3,
        spam_call_note="Major consumer people-search broker linking phone, email, and social profiles.",
    ),
    DataBrokerEntry(
        broker_id="beenverified",
        name="BeenVerified",
        risk_tier="critical",
        opt_out_url="https://www.beenverified.com/app/optout/search",
        allowed_domains=("beenverified.com",),
        typical_exposed_fields=("full_name", "phone_number", "email_address", "home_address"),
        verification_method="email_verification_link",
        estimated_days=5,
        spam_call_note="Large background & phone directory feeding affiliated people-search properties.",
    ),
    DataBrokerEntry(
        broker_id="intelius",
        name="Intelius / PeopleConnect",
        risk_tier="critical",
        opt_out_url="https://suppression.peopleconnect.us/login",
        allowed_domains=("peopleconnect.us", "intelius.com"),
        typical_exposed_fields=("full_name", "phone_number", "email_address", "home_address"),
        verification_method="email_or_sms_portal",
        estimated_days=7,
        spam_call_note="PeopleConnect suppression hub covers Intelius, TruthFinder, Instant Checkmate, and US Search.",
    ),
    DataBrokerEntry(
        broker_id="radaris",
        name="Radaris",
        risk_tier="high",
        opt_out_url="https://radaris.com/control/privacy",
        allowed_domains=("radaris.com",),
        typical_exposed_fields=("full_name", "phone_number", "email_address", "home_address"),
        verification_method="web_form_and_email",
        estimated_days=7,
        spam_call_note="Aggregates public records, phone numbers, and professional profiles.",
    ),
    DataBrokerEntry(
        broker_id="peoplefinders",
        name="PeopleFinders",
        risk_tier="high",
        opt_out_url="https://www.peoplefinders.com/opt-out",
        allowed_domains=("peoplefinders.com",),
        typical_exposed_fields=("full_name", "phone_number", "home_address"),
        verification_method="captcha_and_email_link",
        estimated_days=5,
        spam_call_note="Long-running public records & phone lookup broker.",
    ),
    DataBrokerEntry(
        broker_id="nuwber",
        name="Nuwber",
        risk_tier="high",
        opt_out_url="https://nuwber.com/removal/link",
        allowed_domains=("nuwber.com",),
        typical_exposed_fields=("full_name", "phone_number", "email_address", "home_address"),
        verification_method="email_verification_link",
        estimated_days=5,
        spam_call_note="People-search site indexing phone numbers, addresses, and relatives.",
    ),
    DataBrokerEntry(
        broker_id="cyberbackgroundchecks",
        name="CyberBackgroundChecks",
        risk_tier="high",
        opt_out_url="https://www.cyberbackgroundchecks.com/removal",
        allowed_domains=("cyberbackgroundchecks.com",),
        typical_exposed_fields=("full_name", "phone_number", "email_address", "home_address"),
        verification_method="captcha_and_email_link",
        estimated_days=3,
        spam_call_note="Publishes phone numbers and addresses in unauthenticated search pages.",
    ),
    DataBrokerEntry(
        broker_id="mylife",
        name="MyLife",
        risk_tier="high",
        opt_out_url="https://www.mylife.com/ccpa/index.pubview",
        allowed_domains=("mylife.com",),
        typical_exposed_fields=("full_name", "phone_number", "email_address", "home_address"),
        verification_method="ccpa_web_form",
        estimated_days=14,
        spam_call_note="Reputation/background profile aggregator with CCPA/privacy deletion portal.",
    ),
    DataBrokerEntry(
        broker_id="lexisnexis",
        name="LexisNexis",
        risk_tier="high",
        opt_out_url="https://optout.lexisnexis.com/",
        allowed_domains=("lexisnexis.com",),
        typical_exposed_fields=("full_name", "phone_number", "home_address", "date_of_birth"),
        verification_method="portal_request_and_confirmation",
        estimated_days=30,
        spam_call_note="Upstream commercial identity broker; opting out reduces downstream re-scraping.",
    ),
    DataBrokerEntry(
        broker_id="acxiom",
        name="Acxiom",
        risk_tier="medium",
        opt_out_url="https://www.acxiom.com/optout/",
        allowed_domains=("acxiom.com",),
        typical_exposed_fields=("full_name", "phone_number", "email_address", "home_address"),
        verification_method="web_form_and_email",
        estimated_days=14,
        spam_call_note="Major marketing data broker supplying telemarketing & ad-targeting lists.",
    ),
)

DATA_BROKERS_BY_ID: dict[str, DataBrokerEntry] = {b.broker_id: b for b in DATA_BROKER_CATALOG}
TIER1_BROKER_IDS: list[str] = [b.broker_id for b in DATA_BROKER_CATALOG if b.risk_tier == "critical"]


@dataclass(frozen=True)
class DefensePortal:
    key: str
    title: str
    category: Literal["spam_defense", "sim_swap_defense", "credit_freeze", "aliasing"]
    portal_url: Optional[str]
    allowed_domains: tuple[str, ...]
    guidance: str


DEFENSE_PORTALS: dict[str, DefensePortal] = {
    "carrier_sim_lock_enabled": DefensePortal(
        key="carrier_sim_lock_enabled",
        title="Enable Carrier SIM-Swap / Number Transfer Lock & Account PIN",
        category="sim_swap_defense",
        portal_url="https://www.fcc.gov/consumers/guides/protecting-your-cell-phone-account",
        allowed_domains=("fcc.gov",),
        guidance=(
            "When scammers know both your full name and phone number, SIM-swap / port-out attacks are a primary risk. "
            "Enable Number Lock / Port-Out Freeze and a custom carrier account PIN (AT&T Wireless Account Lock, "
            "T-Mobile Account Takeover Protection, Verizon Number Lock), and migrate 2FA off SMS to an authenticator app or passkey."
        ),
    ),
    "carrier_spam_filter_enabled": DefensePortal(
        key="carrier_spam_filter_enabled",
        title="Enable Carrier STIR/SHAKEN Spam Call Filtering & OS Call Screening",
        category="spam_defense",
        portal_url="https://www.fcc.gov/call-blocking",
        allowed_domains=("fcc.gov",),
        guidance=(
            "Turn on free carrier-level spam blocking (T-Mobile Scam Shield, AT&T ActiveArmor, Verizon Call Filter) "
            "plus Silence Unknown Callers (iOS) or Call Screen (Android/Pixel) to cut spam calls immediately."
        ),
    ),
    "national_dnc_registered": DefensePortal(
        key="national_dnc_registered",
        title="Register Phone Number(s) on the FTC National Do Not Call Registry",
        category="spam_defense",
        portal_url="https://www.donotcall.gov/register.html",
        allowed_domains=("donotcall.gov",),
        guidance=(
            "Register your mobile/landline number at donotcall.gov (free, never expires) to stop legitimate "
            "telemarketers and establish a legal baseline to report unlawful robocalls."
        ),
    ),
    "credit_freeze_equifax": DefensePortal(
        key="credit_freeze_equifax",
        title="Place a Free Security Credit Freeze at Equifax",
        category="credit_freeze",
        portal_url="https://www.equifax.com/personal/credit-report-services/credit-freeze/",
        allowed_domains=("equifax.com",),
        guidance="Prevents criminals with leaked personal info from opening credit lines in your name (free by law).",
    ),
    "credit_freeze_experian": DefensePortal(
        key="credit_freeze_experian",
        title="Place a Free Security Credit Freeze at Experian",
        category="credit_freeze",
        portal_url="https://www.experian.com/freeze/center.html",
        allowed_domains=("experian.com",),
        guidance="Freeze your Experian credit file to block unauthorized credit checks and identity theft.",
    ),
    "credit_freeze_transunion": DefensePortal(
        key="credit_freeze_transunion",
        title="Place a Free Security Credit Freeze at TransUnion",
        category="credit_freeze",
        portal_url="https://www.transunion.com/credit-freeze",
        allowed_domains=("transunion.com",),
        guidance="Complete all three major bureau freezes by freezing your TransUnion credit file.",
    ),
    "phone_aliasing_enabled": DefensePortal(
        key="phone_aliasing_enabled",
        title="Use a Secondary / VoIP Alias Number for Retail, Loyalty & Forms",
        category="aliasing",
        portal_url=None,
        allowed_domains=(),
        guidance=(
            "Stop giving your primary mobile number to stores, sweepstakes, delivery apps, or non-critical signups. "
            "Route non-essential signups to a secondary VoIP/alias number so future merchant leaks don't hit your real phone."
        ),
    ),
    "email_aliasing_enabled": DefensePortal(
        key="email_aliasing_enabled",
        title="Use Per-Site Email Aliases for Non-Critical Accounts",
        category="aliasing",
        portal_url=None,
        allowed_domains=(),
        guidance=(
            "Use Hide My Email, SimpleLogin, or Firefox Relay aliases so data brokers cannot link all your accounts "
            "together via a single primary email address."
        ),
    ),
}


# High-PII site classification heuristics (maps compromised vault accounts to likely exposed PII classes)
_HIGH_PII_CATEGORIES: list[tuple[str, tuple[str, ...], tuple[PiiFieldType, ...]]] = [
    (
        "telecom",
        ("t-mobile", "tmobile", "verizon", "att.com", "at&t", "mintmobile", "xfinity", "comcast", "spectrum", "cox.com", "boostmobile", "cricketwireless", "usmobile", "telco", "wireless", "mobile"),
        ("full_name", "phone_number", "email_address", "home_address"),
    ),
    (
        "financial",
        ("bank", "chase", "wellsfargo", "bofa", "bankofamerica", "citi", "capitalone", "amex", "americanexpress", "discover", "paypal", "venmo", "coinbase", "fidelity", "schwab", "vanguard", "robinhood", "credit", "finance"),
        ("full_name", "phone_number", "email_address", "home_address", "financial"),
    ),
    (
        "healthcare",
        ("health", "medical", "clinic", "hospital", "pharmacy", "cvs", "walgreens", "kaiser", "uhc", "unitedhealth", "aetna", "cigna", "bluecross", "anthem", "mychart", "insurance"),
        ("full_name", "phone_number", "home_address", "date_of_birth"),
    ),
    (
        "ecommerce_delivery",
        ("amazon", "ebay", "walmart", "target", "bestbuy", "costco", "shopify", "etsy", "doordash", "ubereats", "instacart", "grubhub", "fedex", "ups.com", "usps", "shop", "store", "delivery", "retail"),
        ("full_name", "phone_number", "email_address", "home_address"),
    ),
    (
        "travel",
        ("airbnb", "uber", "lyft", "expedia", "booking", "marriott", "hilton", "delta", "united", "aa.com", "southwest", "airline", "hotel", "travel"),
        ("full_name", "phone_number", "email_address"),
    ),
]


_EMAIL_STRIP_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE_STRIP_RE = re.compile(r"(?:\+?\d[\d\s().-]{8,}\d)")
_SSN_STRIP_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_DOMAIN_RE = re.compile(r"\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{1,63})+)\b", re.IGNORECASE)

_IDENTITY_ALERT_KEYWORDS = (
    "dark web",
    "personal information",
    "personal data",
    "identity theft",
    "data breach",
    "security incident",
    "unauthorized access",
    "your information was found",
    "your phone number",
    "people search",
    "data broker",
    "opt-out",
    "opt out",
    "exposed on the dark web",
    "national public data",
    "breach notification",
)

_PII_FIELD_KEYWORDS: list[tuple[PiiFieldType, tuple[str, ...]]] = [
    ("full_name", ("full name", "your name", "first and last name", "name and phone", "name, phone", "name,", "legal name")),
    ("phone_number", ("phone number", "mobile number", "telephone", "cell number", "sms number", "phone")),
    ("email_address", ("email address", "e-mail address", "email")),
    ("home_address", ("home address", "mailing address", "physical address", "street address", "postal address", "zip code")),
    ("date_of_birth", ("date of birth", "birth date", "birthdate", "dob")),
    ("ssn", ("social security", "ssn", "taxpayer identification")),
    ("financial", ("credit card", "debit card", "bank account", "routing number", "payment card", "financial account")),
    ("credentials", ("password", "login credentials", "username and password")),
]

_IGNORED_ALERT_DOMAINS = {
    "google.com",
    "accounts.google.com",
    "myaccount.google.com",
    "support.google.com",
    "mail.google.com",
    "gstatic.com",
    "googleapis.com",
    "w3.org",
    "schema.org",
}


class _HtmlTextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self._parts: list[str] = []

    def handle_data(self, data: str) -> None:
        self._parts.append(data)

    def text(self) -> str:
        return " ".join(self._parts)


def _html_to_text(raw_html: str) -> str:
    parser = _HtmlTextExtractor()
    parser.feed(raw_html)
    parser.close()
    return html.unescape(parser.text())


def _parse_iso_dt(raw: Optional[str]) -> Optional[datetime]:
    if not raw:
        return None
    s = raw.strip()
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _classify_high_pii_site(site_name: str, domains: list[str]) -> Optional[tuple[str, tuple[PiiFieldType, ...]]]:
    haystack = " ".join([site_name.lower(), *(d.lower() for d in domains)])
    for cat_name, tokens, fields in _HIGH_PII_CATEGORIES:
        if any(tok in haystack for tok in tokens):
            return cat_name, fields
    return None


def _match_profile_pii_in_text(text: str, profile: Optional[IdentityProfile]) -> list[PiiFieldType]:
    """Locally test whether any encrypted IdentityProfile PII appears in alert text (zero PII returned)."""
    if profile is None or not text:
        return []
    matched: list[PiiFieldType] = []
    lowered = text.lower()
    text_digits = normalize_phone_digits(text)

    for nm in [profile.full_name, *profile.aliases]:
        clean = nm.strip().lower()
        if len(clean) >= 4 and clean in lowered:
            if "full_name" not in matched:
                matched.append("full_name")
            break

    for ph in profile.phone_numbers:
        d = normalize_phone_digits(ph)
        ten = d[-10:] if len(d) >= 10 else d
        if len(ten) >= 7 and (ten in text_digits or any(v in text for v in phone_redaction_variants(ph))):
            if "phone_number" not in matched:
                matched.append("phone_number")
            break

    for addr in profile.email_addresses:
        clean_e = addr.strip().lower()
        if clean_e and clean_e in lowered:
            if "email_address" not in matched:
                matched.append("email_address")
            break

    if profile.street_address.strip() and len(profile.street_address.strip()) >= 5:
        if profile.street_address.strip().lower() in lowered:
            if "home_address" not in matched:
                matched.append("home_address")

    return matched


class IdentityAlertParser:
    """Parses dark-web, data-broker, and identity-breach alerts locally while stripping ALL PII."""

    @staticmethod
    def parse_alert_text(
        raw_text: str,
        profile: Optional[IdentityProfile] = None,
        *,
        subject: str = "",
        seed_id: Optional[str] = None,
    ) -> Optional[IdentityExposure]:
        combined = f"{subject}\n{raw_text}".strip()
        if not combined:
            return None
        lowered = combined.lower()

        if not any(kw in lowered for kw in _IDENTITY_ALERT_KEYWORDS):
            return None

        # Locally check which PII fields are explicitly mentioned or match the user's encrypted profile
        fields: list[PiiFieldType] = []
        for field_type, keywords in _PII_FIELD_KEYWORDS:
            if any(kw in lowered for kw in keywords):
                fields.append(field_type)
        for direct_hit in _match_profile_pii_in_text(combined, profile):
            if direct_hit not in fields:
                fields.append(direct_hit)

        # Strip ALL raw emails, phone numbers, and SSNs before extracting any domain/source metadata!
        scrubbed = _EMAIL_STRIP_RE.sub(" ", combined)
        scrubbed = _SSN_STRIP_RE.sub(" ", scrubbed)
        scrubbed = _PHONE_STRIP_RE.sub(" ", scrubbed)
        if profile is not None:
            for pii_val in profile.iter_sensitive_values():
                if pii_val in scrubbed:
                    scrubbed = scrubbed.replace(pii_val, " ")

        # Detect known data broker match first
        matched_broker: Optional[DataBrokerEntry] = None
        scrubbed_lower = scrubbed.lower()
        for broker in DATA_BROKER_CATALOG:
            if broker.name.lower() in scrubbed_lower or any(dom in scrubbed_lower for dom in broker.allowed_domains):
                matched_broker = broker
                break

        source_domain: Optional[str] = None
        if matched_broker is not None:
            source_domain = matched_broker.allowed_domains[0]
        else:
            for m in _DOMAIN_RE.finditer(scrubbed):
                dom = m.group(1).lower().strip(".")
                tld = dom.rsplit(".", 1)[-1]
                if tld.isdigit() or tld in {"png", "jpg", "jpeg", "gif", "css", "js", "html", "htm", "eml"}:
                    continue
                if dom in _IGNORED_ALERT_DOMAINS or any(dom.endswith("." + ign) for ign in _IGNORED_ALERT_DOMAINS):
                    continue
                source_domain = dom
                break

        if matched_broker is not None:
            source_type: Literal["data_broker", "dark_web_alert", "breach_email"] = "data_broker"
            source_name = matched_broker.name
        elif "dark web" in lowered:
            source_type = "dark_web_alert"
            source_name = f"Dark Web Report ({source_domain})" if source_domain else "Dark Web Monitoring Alert"
        else:
            source_type = "breach_email"
            source_name = f"Breach Notification ({source_domain})" if source_domain else "Identity Breach Notification"

        if not fields:
            fields = list(matched_broker.typical_exposed_fields) if matched_broker else ["full_name", "phone_number"]

        if any(f in fields for f in ("ssn", "financial", "date_of_birth")) or (
            "full_name" in fields and "phone_number" in fields
        ):
            severity: Literal["critical", "high", "medium", "low"] = "critical"
        elif any(f in fields for f in ("phone_number", "home_address")):
            severity = "high"
        else:
            severity = "medium"

        id_seed = (seed_id or f"{source_type}|{source_name}|{','.join(sorted(fields))}").encode("utf-8")
        exp_id = f"exp_{hashlib.sha256(id_seed).hexdigest()[:12]}"

        fields_label = ", ".join(fields)
        return IdentityExposure(
            exposure_id=exp_id,
            source_type=source_type,
            source_name=source_name,
            source_domain=source_domain,
            broker_id=matched_broker.broker_id if matched_broker else None,
            exposed_fields=fields,
            severity=severity,
            status="open",
            summary=f"Detected {source_type.replace('_', ' ')} exposing [{fields_label}] via {source_name}.",
        )

    @classmethod
    def parse_eml_bytes(
        cls,
        raw: bytes,
        profile: Optional[IdentityProfile] = None,
    ) -> Optional[IdentityExposure]:
        msg = email.message_from_bytes(raw, policy=email.policy.default)
        subject = str(msg.get("Subject") or "")
        message_id = str(msg.get("Message-ID") or "")

        chunks: list[str] = []
        if msg.is_multipart():
            for part in msg.walk():
                ctype = part.get_content_type()
                if ctype in ("text/plain", "text/html"):
                    try:
                        txt = part.get_content()
                        if not isinstance(txt, str):
                            raw_b = part.get_payload(decode=True)
                            txt = bytes(raw_b).decode("utf-8", errors="replace") if raw_b else ""
                    except Exception:
                        txt = ""
                    if txt:
                        chunks.append(_html_to_text(txt) if ctype == "text/html" else txt)
        else:
            try:
                txt = msg.get_content()
                if not isinstance(txt, str):
                    raw_b = msg.get_payload(decode=True)
                    txt = bytes(raw_b).decode("utf-8", errors="replace") if raw_b else ""
            except Exception:
                txt = ""
            if txt:
                chunks.append(_html_to_text(txt) if msg.get_content_type() == "text/html" else txt)

        return cls.parse_alert_text(
            "\n".join(chunks),
            profile=profile,
            subject=subject,
            seed_id=message_id or None,
        )

    @classmethod
    def scan_directory(
        cls,
        alerts_dir: str | pathlib.Path,
        profile: Optional[IdentityProfile] = None,
    ) -> list[IdentityExposure]:
        root = pathlib.Path(alerts_dir)
        if not root.exists():
            return []
        found: dict[str, IdentityExposure] = {}
        for eml_file in sorted(root.rglob("*.eml")):
            try:
                exp = cls.parse_eml_bytes(eml_file.read_bytes(), profile=profile)
                if exp is not None:
                    found[exp.exposure_id] = exp
            except Exception:
                continue
        for mbox_file in sorted(root.rglob("*.mbox")):
            try:
                box = mailbox.mbox(str(mbox_file))
                try:
                    for message in box:
                        exp = cls.parse_eml_bytes(message.as_bytes(), profile=profile)
                        if exp is not None:
                            found[exp.exposure_id] = exp
                finally:
                    box.close()
            except Exception:
                continue
        return list(found.values())


def get_broker_entry(broker_id: str) -> DataBrokerEntry:
    key = str(broker_id or "").strip().lower()
    entry = DATA_BROKERS_BY_ID.get(key)
    if entry is None:
        valid = ", ".join(sorted(DATA_BROKERS_BY_ID.keys()))
        raise ValueError(f"Unknown data broker '{broker_id}'. Supported brokers: {valid}")
    return entry


def assert_broker_url_allowed(broker_entry: DataBrokerEntry, url: str) -> None:
    if not is_url_allowed(url, list(broker_entry.allowed_domains), allow_localhost=False):
        raise DomainPinningError(
            f"Refused to open unpinned URL '{url}' for broker '{broker_entry.broker_id}' "
            f"(allowed: {list(broker_entry.allowed_domains)})."
        )


def generate_deletion_request_letter(
    profile: IdentityProfile,
    broker_entry: DataBrokerEntry,
    *,
    framework: Literal["ccpa", "gdpr"] = "ccpa",
    output_path: Optional[str | pathlib.Path] = None,
) -> tuple[str, dict[str, Any]]:
    """TRUSTED ZONE ONLY: render a CCPA/CPRA or GDPR Art. 17 deletion letter locally.

    Returns ``(trusted_letter_text, blind_summary)``. Never pass ``trusted_letter_text``
    to any LLM or MCP wire output — write it to a 0o600 file or EphemeralClipboard only.
    """
    if not profile.to_blind_view().configured:
        raise ValueError(
            "Identity profile is not configured yet. Run 'vault-sentinel identity setup' locally first."
        )

    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    included_fields: list[PiiFieldType] = []
    id_lines: list[str] = []

    if profile.full_name.strip():
        included_fields.append("full_name")
        id_lines.append(f"- Full Name: {profile.full_name.strip()}")
    if profile.aliases:
        clean_aliases = [a.strip() for a in profile.aliases if a.strip()]
        if clean_aliases:
            id_lines.append(f"- Known Aliases: {', '.join(clean_aliases)}")
    if profile.phone_numbers:
        clean_phones = [p.strip() for p in profile.phone_numbers if p.strip()]
        if clean_phones:
            included_fields.append("phone_number")
            id_lines.append(f"- Phone Number(s): {', '.join(clean_phones)}")
    if profile.email_addresses:
        clean_emails = [e.strip() for e in profile.email_addresses if e.strip()]
        if clean_emails:
            included_fields.append("email_address")
            id_lines.append(f"- Email Address(es): {', '.join(clean_emails)}")
    addr_parts = [
        p.strip()
        for p in (profile.street_address, profile.city, profile.state_region, profile.postal_code)
        if p.strip()
    ]
    if addr_parts:
        included_fields.append("home_address")
        id_lines.append(f"- Address: {', '.join(addr_parts)}")

    id_block = "\n".join(id_lines)
    if framework == "gdpr":
        subject_line = f"GDPR Article 17 Right to Erasure & Objection to Processing — {broker_entry.name}"
        legal_body = (
            f"Pursuant to Articles 17 and 21 of the General Data Protection Regulation (GDPR), "
            f"I hereby request the immediate erasure of all personal data that {broker_entry.name} "
            f"holds, publishes, shares, or sells regarding me, and I object to any further processing "
            f"or profiling of my personal data for marketing or directory publication."
        )
        deadline_note = "Please confirm completion within one month as required under GDPR Article 12(3)."
    else:
        subject_line = f"CCPA/CPRA Request to Delete & Do Not Sell or Share Personal Information — {broker_entry.name}"
        legal_body = (
            f"Pursuant to the California Consumer Privacy Act (CCPA), as amended by the California Privacy "
            f"Rights Act (CPRA), and applicable US state consumer privacy laws, I hereby exercise my right "
            f"to:\n"
            f"1. Delete all personal information collected, maintained, published, or inferred about me;\n"
            f"2. Opt out of the sale or sharing of my personal information (Do Not Sell or Share); and\n"
            f"3. Direct your service providers and downstream data partners to delete my personal information "
            f"and suppress it from future re-ingestion."
        )
        deadline_note = "Please confirm completion within 45 days as required by applicable privacy law."

    letter_text = (
        f"Date: {today}\n"
        f"To: Privacy & Compliance Team, {broker_entry.name}\n"
        f"Opt-Out Portal: {broker_entry.opt_out_url}\n"
        f"Subject: {subject_line}\n\n"
        f"Dear Privacy Compliance Team,\n\n"
        f"{legal_body}\n\n"
        f"Identifying Information (Provided Strictly for Record Location & Suppression):\n"
        f"{id_block}\n\n"
        f"Do not use the identifying details provided in this request for any purpose other than "
        f"locating, deleting, and permanently suppressing my records from public listings and data feeds.\n\n"
        f"{deadline_note}\n\n"
        f"Sincerely,\n"
        f"{profile.full_name.strip() or 'Data Subject'}\n"
    )

    written_path: Optional[str] = None
    if output_path is not None:
        dest = pathlib.Path(output_path)
        _write_file_atomic_0600(dest, letter_text.encode("utf-8"))
        written_path = str(dest)

    blind_summary = {
        "broker_id": broker_entry.broker_id,
        "broker_name": broker_entry.name,
        "opt_out_url": broker_entry.opt_out_url,
        "framework": framework,
        "included_fields": included_fields,
        "written_path": written_path,
        "character_count": len(letter_text),
    }
    return letter_text, blind_summary


class IdentityShieldService:
    """Zero-knowledge identity exposure scanner, spam-call triager & opt-out coordinator."""

    def __init__(self, broker: SecretBroker) -> None:
        self.broker = broker

    def _merge_broker_records(self, state: IdentityState) -> list[dict[str, Any]]:
        now = datetime.now(timezone.utc)
        rows: list[dict[str, Any]] = []
        for entry in DATA_BROKER_CATALOG:
            rec = state.broker_opt_outs.get(entry.broker_id)
            status: BrokerOptOutStatus = rec.status if rec else "unverified"
            recheck_due = False
            if rec and rec.status == "removed" and rec.recheck_after:
                due_dt = _parse_iso_dt(rec.recheck_after)
                if due_dt is not None and now >= due_dt:
                    status = "recheck_due"
                    recheck_due = True
            rows.append(
                {
                    "broker_id": entry.broker_id,
                    "name": entry.name,
                    "risk_tier": entry.risk_tier,
                    "opt_out_url": entry.opt_out_url,
                    "allowed_domains": list(entry.allowed_domains),
                    "typical_exposed_fields": list(entry.typical_exposed_fields),
                    "verification_method": entry.verification_method,
                    "estimated_days": entry.estimated_days,
                    "spam_call_note": entry.spam_call_note,
                    "status": status,
                    "recheck_due": recheck_due,
                    "started_at": rec.started_at if rec else None,
                    "completed_at": rec.completed_at if rec else None,
                    "recheck_after": rec.recheck_after if rec else None,
                    "notes": rec.notes if rec else "",
                }
            )
        return rows

    def get_blind_status(self) -> dict[str, Any]:
        state = self.broker.vault.get_identity_state()
        profile_view = (
            state.profile.to_blind_view() if state.profile is not None else BlindIdentityProfile()
        )
        brokers = self._merge_broker_records(state)
        brokers_removed = sum(1 for b in brokers if b["status"] in ("removed", "not_listed"))
        score = compute_identity_health_score(state, tier1_broker_ids=TIER1_BROKER_IDS)

        exposures_sorted = sorted(
            state.exposures.values(),
            key=lambda e: (
                0 if e.status in ("open", "in_progress") else 1,
                {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(e.severity, 4),
                e.source_name.lower(),
            ),
        )
        defenses_dict = state.defenses.model_dump()
        defense_items = [
            {
                "key": key,
                "title": portal.title,
                "category": portal.category,
                "enabled": bool(defenses_dict.get(key, False)),
                "portal_url": portal.portal_url,
                "guidance": portal.guidance,
            }
            for key, portal in DEFENSE_PORTALS.items()
        ]
        payload = {
            "identity_score": score,
            "profile": profile_view.model_dump(),
            "defenses": defenses_dict,
            "defense_items": defense_items,
            "open_exposures": sum(1 for e in exposures_sorted if e.status in ("open", "in_progress")),
            "total_exposures": len(exposures_sorted),
            "exposures": [e.model_dump() for e in exposures_sorted],
            "spam_incidents_count": len(state.spam_incidents),
            "spam_incidents": [s.model_dump() for s in state.spam_incidents[-25:]],
            "brokers_removed": brokers_removed,
            "brokers_total": len(brokers),
            "brokers": brokers,
            "last_scanned_at": state.last_scanned_at,
        }
        return self.broker.sanitize_for_llm(payload, context="identity.status")

    def set_profile(self, profile: IdentityProfile) -> BlindIdentityProfile:
        view = self.broker.vault.set_identity_profile(profile)
        self.broker.sync_firewall()
        self.broker.audit_log.log_event(
            "identity.profile_updated",
            details={
                "configured": view.configured,
                "phones_count": len(view.phones_masked),
                "emails_count": len(view.emails_masked),
                "has_address": bool(view.address_masked),
            },
        )
        return BlindIdentityProfile.model_validate(
            self.broker.sanitize_for_llm(view.model_dump(), context="identity.set_profile")
        )

    def scan_identity(
        self,
        *,
        alerts_dir: Optional[str | pathlib.Path] = None,
    ) -> IdentityScanReport:
        """Correlate encrypted vault breaches, high-PII accounts, alert emails, and broker rechecks."""
        state = self.broker.vault.get_identity_state()
        profile = state.profile
        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()
        warnings: list[str] = []
        new_exposures = 0

        protected_emails = {
            e.strip().lower() for e in (profile.email_addresses if profile else []) if e.strip()
        }
        protected_phone_tails = {
            normalize_phone_digits(p)[-10:]
            for p in (profile.phone_numbers if profile else [])
            if len(normalize_phone_digits(p)) >= 7
        }

        def _upsert_exposure(exp: IdentityExposure) -> None:
            nonlocal new_exposures
            existing = state.exposures.get(exp.exposure_id)
            if existing is None:
                state.exposures[exp.exposure_id] = exp
                new_exposures += 1
            else:
                if existing.status in ("mitigated", "dismissed"):
                    return
                existing.exposed_fields = sorted(
                    set(existing.exposed_fields) | set(exp.exposed_fields)
                )  # type: ignore[assignment]
                existing.severity = exp.severity
                existing.summary = exp.summary
                existing.updated_at = now_iso

        # Lane 1: Correlate vault credentials against protected PII & high-PII site categories
        phone_username_sites = 0
        email_username_counts: dict[str, int] = {}
        active_cred_exp_ids: set[str] = set()

        for entry in self.broker.vault.iter_trusted_entries():
            uname_low = entry.username.strip().lower()
            uname_digits = normalize_phone_digits(entry.username)
            uname_phone_tail = uname_digits[-10:] if len(uname_digits) >= 7 else ""

            matches_email = bool(uname_low and uname_low in protected_emails)
            matches_phone = bool(uname_phone_tail and uname_phone_tail in protected_phone_tails)
            if matches_phone:
                phone_username_sites += 1
            if uname_low and "@" in uname_low:
                email_username_counts[uname_low] = email_username_counts.get(uname_low, 0) + 1

            if entry.compromised:
                cat_match = _classify_high_pii_site(entry.site_name, entry.allowed_domains)
                fields: list[PiiFieldType] = ["credentials"]
                if matches_email or "@" in uname_low:
                    fields.append("email_address")
                if matches_phone:
                    fields.append("phone_number")
                if cat_match is not None:
                    cat_name, cat_fields = cat_match
                    for cf in cat_fields:
                        if cf not in fields:
                            fields.append(cf)
                else:
                    cat_name = "account"

                if matches_email or matches_phone or cat_match is not None:
                    exp_id = f"exp_cred_{entry.handle}"
                    active_cred_exp_ids.add(exp_id)
                    sev: Literal["critical", "high", "medium", "low"] = (
                        "critical"
                        if ("phone_number" in fields and "full_name" in fields) or "financial" in fields
                        else "high"
                    )
                    summary = (
                        f"Compromised {cat_name} account '{entry.site_name}' ({entry.handle}) "
                        f"exposes likely PII classes [{', '.join(fields)}]."
                    )
                    _upsert_exposure(
                        IdentityExposure(
                            exposure_id=exp_id,
                            source_type="credential_breach",
                            source_name=entry.site_name,
                            source_domain=entry.allowed_domains[0] if entry.allowed_domains else None,
                            exposed_fields=fields,
                            severity=sev,
                            status="open",
                            summary=summary,
                            related_handle=entry.handle,
                        )
                    )

        # Auto-mitigate credential_breach exposures once the underlying credential has been rotated clean
        for exp_id, exp in state.exposures.items():
            if exp.source_type == "credential_breach" and exp.status == "open" and exp_id not in active_cred_exp_ids:
                exp.status = "mitigated"
                exp.updated_at = now_iso

        # Detect large PII blast radius (primary phone or primary email reused across many accounts)
        if phone_username_sites >= 3:
            _upsert_exposure(
                IdentityExposure(
                    exposure_id="exp_blast_phone_reuse",
                    source_type="pii_blast_radius",
                    source_name="Primary Phone Number Blast Radius",
                    exposed_fields=["phone_number"],
                    severity="medium",
                    status="open",
                    summary=(
                        f"Your protected phone number is used as login identifier across {phone_username_sites} "
                        "vault accounts; any single merchant breach exposes it to spam callers."
                    ),
                )
            )
        if email_username_counts and max(email_username_counts.values()) >= 15 and not state.defenses.email_aliasing_enabled:
            max_reuse = max(email_username_counts.values())
            _upsert_exposure(
                IdentityExposure(
                    exposure_id="exp_blast_email_reuse",
                    source_type="pii_blast_radius",
                    source_name="Primary Email Blast Radius",
                    exposed_fields=["email_address"],
                    severity="medium",
                    status="open",
                    summary=(
                        f"A single email address is reused across {max_reuse} vault accounts, making "
                        "cross-breach profile stitching easier for data brokers."
                    ),
                )
            )

        # Lane 2: Local dark-web / data-broker / breach alert directory scan
        if alerts_dir is not None:
            dir_exposures = IdentityAlertParser.scan_directory(alerts_dir, profile=profile)
            for exp in dir_exposures:
                _upsert_exposure(exp)

        # Lane 3: Check 90-day re-scrape recheck timers on previously removed data brokers
        recheck_due_count = 0
        for bid, rec in state.broker_opt_outs.items():
            if rec.status == "removed" and rec.recheck_after:
                due_dt = _parse_iso_dt(rec.recheck_after)
                if due_dt is not None and now >= due_dt:
                    rec.status = "recheck_due"
                    recheck_due_count += 1
                    broker_meta = DATA_BROKERS_BY_ID.get(bid)
                    _upsert_exposure(
                        IdentityExposure(
                            exposure_id=f"exp_recheck_{bid}",
                            source_type="data_broker",
                            source_name=rec.broker_name,
                            source_domain=broker_meta.allowed_domains[0] if broker_meta else None,
                            broker_id=bid,
                            exposed_fields=list(broker_meta.typical_exposed_fields) if broker_meta else ["full_name", "phone_number"],
                            severity="high",
                            status="open",
                            summary=(
                                f"90-day recheck due for {rec.broker_name}: people-search brokers frequently "
                                "re-scrape and re-publish removed listings."
                            ),
                        )
                    )

        if profile is None or not profile.to_blind_view().configured:
            warnings.append(
                "Identity profile is not configured yet. Run 'vault-sentinel identity setup' locally "
                "so the scanner can correlate your protected phone/email/name and enable zero-knowledge opt-out autofill."
            )

        state.last_scanned_at = now_iso
        self.broker.vault.save_identity_state(state)

        score = compute_identity_health_score(state, tier1_broker_ids=TIER1_BROKER_IDS)
        open_list = [e for e in state.exposures.values() if e.status in ("open", "in_progress")]

        self.broker.audit_log.log_event(
            "identity.scan_completed",
            details={
                "identity_score": score,
                "open_exposures": len(open_list),
                "new_exposures": new_exposures,
                "recheck_due_brokers": recheck_due_count,
                "spam_incidents": len(state.spam_incidents),
            },
        )

        report = IdentityScanReport(
            scanned_at=now_iso,
            identity_score=score,
            profile_configured=bool(profile is not None and profile.to_blind_view().configured),
            open_exposures=len(open_list),
            new_exposures=new_exposures,
            recheck_due_brokers=recheck_due_count,
            spam_incidents_count=len(state.spam_incidents),
            exposures=sorted(
                state.exposures.values(),
                key=lambda e: ({"critical": 0, "high": 1, "medium": 2, "low": 3}.get(e.severity, 4), e.source_name),
            ),
            warnings=warnings,
        )
        scrubbed = self.broker.sanitize_for_llm(report.model_dump(), context="identity.scan_report")
        return IdentityScanReport.model_validate(scrubbed)

    def log_spam_incident(
        self,
        *,
        channel: Literal["phone_call", "sms_smishing", "voicemail", "email_phishing"] = "phone_call",
        caller_known_pii: Optional[list[PiiFieldType]] = None,
        impersonated_org: str = "",
        caller_last4: str = "",
        notes: str = "",
    ) -> dict[str, Any]:
        state = self.broker.vault.get_identity_state()
        known = list(dict.fromkeys(caller_known_pii or ["full_name", "phone_number"]))
        # Store strictly last 4 digits of caller ID (never personal numbers)
        clean_last4 = normalize_phone_digits(caller_last4)[-4:] if caller_last4 else ""
        safe_org = str(self.broker.sanitize_for_llm(impersonated_org.strip()[:80], context="identity.spam_org"))
        safe_notes = str(self.broker.sanitize_for_llm(notes.strip()[:240], context="identity.spam_notes"))

        incident = SpamIncident(
            incident_id=f"spam_{secrets.token_hex(5)}",
            channel=channel,
            caller_known_pii=known,
            impersonated_org=safe_org,
            caller_last4=clean_last4,
            notes=safe_notes,
        )
        state.spam_incidents.append(incident)

        # Create/update a live spam_call_signal exposure so triage immediately elevates defenses & Tier-1 brokers
        if any(f in known for f in ("full_name", "phone_number", "home_address", "ssn", "financial")):
            exp_id = "exp_spam_name_phone_leak"
            existing = state.exposures.get(exp_id)
            merged_fields = sorted(set(known) | (set(existing.exposed_fields) if existing else set()))
            count = len(state.spam_incidents)
            sev: Literal["critical", "high", "medium", "low"] = (
                "critical"
                if ("full_name" in merged_fields and "phone_number" in merged_fields)
                or any(f in merged_fields for f in ("home_address", "ssn", "financial"))
                else "high"
            )
            state.exposures[exp_id] = IdentityExposure(
                exposure_id=exp_id,
                source_type="spam_call_signal",
                source_name="Active Spam / Social-Engineering Targeting",
                exposed_fields=merged_fields,  # type: ignore[arg-type]
                severity=sev,
                status="open",
                summary=(
                    f"{count} spam/scam contact(s) logged where callers knew [{', '.join(merged_fields)}]. "
                    "Primary root causes are public people-search brokers (Whitepages, TruePeopleSearch, "
                    "FastPeopleSearch, USPhoneBook, Spokeo, BeenVerified, Intelius) and breached merchant/telecom accounts."
                ),
                detected_at=existing.detected_at if existing else utc_now_iso(),
                updated_at=utc_now_iso(),
            )

        self.broker.vault.save_identity_state(state)
        score = compute_identity_health_score(state, tier1_broker_ids=TIER1_BROKER_IDS)
        self.broker.audit_log.log_event(
            "identity.spam_logged",
            details={
                "incident_id": incident.incident_id,
                "channel": channel,
                "caller_known_pii": known,
                "impersonated_org": safe_org,
            },
        )
        return self.broker.sanitize_for_llm(
            {
                "incident": incident.model_dump(),
                "total_spam_incidents": len(state.spam_incidents),
                "identity_score": score,
            },
            context="identity.log_spam",
        )

    def parse_and_record_alert(
        self,
        raw_content: str | bytes,
        *,
        subject: str = "",
    ) -> dict[str, Any]:
        state = self.broker.vault.get_identity_state()
        if isinstance(raw_content, bytes):
            exp = IdentityAlertParser.parse_eml_bytes(raw_content, profile=state.profile)
        else:
            exp = IdentityAlertParser.parse_alert_text(raw_content, profile=state.profile, subject=subject)

        if exp is None:
            return {"detected": False, "exposure": None}

        state.exposures[exp.exposure_id] = exp
        if exp.broker_id and exp.broker_id in DATA_BROKERS_BY_ID:
            b = DATA_BROKERS_BY_ID[exp.broker_id]
            existing_rec = state.broker_opt_outs.get(b.broker_id)
            if existing_rec is None or existing_rec.status in ("unverified", "not_listed"):
                state.broker_opt_outs[b.broker_id] = BrokerOptOutRecord(
                    broker_id=b.broker_id,
                    broker_name=b.name,
                    status="listed",
                    opt_out_url=b.opt_out_url,
                    verification_method=b.verification_method,
                )

        self.broker.vault.save_identity_state(state)
        score = compute_identity_health_score(state, tier1_broker_ids=TIER1_BROKER_IDS)
        self.broker.audit_log.log_event(
            "identity.alert_parsed",
            details={
                "exposure_id": exp.exposure_id,
                "source_type": exp.source_type,
                "exposed_fields": exp.exposed_fields,
                "broker_id": exp.broker_id,
            },
        )
        return self.broker.sanitize_for_llm(
            {
                "detected": True,
                "exposure": exp.model_dump(),
                "identity_score": score,
            },
            context="identity.parse_alert",
        )

    def update_broker_status(
        self,
        broker_id: str,
        status: BrokerOptOutStatus,
        *,
        notes: str = "",
    ) -> dict[str, Any]:
        entry = get_broker_entry(broker_id)
        state = self.broker.vault.get_identity_state()
        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()
        safe_notes = str(self.broker.sanitize_for_llm(notes.strip()[:240], context="identity.broker_notes"))

        rec = state.broker_opt_outs.get(entry.broker_id) or BrokerOptOutRecord(
            broker_id=entry.broker_id,
            broker_name=entry.name,
            opt_out_url=entry.opt_out_url,
            verification_method=entry.verification_method,
        )
        rec.status = status
        if status == "opt_out_in_progress" and not rec.started_at:
            rec.started_at = now_iso
        if status in ("removed", "not_listed"):
            rec.completed_at = now_iso
            rec.recheck_after = (
                (now + timedelta(days=entry.recheck_days)).isoformat()
                if status == "removed"
                else None
            )
        if safe_notes:
            rec.notes = safe_notes
        state.broker_opt_outs[entry.broker_id] = rec

        # Sync any exposure referencing this broker
        for exp in state.exposures.values():
            if exp.broker_id == entry.broker_id:
                if status in ("removed", "not_listed"):
                    exp.status = "mitigated"
                elif status in ("opt_out_in_progress", "verification_pending"):
                    exp.status = "in_progress"
                else:
                    exp.status = "open"
                exp.updated_at = now_iso

        self.broker.vault.save_identity_state(state)
        score = compute_identity_health_score(state, tier1_broker_ids=TIER1_BROKER_IDS)
        self.broker.audit_log.log_event(
            "identity.broker_updated",
            details={"broker_id": entry.broker_id, "status": status, "identity_score": score},
        )
        return self.broker.sanitize_for_llm(
            {
                "broker": rec.model_dump(),
                "identity_score": score,
            },
            context="identity.broker_update",
        )

    def update_defenses(self, updates: dict[str, bool]) -> dict[str, Any]:
        state = self.broker.vault.get_identity_state()
        valid_keys = set(DEFENSE_PORTALS.keys())
        changed: dict[str, bool] = {}
        for k, v in updates.items():
            if k not in valid_keys:
                raise ValueError(f"Unknown defense flag '{k}'. Valid flags: {sorted(valid_keys)}")
            setattr(state.defenses, k, bool(v))
            changed[k] = bool(v)
        state.defenses.updated_at = utc_now_iso()
        self.broker.vault.save_identity_state(state)
        score = compute_identity_health_score(state, tier1_broker_ids=TIER1_BROKER_IDS)
        self.broker.audit_log.log_event(
            "identity.defenses_updated",
            details={"changed": changed, "identity_score": score},
        )
        return self.broker.sanitize_for_llm(
            {
                "defenses": state.defenses.model_dump(),
                "identity_score": score,
            },
            context="identity.defenses_update",
        )

    def resolve_profile_field_for_clipboard(
        self,
        field: Literal[
            "full_name",
            "phone_number",
            "email_address",
            "street_address",
            "city_state_zip",
            "ccpa_letter",
            "gdpr_letter",
        ],
        *,
        broker_id: Optional[str] = None,
    ) -> tuple[str, str]:
        """TRUSTED LOCAL CLIPBOARD ONLY: resolve an encrypted PII field without returning it to LLM."""
        profile = self.broker.vault.get_trusted_identity_profile()
        if profile is None or not profile.to_blind_view().configured:
            raise ValueError(
                "Identity profile is not configured yet. Run 'vault-sentinel identity setup' locally first."
            )

        if field == "full_name":
            val = profile.full_name.strip()
            if not val:
                raise ValueError("No full_name configured in identity profile.")
            return val, "full name"
        if field == "phone_number":
            phones = [p.strip() for p in profile.phone_numbers if p.strip()]
            if not phones:
                raise ValueError("No phone_numbers configured in identity profile.")
            return phones[0], "phone number"
        if field == "email_address":
            emails = [e.strip() for e in profile.email_addresses if e.strip()]
            if not emails:
                raise ValueError("No email_addresses configured in identity profile.")
            return emails[0], "email address"
        if field == "street_address":
            val = profile.street_address.strip()
            if not val:
                raise ValueError("No street_address configured in identity profile.")
            return val, "street address"
        if field == "city_state_zip":
            parts = [p.strip() for p in (profile.city, profile.state_region, profile.postal_code) if p.strip()]
            if not parts:
                raise ValueError("No city/state/postal_code configured in identity profile.")
            return ", ".join(parts), "city/state/postal code"
        if field in ("ccpa_letter", "gdpr_letter"):
            if not broker_id:
                raise ValueError("broker_id is required to generate a CCPA/GDPR deletion letter.")
            entry = get_broker_entry(broker_id)
            fw: Literal["ccpa", "gdpr"] = "gdpr" if field == "gdpr_letter" else "ccpa"
            letter_text, _ = generate_deletion_request_letter(profile, entry, framework=fw)
            return letter_text, f"{fw.upper()} deletion request letter for {entry.name}"

        raise ValueError(f"Unsupported identity clipboard field '{field}'.")

    def build_protection_plan(self, *, max_actions: int = 20) -> IdentityProtectionPlan:
        state = self.broker.vault.get_identity_state()
        score = compute_identity_health_score(state, tier1_broker_ids=TIER1_BROKER_IDS)
        brokers_merged = self._merge_broker_records(state)
        brokers_removed = sum(1 for b in brokers_merged if b["status"] in ("removed", "not_listed"))
        open_exposures = [e for e in state.exposures.values() if e.status in ("open", "in_progress")]

        has_name_phone_spam = any(
            "phone_number" in s.caller_known_pii or "full_name" in s.caller_known_pii
            for s in state.spam_incidents
        )
        has_severe_pii_leak = any(
            any(f in e.exposed_fields for f in ("ssn", "date_of_birth", "financial", "home_address"))
            for e in open_exposures
        )

        actions: list[IdentityActionItem] = []

        # 1. Profile setup recommendation if not yet configured
        if state.profile is None or not state.profile.to_blind_view().configured:
            actions.append(
                IdentityActionItem(
                    action_id="act_setup_identity_profile",
                    category="profile_setup",
                    priority_score=92 if has_name_phone_spam else 70,
                    severity="high",
                    title="Configure Encrypted Local Identity Profile",
                    reason=(
                        "Store your name, phone number(s), and email(s) locally inside Argon2id/AES-256-GCM "
                        "so Vault Sentinel can correlate breaches, scrub PII from all AI transcripts, and power "
                        "zero-knowledge data-broker opt-outs."
                    ),
                    recommended_tool="vault-sentinel identity setup (local terminal or dashboard)",
                )
            )

        # 2. Immediate anti-spam-call & SIM-swap protections
        defenses = state.defenses
        if not defenses.carrier_sim_lock_enabled:
            portal = DEFENSE_PORTALS["carrier_sim_lock_enabled"]
            actions.append(
                IdentityActionItem(
                    action_id="act_defense_sim_lock",
                    category="sim_swap_defense",
                    priority_score=98 if has_name_phone_spam else 82,
                    severity="critical" if has_name_phone_spam else "high",
                    title=portal.title,
                    reason=portal.guidance,
                    recommended_tool="identity_defense_update(carrier_sim_lock_enabled=true)",
                    portal_url=portal.portal_url,
                )
            )
        if not defenses.carrier_spam_filter_enabled:
            portal = DEFENSE_PORTALS["carrier_spam_filter_enabled"]
            actions.append(
                IdentityActionItem(
                    action_id="act_defense_spam_filter",
                    category="spam_defense",
                    priority_score=95 if has_name_phone_spam else 76,
                    severity="critical" if has_name_phone_spam else "high",
                    title=portal.title,
                    reason=portal.guidance,
                    recommended_tool="identity_defense_update(carrier_spam_filter_enabled=true)",
                    portal_url=portal.portal_url,
                )
            )
        if not defenses.national_dnc_registered:
            portal = DEFENSE_PORTALS["national_dnc_registered"]
            actions.append(
                IdentityActionItem(
                    action_id="act_defense_dnc",
                    category="spam_defense",
                    priority_score=90 if has_name_phone_spam else 72,
                    severity="high",
                    title=portal.title,
                    reason=portal.guidance,
                    recommended_tool="identity_defense_update(national_dnc_registered=true, open_portal=true)",
                    portal_url=portal.portal_url,
                )
            )

        # 3. Compromised high-PII vault accounts -> rotate immediately
        for exp in open_exposures:
            if exp.source_type == "credential_breach" and exp.related_handle:
                actions.append(
                    IdentityActionItem(
                        action_id=f"act_rotate_{exp.related_handle}",
                        category="credential_rotation",
                        priority_score=94 if exp.severity == "critical" else 84,
                        severity=exp.severity,
                        title=f"Rotate Breached High-PII Account: {exp.source_name}",
                        reason=exp.summary,
                        recommended_tool=f"rotation_start(handle='{exp.related_handle}')",
                        related_handle=exp.related_handle,
                    )
                )

        # 4. Data-broker opt-outs (Tier 1 first, boosted when name+phone spam is active or recheck_due)
        for b in brokers_merged:
            if b["status"] in ("removed", "not_listed"):
                continue
            base_score = 86 if b["risk_tier"] == "critical" else (62 if b["risk_tier"] == "high" else 44)
            if has_name_phone_spam and b["risk_tier"] == "critical":
                base_score = 91
            if b["status"] in ("listed", "recheck_due"):
                base_score = min(97, base_score + 6)
            sev_b: Literal["critical", "high", "medium", "low"] = (
                "critical" if base_score >= 88 else ("high" if base_score >= 65 else "medium")
            )
            status_note = f"Current status: {b['status']}."
            actions.append(
                IdentityActionItem(
                    action_id=f"act_broker_{b['broker_id']}",
                    category="data_broker_optout",
                    priority_score=base_score,
                    severity=sev_b,
                    title=f"Opt Out & Remove Listing on {b['name']}",
                    reason=f"{b['spam_call_note']} {status_note}",
                    recommended_tool=f"identity_optout_start(broker_id='{b['broker_id']}')",
                    broker_id=b["broker_id"],
                    portal_url=b["opt_out_url"],
                )
            )

        # 5. Credit bureau freezes
        for key in ("credit_freeze_equifax", "credit_freeze_experian", "credit_freeze_transunion"):
            if not getattr(defenses, key, False):
                portal = DEFENSE_PORTALS[key]
                prio = 85 if has_severe_pii_leak else 58
                actions.append(
                    IdentityActionItem(
                        action_id=f"act_{key}",
                        category="credit_freeze",
                        priority_score=prio,
                        severity="high" if has_severe_pii_leak else "medium",
                        title=portal.title,
                        reason=portal.guidance,
                        recommended_tool=f"identity_defense_update({key}=true, open_portal=true)",
                        portal_url=portal.portal_url,
                    )
                )

        # 6. Long-term phone & email aliasing
        if not defenses.phone_aliasing_enabled:
            portal = DEFENSE_PORTALS["phone_aliasing_enabled"]
            actions.append(
                IdentityActionItem(
                    action_id="act_phone_aliasing",
                    category="aliasing",
                    priority_score=74 if has_name_phone_spam else 50,
                    severity="high" if has_name_phone_spam else "medium",
                    title=portal.title,
                    reason=portal.guidance,
                    recommended_tool="identity_defense_update(phone_aliasing_enabled=true)",
                )
            )
        if not defenses.email_aliasing_enabled:
            portal = DEFENSE_PORTALS["email_aliasing_enabled"]
            actions.append(
                IdentityActionItem(
                    action_id="act_email_aliasing",
                    category="aliasing",
                    priority_score=48,
                    severity="medium",
                    title=portal.title,
                    reason=portal.guidance,
                    recommended_tool="identity_defense_update(email_aliasing_enabled=true)",
                )
            )

        actions.sort(key=lambda a: (-a.priority_score, a.title.lower()))
        plan = IdentityProtectionPlan(
            identity_score=score,
            open_exposures=len(open_exposures),
            spam_incidents_count=len(state.spam_incidents),
            brokers_removed=brokers_removed,
            brokers_total=len(brokers_merged),
            actions=actions[: max(1, max_actions)],
        )
        scrubbed = self.broker.sanitize_for_llm(plan.model_dump(), context="identity.plan")
        return IdentityProtectionPlan.model_validate(scrubbed)
