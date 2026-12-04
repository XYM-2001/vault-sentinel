"""Blind Playwright browser session that injects secrets without exposing them to LLMs."""

from __future__ import annotations

import os
import pathlib
import secrets
from typing import Any, Awaitable, Callable, Literal, Optional

from playwright.async_api import Browser, BrowserContext, Page, Playwright, async_playwright

from ..broker import SecretBroker
from ..models import HitlPrompt


HitlHandler = Callable[[HitlPrompt], Awaitable[str]]

_INSPECT_JS = """
() => {
  const clean = (s) => (s || '').replace(/\\s+/g, ' ').trim();
  const cssEscape = (val) => {
    if (window.CSS && CSS.escape) return CSS.escape(val);
    return String(val).replace(/([^a-zA-Z0-9_-])/g, '\\\\$1');
  };
  const isUnique = (selector) => {
    try {
      return document.querySelectorAll(selector).length === 1;
    } catch (e) {
      return false;
    }
  };
  const isVisible = (el) => {
    if (!el || el.nodeType !== 1) return false;
    if ((el.getAttribute('type') || '').toLowerCase() === 'hidden') return false;
    const style = window.getComputedStyle(el);
    if (!style || style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') {
      return false;
    }
    return el.getClientRects().length > 0;
  };
  const buildSelector = (el) => {
    if (el.id) {
      const idSel = '#' + cssEscape(el.id);
      if (isUnique(idSel)) return idSel;
    }
    const testId = el.getAttribute('data-testid');
    if (testId) {
      const tidSel = `[data-testid="${testId.replace(/"/g, '\\\\"')}"]`;
      if (isUnique(tidSel)) return tidSel;
    }
    const tag = el.tagName.toLowerCase();
    const name = el.getAttribute('name');
    if (name) {
      const nameSel = `${tag}[name="${name.replace(/"/g, '\\\\"')}"]`;
      if (isUnique(nameSel)) return nameSel;
    }
    const type = el.getAttribute('type');
    if (type) {
      const typeSel = `${tag}[type="${type.replace(/"/g, '\\\\"')}"]`;
      if (isUnique(typeSel)) return typeSel;
    }
    const parts = [];
    let cur = el;
    for (let depth = 0; cur && cur.nodeType === 1 && depth < 5; depth++) {
      if (cur.id && isUnique('#' + cssEscape(cur.id))) {
        parts.unshift('#' + cssEscape(cur.id));
        break;
      }
      const cTag = cur.tagName.toLowerCase();
      let nth = 1;
      let sib = cur.previousElementSibling;
      while (sib) {
        if (sib.tagName.toLowerCase() === cTag) nth++;
        sib = sib.previousElementSibling;
      }
      parts.unshift(`${cTag}:nth-of-type(${nth})`);
      const candidate = parts.join(' > ');
      if (isUnique(candidate)) return candidate;
      cur = cur.parentElement;
    }
    return parts.join(' > ');
  };
  const labelFor = (el) => {
    if (el.id) {
      const lbl = document.querySelector(`label[for="${cssEscape(el.id)}"]`);
      if (lbl) return clean(lbl.innerText);
    }
    const parentLabel = el.closest('label');
    if (parentLabel) return clean(parentLabel.innerText);
    return clean(el.getAttribute('aria-label') || '');
  };

  const inputs = Array.from(document.querySelectorAll('input, textarea, select'))
    .filter(isVisible)
    .map((el) => {
      const type = (el.getAttribute('type') || el.tagName).toLowerCase();
      return {
        selector: buildSelector(el),
        tag: el.tagName.toLowerCase(),
        type: type,
        name: el.getAttribute('name') || '',
        id: el.id || '',
        label: labelFor(el).slice(0, 80),
        placeholder: (el.getAttribute('placeholder') || '').slice(0, 80),
        autocomplete: el.getAttribute('autocomplete') || '',
        has_value: Boolean(el.value && el.value.length > 0),
        disabled: Boolean(el.disabled),
      };
    });

  const controlEls = Array.from(
    document.querySelectorAll('button, input[type="submit"], input[type="button"], [role="button"]')
  ).filter(isVisible).slice(0, 25);
  const linkEls = Array.from(document.querySelectorAll('a[href]'))
    .filter(isVisible)
    .slice(0, 25);

  const actions = [...controlEls, ...linkEls].map((el) => ({
    selector: buildSelector(el),
    tag: el.tagName.toLowerCase(),
    type: (el.getAttribute('type') || '').toLowerCase(),
    text: clean(el.innerText || el.value || el.getAttribute('aria-label') || '').slice(0, 80),
    href: el.tagName.toLowerCase() === 'a' ? (el.getAttribute('href') || '').slice(0, 120) : '',
  }));

  const notices = Array.from(
    document.querySelectorAll('h1, h2, h3, [role="alert"], .alert, .error, .success, .status, .notice, p')
  ).filter(isVisible)
    .map((el) => clean(el.innerText))
    .filter((t) => t.length > 0)
    .slice(0, 20)
    .map((t) => t.slice(0, 180));

  const captchaDetected = Boolean(
    document.querySelector(
      'iframe[src*="recaptcha"], iframe[src*="hcaptcha"], iframe[src*="turnstile"], .g-recaptcha, .h-captcha, [data-captcha]'
    )
  );

  return {
    url: window.location.href,
    title: clean(document.title).slice(0, 120),
    notices,
    inputs,
    actions,
    captcha_detected: captchaDetected,
  };
}
"""


def _ensure_playwright_browsers_path() -> None:
    if "PLAYWRIGHT_BROWSERS_PATH" not in os.environ and pathlib.Path("/opt/ms-playwright").exists():
        os.environ["PLAYWRIGHT_BROWSERS_PATH"] = "/opt/ms-playwright"


class BlindBrowserSession:
    """Manages Playwright Chromium and executes secret fills strictly inside trusted Python."""

    def __init__(
        self,
        broker: SecretBroker,
        *,
        headless: bool = True,
        hitl_handler: Optional[HitlHandler] = None,
    ) -> None:
        self.broker = broker
        self.headless = headless
        self.hitl_handler = hitl_handler
        self._playwright: Optional[Playwright] = None
        self._browser: Optional[Browser] = None
        self._context: Optional[BrowserContext] = None
        self._page: Optional[Page] = None

    async def __aenter__(self) -> "BlindBrowserSession":
        _ensure_playwright_browsers_path()
        self._playwright = await async_playwright().start()
        self._browser = await self._playwright.chromium.launch(headless=self.headless)
        self._context = await self._browser.new_context()
        self._page = await self._context.new_page()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._context is not None:
            await self._context.close()
        if self._browser is not None:
            await self._browser.close()
        if self._playwright is not None:
            await self._playwright.stop()

    @property
    def page(self) -> Page:
        if self._page is None:
            raise RuntimeError("BlindBrowserSession is not started.")
        return self._page

    async def new_clean_page(self) -> tuple[BrowserContext, Page]:
        if self._browser is None:
            raise RuntimeError("BlindBrowserSession is not started.")
        ctx = await self._browser.new_context()
        page = await ctx.new_page()
        return ctx, page

    @staticmethod
    def detect_hitl_blockers(page_summary: dict[str, Any]) -> Optional[str]:
        if page_summary.get("captcha_detected"):
            return "captcha_detected"
        notices_text = " ".join(page_summary.get("notices", [])).lower()
        title_text = str(page_summary.get("title", "")).lower()
        combined = f"{title_text} {notices_text}"
        if any(tok in combined for tok in ("captcha", "verify you are human", "recaptcha", "hcaptcha", "turnstile")):
            return "captcha_detected"

        for inp in page_summary.get("inputs", []):
            meta = " ".join(
                [
                    str(inp.get("name", "")),
                    str(inp.get("id", "")),
                    str(inp.get("label", "")),
                    str(inp.get("placeholder", "")),
                    str(inp.get("autocomplete", "")),
                ]
            ).lower()
            if any(
                tok in meta
                for tok in ("otp", "mfa", "totp", "2fa", "one-time-code", "verification code", "authenticator")
            ):
                return "mfa_required"

        if any(
            tok in combined
            for tok in ("two-factor", "2fa", "verification code", "enter the code", "multi-factor", "authenticator app")
        ):
            return "mfa_required"

        return None

    async def inspect_page(self, *, target_page: Optional[Page] = None) -> dict[str, Any]:
        pg = target_page or self.page
        raw_summary = await pg.evaluate(_INSPECT_JS)
        sanitized = self.broker.sanitize_for_llm(raw_summary, context="browser.inspect_page")
        sanitized["hitl_blocker"] = self.detect_hitl_blockers(sanitized)
        return sanitized

    async def navigate(
        self,
        url: str,
        handle: str,
        *,
        target_page: Optional[Page] = None,
    ) -> dict[str, Any]:
        pg = target_page or self.page
        self.broker.assert_url_allowed(handle, url)
        await pg.goto(url, wait_until="domcontentloaded", timeout=15000)
        # Re-verify post-redirect URL to defeat open-redirect phishing.
        self.broker.assert_url_allowed(handle, pg.url)
        self.broker.audit_log.log_event(
            "browser.navigated",
            handle=handle,
            details={"url": pg.url},
        )
        return await self.inspect_page(target_page=pg)

    async def click(
        self,
        selector: str,
        *,
        handle: Optional[str] = None,
        target_page: Optional[Page] = None,
    ) -> dict[str, Any]:
        pg = target_page or self.page
        await pg.locator(selector).first.click(timeout=5000)
        try:
            await pg.wait_for_load_state("domcontentloaded", timeout=5000)
        except Exception:
            pass
        await pg.wait_for_timeout(150)
        if handle is not None:
            self.broker.assert_url_allowed(handle, pg.url)
        self.broker.audit_log.log_event(
            "browser.clicked",
            handle=handle,
            details={"selector": selector, "url": pg.url},
        )
        return await self.inspect_page(target_page=pg)

    async def fill_secret(
        self,
        selector: str,
        handle: str,
        slot: Literal["username", "current_password", "pending_password"],
        *,
        target_page: Optional[Page] = None,
    ) -> dict[str, Any]:
        pg = target_page or self.page
        secret_value = self.broker.resolve_secret_for_browser(handle, slot, pg.url)
        await pg.locator(selector).first.fill(secret_value, timeout=5000)
        self.broker.audit_log.log_event(
            "browser.secret_filled",
            handle=handle,
            details={"selector": selector, "slot": slot},
        )
        return self.broker.sanitize_for_llm(
            {"filled": True, "selector": selector, "slot": slot, "url": pg.url},
            context="browser.fill_secret",
        )

    async def request_human_intervention(
        self,
        handle: str,
        reason: Literal["mfa_required", "captcha_detected", "email_verification", "manual_confirmation"],
        message: str,
    ) -> dict[str, Any]:
        prompt = HitlPrompt(
            request_id=f"hitl_{secrets.token_hex(6)}",
            handle=handle,
            reason=reason,
            message=message,
            current_url=self.page.url,
        )
        self.broker.audit_log.log_event(
            "agent.hitl_requested",
            handle=handle,
            details={"request_id": prompt.request_id, "reason": reason},
        )
        if self.hitl_handler is None:
            return {
                "status": "aborted",
                "reason": reason,
                "message": "No interactive HITL handler available.",
            }

        response = (await self.hitl_handler(prompt)).strip()
        lowered = response.lower()
        if lowered in {"abort", "cancel", "denied", "reject"}:
            self.broker.audit_log.log_event(
                "agent.hitl_aborted",
                handle=handle,
                details={"request_id": prompt.request_id, "reason": reason},
            )
            return {"status": "aborted", "reason": reason}

        # Support optional OTP injection returned directly by the user (`otp:123456`)
        # without ever placing the OTP code into LLM messages.
        if lowered.startswith("otp:"):
            otp_code = response[4:].strip()
            self.broker.firewall.register(otp_code)
            summary = await self.inspect_page()
            for inp in summary.get("inputs", []):
                meta = " ".join(
                    [
                        str(inp.get("name", "")),
                        str(inp.get("id", "")),
                        str(inp.get("label", "")),
                        str(inp.get("placeholder", "")),
                        str(inp.get("autocomplete", "")),
                    ]
                ).lower()
                if any(tok in meta for tok in ("otp", "mfa", "totp", "2fa", "code", "one-time-code")):
                    await self.page.locator(inp["selector"]).first.fill(otp_code, timeout=5000)
                    for act in summary.get("actions", []):
                        if act.get("type") == "submit" or "verify" in act.get("text", "").lower() or "submit" in act.get("text", "").lower():
                            await self.page.locator(act["selector"]).first.click(timeout=5000)
                            try:
                                await self.page.wait_for_load_state("domcontentloaded", timeout=5000)
                            except Exception:
                                pass
                            await self.page.wait_for_timeout(150)
                            break
                    break

        self.broker.assert_url_allowed(handle, self.page.url)
        self.broker.audit_log.log_event(
            "agent.hitl_resumed",
            handle=handle,
            details={"request_id": prompt.request_id, "reason": reason},
        )
        summary_after = await self.inspect_page()
        return {"status": "resumed", "page": summary_after}
