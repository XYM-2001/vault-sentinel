"""Blind Playwright browser session that injects secrets without exposing them to LLMs."""

from __future__ import annotations

import os
import pathlib
import secrets
from typing import Any, Awaitable, Callable, Literal, Optional

from urllib.parse import urlparse

from playwright.async_api import Browser, BrowserContext, Frame, Page, Playwright, async_playwright

from ..broker import SecretBroker, is_url_allowed
from ..models import HitlPrompt


HitlHandler = Callable[[HitlPrompt], Awaitable[str]]

_ALLOWED_KEYS = {"Enter", "Escape", "Tab", "Space", "ArrowDown", "ArrowUp"}

_INSPECT_JS = """
() => {
  const clean = (s) => (s || '').replace(/\\s+/g, ' ').trim();
  const cssEscape = (val) => {
    if (window.CSS && CSS.escape) return CSS.escape(val);
    return String(val).replace(/([^a-zA-Z0-9_-])/g, '\\\\$1');
  };
  const collectRoots = (root, depth, out) => {
    out.push(root);
    if (depth >= 4) return;
    const all = root.querySelectorAll('*');
    for (const node of all) {
      if (node.shadowRoot) {
        collectRoots(node.shadowRoot, depth + 1, out);
      }
    }
  };
  const allRoots = [];
  collectRoots(document, 0, allRoots);
  const shadowDomDetected = allRoots.length > 1;

  const queryAllDeep = (selector) => {
    const results = [];
    for (const r of allRoots) {
      try {
        for (const el of r.querySelectorAll(selector)) {
          results.push(el);
        }
      } catch (e) {}
    }
    return results;
  };

  const isUniqueInRoot = (root, selector) => {
    try {
      return root.querySelectorAll(selector).length === 1;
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
  const buildLocalSelector = (el, root) => {
    if (el.id) {
      const idSel = '#' + cssEscape(el.id);
      if (isUniqueInRoot(root, idSel)) return idSel;
    }
    const testId = el.getAttribute('data-testid');
    if (testId) {
      const tidSel = `[data-testid="${testId.replace(/"/g, '\\\\"')}"]`;
      if (isUniqueInRoot(root, tidSel)) return tidSel;
    }
    const tag = el.tagName.toLowerCase();
    const name = el.getAttribute('name');
    if (name) {
      const nameSel = `${tag}[name="${name.replace(/"/g, '\\\\"')}"]`;
      if (isUniqueInRoot(root, nameSel)) return nameSel;
    }
    const type = el.getAttribute('type');
    if (type) {
      const typeSel = `${tag}[type="${type.replace(/"/g, '\\\\"')}"]`;
      if (isUniqueInRoot(root, typeSel)) return typeSel;
    }
    const parts = [];
    let cur = el;
    for (let depth = 0; cur && cur.nodeType === 1 && depth < 5; depth++) {
      if (cur.id && isUniqueInRoot(root, '#' + cssEscape(cur.id))) {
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
      if (isUniqueInRoot(root, candidate)) return candidate;
      cur = cur.parentElement;
    }
    return parts.join(' > ');
  };
  const buildSelector = (el) => {
    const chain = [];
    let curEl = el;
    for (let hop = 0; curEl && hop < 5; hop++) {
      const root = curEl.getRootNode ? curEl.getRootNode() : document;
      const scope = root && root.querySelectorAll ? root : document;
      chain.unshift(buildLocalSelector(curEl, scope));
      if (root && root !== document && root.host) {
        curEl = root.host;
      } else {
        break;
      }
    }
    return chain.join(' >> ');
  };
  const labelFor = (el) => {
    const root = el.getRootNode ? el.getRootNode() : document;
    const scope = root && root.querySelector ? root : document;
    if (el.id) {
      const lbl = scope.querySelector(`label[for="${cssEscape(el.id)}"]`);
      if (lbl) return clean(lbl.innerText);
    }
    const parentLabel = el.closest('label');
    if (parentLabel) return clean(parentLabel.innerText);
    return clean(el.getAttribute('aria-label') || '');
  };
  const describedByText = (el) => {
    const root = el.getRootNode ? el.getRootNode() : document;
    const ids = (el.getAttribute('aria-describedby') || '').split(/\\s+/).filter(Boolean);
    const chunks = [];
    for (const id of ids) {
      const node = (root && root.getElementById ? root.getElementById(id) : null) || document.getElementById(id);
      if (node && isVisible(node)) chunks.push(clean(node.innerText));
    }
    return chunks.join(' ').slice(0, 140);
  };
  const parsePosInt = (val) => {
    if (val === null || val === undefined || val === '') return null;
    const n = parseInt(val, 10);
    return Number.isFinite(n) && n > 0 ? n : null;
  };

  const inputs = queryAllDeep('input, textarea, select')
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
        maxlength: parsePosInt(el.getAttribute('maxlength')),
        minlength: parsePosInt(el.getAttribute('minlength')),
        required: Boolean(el.required),
        describedby: describedByText(el),
        has_value: Boolean(el.value && el.value.length > 0),
        disabled: Boolean(el.disabled),
      };
    });

  const controlEls = queryAllDeep('button, input[type="submit"], input[type="button"], [role="button"]')
    .filter(isVisible)
    .slice(0, 25);
  const linkEls = queryAllDeep('a[href]')
    .filter(isVisible)
    .slice(0, 25);

  const actions = [...controlEls, ...linkEls].map((el) => ({
    selector: buildSelector(el),
    tag: el.tagName.toLowerCase(),
    type: (el.getAttribute('type') || '').toLowerCase(),
    text: clean(el.innerText || el.value || el.getAttribute('aria-label') || '').slice(0, 80),
    href: el.tagName.toLowerCase() === 'a' ? (el.getAttribute('href') || '').slice(0, 120) : '',
    disabled: Boolean(el.disabled || el.getAttribute('aria-disabled') === 'true'),
  }));

  const notices = queryAllDeep('h1, h2, h3, [role="alert"], .alert, .error, .success, .status, .notice, p')
    .filter(isVisible)
    .map((el) => clean(el.innerText))
    .filter((t) => t.length > 0)
    .slice(0, 20)
    .map((t) => t.slice(0, 180));

  const hints = queryAllDeep('form li, small, .hint, .help-text, .requirements, .password-rules, [role="status"]')
    .filter(isVisible)
    .map((el) => clean(el.innerText))
    .filter((t) => t.length > 0)
    .slice(0, 12)
    .map((t) => t.slice(0, 140));

  const overlayDetected = queryAllDeep('[role="dialog"], .cookie-banner, .consent-banner, [id*="cookie"], [class*="cookie"], [class*="consent"]')
    .some(isVisible);

  const captchaDetected = queryAllDeep(
    'iframe[src*="recaptcha"], iframe[src*="hcaptcha"], iframe[src*="turnstile"], iframe[title*="turnstile" i], iframe[title*="recaptcha" i], iframe[title*="hcaptcha" i], iframe[title*="challenge" i], iframe[title*="cloudflare" i], .g-recaptcha, .h-captcha, .cf-turnstile, [data-captcha], [data-sitekey], input[name="cf-turnstile-response"], input[name="g-recaptcha-response"], input[name="h-captcha-response"]'
  ).length > 0;

  return {
    url: window.location.href,
    title: clean(document.title).slice(0, 120),
    notices,
    hints,
    inputs,
    actions,
    overlay_detected: overlayDetected,
    captcha_detected: captchaDetected,
    shadow_dom_detected: shadowDomDetected,
  };
}
"""

_DISMISS_OVERLAY_JS = """
() => {
  const clean = (s) => (s || '').replace(/\\s+/g, ' ').trim().toLowerCase();
  const isVisible = (el) => {
    if (!el || el.nodeType !== 1) return false;
    const style = window.getComputedStyle(el);
    if (!style || style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') return false;
    return el.getClientRects().length > 0;
  };
  const containers = Array.from(
    document.querySelectorAll('[role="dialog"], .cookie-banner, .consent-banner, [id*="cookie"], [class*="cookie"], [class*="consent"]')
  ).filter(isVisible);
  const dismissWords = ['accept all', 'accept', 'reject all', 'got it', 'dismiss', 'close', 'i agree', 'allow all', 'ok'];
  for (const box of containers) {
    // Never touch dialogs that contain password inputs (those could be auth modals)
    if (box.querySelector('input[type="password"]')) continue;
    const buttons = Array.from(box.querySelectorAll('button, [role="button"], input[type="button"]')).filter(isVisible);
    for (const btn of buttons) {
      const txt = clean(btn.innerText || btn.value || btn.getAttribute('aria-label') || '');
      if (dismissWords.some((w) => txt === w || txt.includes(w))) {
        btn.click();
        return { dismissed: true, button_text: txt.slice(0, 40) };
      }
    }
  }
  return { dismissed: false, button_text: '' };
}
"""


def _ensure_playwright_browsers_path() -> None:
    if "PLAYWRIGHT_BROWSERS_PATH" not in os.environ and pathlib.Path("/opt/ms-playwright").exists():
        os.environ["PLAYWRIGHT_BROWSERS_PATH"] = "/opt/ms-playwright"


_ALLOWED_BROWSER_CHANNELS = {"chromium", "chrome", "msedge"}


def normalize_browser_channel(channel: Optional[str]) -> Optional[str]:
    raw = (channel if channel is not None else os.environ.get("VAULT_SENTINEL_BROWSER_CHANNEL", "")).strip().lower()
    if not raw or raw == "chromium":
        return None
    if raw not in _ALLOWED_BROWSER_CHANNELS:
        raise ValueError(
            f"Unsupported browser_channel '{raw}'. Allowed values: {sorted(_ALLOWED_BROWSER_CHANNELS)}."
        )
    return raw


class BlindBrowserSession:
    """Manages Playwright Chromium and executes secret fills strictly inside trusted Python."""

    def __init__(
        self,
        broker: SecretBroker,
        *,
        headless: bool = True,
        hitl_handler: Optional[HitlHandler] = None,
        browser_channel: Optional[str] = None,
    ) -> None:
        self.broker = broker
        self.headless = headless
        self.hitl_handler = hitl_handler
        self.browser_channel = normalize_browser_channel(browser_channel)
        self._playwright: Optional[Playwright] = None
        self._browser: Optional[Browser] = None
        self._context: Optional[BrowserContext] = None
        self._page: Optional[Page] = None

    async def __aenter__(self) -> "BlindBrowserSession":
        _ensure_playwright_browsers_path()
        self._playwright = await async_playwright().start()
        if self.browser_channel is not None:
            try:
                self._browser = await self._playwright.chromium.launch(
                    headless=self.headless,
                    channel=self.browser_channel,
                )
            except Exception as exc:
                self.broker.audit_log.log_event(
                    "browser.channel_fallback",
                    details={
                        "requested_channel": self.browser_channel,
                        "fallback": "chromium",
                        "reason": type(exc).__name__,
                    },
                )
                self._browser = await self._playwright.chromium.launch(headless=self.headless)
        else:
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

    def _pinned_child_frames(self, pg: Page, handle: Optional[str]) -> list[Frame]:
        if handle is None:
            return []
        try:
            view = self.broker.get_credential_view(handle)
        except Exception:
            return []
        frames: list[Frame] = []
        for fr in pg.frames:
            if fr == pg.main_frame:
                continue
            if fr.url and is_url_allowed(
                fr.url,
                view.allowed_domains,
                allow_localhost=self.broker.allow_localhost,
            ):
                frames.append(fr)
        return frames

    async def _find_frame_for_selector(
        self,
        pg: Page,
        selector: str,
        handle: Optional[str],
    ) -> Frame:
        if await pg.main_frame.locator(selector).count() > 0:
            return pg.main_frame
        for fr in self._pinned_child_frames(pg, handle):
            try:
                if await fr.locator(selector).count() > 0:
                    return fr
            except Exception:
                continue
        return pg.main_frame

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

    async def inspect_page(
        self,
        *,
        handle: Optional[str] = None,
        target_page: Optional[Page] = None,
    ) -> dict[str, Any]:
        pg = target_page or self.page
        raw_summary = await pg.evaluate(_INSPECT_JS)

        # If main frame has no password inputs, inspect any pinned same-domain child iframes
        main_has_pw = any(i.get("type") == "password" for i in raw_summary.get("inputs", []))
        if not main_has_pw and handle is not None:
            for fr in self._pinned_child_frames(pg, handle):
                try:
                    fr_summary = await fr.evaluate(_INSPECT_JS)
                except Exception:
                    continue
                if any(i.get("type") == "password" for i in fr_summary.get("inputs", [])):
                    raw_summary["inputs"] = list(raw_summary.get("inputs", [])) + list(fr_summary.get("inputs", []))
                    raw_summary["actions"] = list(fr_summary.get("actions", [])) + list(raw_summary.get("actions", []))
                    raw_summary["notices"] = list(raw_summary.get("notices", [])) + list(fr_summary.get("notices", []))
                    raw_summary["hints"] = list(raw_summary.get("hints", [])) + list(fr_summary.get("hints", []))
                    raw_summary["iframe_active"] = True
                    break

        sanitized = self.broker.sanitize_for_llm(raw_summary, context="browser.inspect_page")
        sanitized["hitl_blocker"] = self.detect_hitl_blockers(sanitized)
        if sanitized["hitl_blocker"] == "captcha_detected":
            sanitized["recommended_fallback"] = "assisted"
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
        await pg.wait_for_timeout(300)
        # Re-verify post-redirect URL to defeat open-redirect phishing.
        self.broker.assert_url_allowed(handle, pg.url)
        self.broker.audit_log.log_event(
            "browser.navigated",
            handle=handle,
            details={"url": pg.url},
        )
        return await self.inspect_page(handle=handle, target_page=pg)

    async def click(
        self,
        selector: str,
        *,
        handle: Optional[str] = None,
        target_page: Optional[Page] = None,
    ) -> dict[str, Any]:
        pg = target_page or self.page
        frame = await self._find_frame_for_selector(pg, selector, handle)
        await frame.locator(selector).first.click(timeout=5000)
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
        return await self.inspect_page(handle=handle, target_page=pg)

    async def fill_secret(
        self,
        selector: str,
        handle: str,
        slot: Literal["username", "current_password", "pending_password"],
        *,
        target_page: Optional[Page] = None,
    ) -> dict[str, Any]:
        pg = target_page or self.page
        frame = await self._find_frame_for_selector(pg, selector, handle)
        # Enforce domain pinning against BOTH the top-level page URL and the actual target frame URL.
        self.broker.assert_url_allowed(handle, pg.url)
        secret_value = self.broker.resolve_secret_for_browser(handle, slot, frame.url)
        await frame.locator(selector).first.fill(secret_value, timeout=5000)
        self.broker.audit_log.log_event(
            "browser.secret_filled",
            handle=handle,
            details={"selector": selector, "slot": slot, "in_iframe": frame != pg.main_frame},
        )
        return self.broker.sanitize_for_llm(
            {"filled": True, "selector": selector, "slot": slot, "url": pg.url},
            context="browser.fill_secret",
        )

    async def press_key(
        self,
        key: str,
        *,
        handle: Optional[str] = None,
        target_page: Optional[Page] = None,
    ) -> dict[str, Any]:
        if key not in _ALLOWED_KEYS:
            raise ValueError(f"Unsupported key '{key}'. Allowed keys: {sorted(_ALLOWED_KEYS)}")
        pg = target_page or self.page
        await pg.keyboard.press(key)
        try:
            await pg.wait_for_load_state("domcontentloaded", timeout=3000)
        except Exception:
            pass
        await pg.wait_for_timeout(150)
        if handle is not None:
            self.broker.assert_url_allowed(handle, pg.url)
        self.broker.audit_log.log_event(
            "browser.key_pressed",
            handle=handle,
            details={"key": key, "url": pg.url},
        )
        return await self.inspect_page(handle=handle, target_page=pg)

    async def scroll(
        self,
        direction: Literal["down", "up"] = "down",
        *,
        handle: Optional[str] = None,
        target_page: Optional[Page] = None,
    ) -> dict[str, Any]:
        pg = target_page or self.page
        delta = 0.7 if direction == "down" else -0.7
        await pg.evaluate(f"() => window.scrollBy(0, Math.round(window.innerHeight * {delta}))")
        await pg.wait_for_timeout(120)
        return await self.inspect_page(handle=handle, target_page=pg)

    async def wait_for_change(
        self,
        timeout_ms: int = 2000,
        *,
        handle: Optional[str] = None,
        target_page: Optional[Page] = None,
    ) -> dict[str, Any]:
        pg = target_page or self.page
        bounded = max(100, min(int(timeout_ms), 8000))
        try:
            await pg.wait_for_load_state("networkidle", timeout=bounded)
        except Exception:
            await pg.wait_for_timeout(min(bounded, 500))
        if handle is not None:
            self.broker.assert_url_allowed(handle, pg.url)
        return await self.inspect_page(handle=handle, target_page=pg)

    async def dismiss_overlays(
        self,
        *,
        handle: Optional[str] = None,
        target_page: Optional[Page] = None,
    ) -> dict[str, Any]:
        pg = target_page or self.page
        result = await pg.evaluate(_DISMISS_OVERLAY_JS)
        if result.get("dismissed"):
            await pg.wait_for_timeout(150)
            self.broker.audit_log.log_event(
                "browser.overlay_dismissed",
                handle=handle,
                details={"button_text": result.get("button_text", "")},
            )
        summary = await self.inspect_page(handle=handle, target_page=pg)
        summary["overlay_dismissed"] = bool(result.get("dismissed"))
        return summary

    async def probe_well_known_change_password(
        self,
        handle: str,
        *,
        target_page: Optional[Page] = None,
    ) -> dict[str, Any]:
        """Probe W3C /.well-known/change-password on the current pinned origin."""
        pg = target_page or self.page
        previous_url = pg.url
        parsed = urlparse(previous_url)
        if not parsed.scheme or not parsed.netloc:
            return {"found": False, "reason": "no_active_origin"}
        well_known_url = f"{parsed.scheme}://{parsed.netloc}/.well-known/change-password"
        self.broker.assert_url_allowed(handle, well_known_url)

        resp = await pg.goto(well_known_url, wait_until="domcontentloaded", timeout=10000)
        status = resp.status if resp is not None else 0
        self.broker.assert_url_allowed(handle, pg.url)
        if status and status < 400:
            self.broker.audit_log.log_event(
                "browser.well_known_discovered",
                handle=handle,
                details={"url": pg.url, "status": status},
            )
            summary = await self.inspect_page(handle=handle, target_page=pg)
            summary["well_known_found"] = True
            return summary

        # Restore previous page if /.well-known/change-password returned 404/error
        if previous_url and previous_url.startswith(("http://", "https://")):
            await pg.goto(previous_url, wait_until="domcontentloaded", timeout=10000)
        summary = await self.inspect_page(handle=handle, target_page=pg)
        summary["well_known_found"] = False
        summary["well_known_status"] = status
        return summary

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
            summary = await self.inspect_page(handle=handle)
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
                    frame = await self._find_frame_for_selector(self.page, inp["selector"], handle)
                    await frame.locator(inp["selector"]).first.fill(otp_code, timeout=5000)
                    for act in summary.get("actions", []):
                        if act.get("type") == "submit" or "verify" in act.get("text", "").lower() or "submit" in act.get("text", "").lower():
                            act_frame = await self._find_frame_for_selector(self.page, act["selector"], handle)
                            await act_frame.locator(act["selector"]).first.click(timeout=5000)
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
        summary_after = await self.inspect_page(handle=handle)
        return {"status": "resumed", "page": summary_after}
