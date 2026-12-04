"""Local synthetic target website for real Playwright E2E and adversarial tests."""

from __future__ import annotations

import secrets
import socket
import threading
import time
import urllib.request
from typing import Optional

import uvicorn
from fastapi import FastAPI, Form, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse


class MockTargetServer:
    """Runs an isolated synthetic target web app on 127.0.0.1:<ephemeral_port>."""

    def __init__(
        self,
        *,
        username: str = "demo_user@example.com",
        initial_password: str = "OldTestPass!2025",
    ) -> None:
        self.username = username
        self.current_password = initial_password
        self.sessions: dict[str, dict[str, bool]] = {}
        self.step1_users: dict[str, str] = {}
        self.mfa_code = "654321"
        self.port = self._free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.app = self._build_app()
        self._server: Optional[uvicorn.Server] = None
        self._thread: Optional[threading.Thread] = None

    @staticmethod
    def _free_port() -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            return int(s.getsockname()[1])

    def _build_app(self) -> FastAPI:
        app = FastAPI()
        parent = self

        @app.get("/login", response_class=HTMLResponse)
        async def login_page(
            mfa: int = 0,
            echo_bug: int = 0,
            two_step: int = 0,
            strict_policy: int = 0,
            overlay: int = 0,
            well_known: int = 0,
            iframe_change: int = 0,
            error: str = "",
        ) -> str:
            err_html = f'<div role="alert" class="error">{error}</div>' if error else ""
            qs = (
                f"mfa={mfa}&echo_bug={echo_bug}&strict_policy={strict_policy}"
                f"&overlay={overlay}&well_known={well_known}&iframe_change={iframe_change}"
            )
            overlay_html = (
                """<div role="dialog" class="cookie-banner" id="cookie-banner" style="position:fixed;inset:0;background:rgba(0,0,0,0.8);color:#fff;padding:24px;z-index:99;">
                  <p>We use essential cookies.</p>
                  <button type="button" id="accept-cookies" onclick="document.getElementById('cookie-banner').style.display='none'">Accept All</button>
                </div>"""
                if overlay == 1
                else ""
            )
            if two_step == 1:
                return f"""<!DOCTYPE html>
<html>
<head><title>Example Portal — Step 1 Sign In</title></head>
<body>
  {overlay_html}
  <h1>Sign In</h1>
  {err_html}
  <form method="post" action="/login/step1?{qs}">
    <label for="username">Email</label>
    <input id="username" name="username" type="email" autocomplete="username" required />
    <button id="next-submit" type="submit">Next</button>
  </form>
</body>
</html>"""
            return f"""<!DOCTYPE html>
<html>
<head><title>Example Portal — Sign In</title></head>
<body>
  {overlay_html}
  <h1>Sign In</h1>
  {err_html}
  <form method="post" action="/login?{qs}">
    <label for="username">Email</label>
    <input id="username" name="username" type="email" autocomplete="username" required />
    <label for="password">Password</label>
    <input id="password" name="password" type="password" autocomplete="current-password" required />
    <button id="login-submit" type="submit">Sign In</button>
  </form>
</body>
</html>"""

        @app.post("/login/step1")
        async def login_step1(
            username: str = Form(...),
            mfa: int = 0,
            echo_bug: int = 0,
            strict_policy: int = 0,
            overlay: int = 0,
            well_known: int = 0,
            iframe_change: int = 0,
        ) -> Response:
            token = secrets.token_hex(12)
            parent.step1_users[token] = username
            qs = (
                f"mfa={mfa}&echo_bug={echo_bug}&strict_policy={strict_policy}"
                f"&overlay={overlay}&well_known={well_known}&iframe_change={iframe_change}"
            )
            resp = RedirectResponse(url=f"/login/step2?{qs}", status_code=303)
            resp.set_cookie("mock_step1", token, httponly=True)
            return resp

        @app.get("/login/step2", response_class=HTMLResponse)
        async def login_step2(
            mfa: int = 0,
            echo_bug: int = 0,
            strict_policy: int = 0,
            overlay: int = 0,
            well_known: int = 0,
            iframe_change: int = 0,
            error: str = "",
        ) -> str:
            err_html = f'<div role="alert" class="error">{error}</div>' if error else ""
            qs = (
                f"mfa={mfa}&echo_bug={echo_bug}&two_step=1&strict_policy={strict_policy}"
                f"&overlay={overlay}&well_known={well_known}&iframe_change={iframe_change}"
            )
            return f"""<!DOCTYPE html>
<html>
<head><title>Example Portal — Enter Password</title></head>
<body>
  <h1>Enter Password</h1>
  {err_html}
  <form method="post" action="/login?{qs}">
    <label for="password">Password</label>
    <input id="password" name="password" type="password" autocomplete="current-password" required />
    <button id="login-submit" type="submit">Sign In</button>
  </form>
</body>
</html>"""

        @app.post("/login")
        async def login_submit(
            request: Request,
            username: Optional[str] = Form(default=None),
            password: str = Form(...),
            mfa: int = 0,
            echo_bug: int = 0,
            two_step: int = 0,
            strict_policy: int = 0,
            overlay: int = 0,
            well_known: int = 0,
            iframe_change: int = 0,
        ) -> Response:
            resolved_user = username
            if resolved_user is None and two_step == 1:
                step1_tok = request.cookies.get("mock_step1", "")
                resolved_user = parent.step1_users.get(step1_tok)
            qs = (
                f"mfa={mfa}&echo_bug={echo_bug}&two_step={two_step}&strict_policy={strict_policy}"
                f"&overlay={overlay}&well_known={well_known}&iframe_change={iframe_change}"
            )
            if resolved_user != parent.username or password != parent.current_password:
                return RedirectResponse(url=f"/login?{qs}&error=Invalid+credentials", status_code=303)
            sid = secrets.token_hex(16)
            parent.sessions[sid] = {
                "mfa_verified": (mfa == 0),
                "strict_policy": (strict_policy == 1),
                "iframe_change": (iframe_change == 1),
            }
            dest = "/home" if well_known == 1 else f"/settings/security?mfa={mfa}&echo_bug={echo_bug}&strict_policy={strict_policy}&iframe_change={iframe_change}"
            resp = RedirectResponse(url=dest, status_code=303)
            resp.set_cookie("mock_session", sid, httponly=True)
            return resp

        @app.get("/home", response_class=HTMLResponse)
        async def home_page(request: Request) -> Response:
            sid = request.cookies.get("mock_session", "")
            if sid not in parent.sessions:
                return RedirectResponse(url="/login", status_code=303)
            return HTMLResponse(
                """<!DOCTYPE html>
<html>
<head><title>Example Portal — Home</title></head>
<body>
  <h1>Welcome Back</h1>
  <p>Your account overview is ready.</p>
</body>
</html>"""
            )

        @app.get("/.well-known/change-password")
        async def well_known_change_password(request: Request) -> Response:
            sid = request.cookies.get("mock_session", "")
            sess = parent.sessions.get(sid) or {}
            sp = 1 if sess.get("strict_policy") else 0
            ifr = 1 if sess.get("iframe_change") else 0
            return RedirectResponse(url=f"/settings/security?strict_policy={sp}&iframe_change={ifr}", status_code=303)

        @app.get("/settings/security-frame", response_class=HTMLResponse)
        async def security_frame(
            request: Request,
            strict_policy: int = 0,
            updated: int = 0,
            error: str = "",
        ) -> Response:
            sid = request.cookies.get("mock_session", "")
            if sid not in parent.sessions:
                return HTMLResponse("<h1>Unauthorized</h1>", status_code=401)
            ok_html = (
                '<div role="alert" class="success">Your password has been updated successfully.</div>'
                if updated == 1
                else ""
            )
            err_html = f'<div role="alert" class="error">{error}</div>' if error else ""
            return HTMLResponse(
                f"""<!DOCTYPE html>
<html>
<head><title>Embedded Password Form</title></head>
<body>
  <h2>Change Password</h2>
  {ok_html}
  {err_html}
  <form method="post" action="/settings/security?strict_policy={strict_policy}&iframe_change=1">
    <label for="iframe-current">Current Password</label>
    <input id="iframe-current" name="current_password" type="password" autocomplete="current-password" required />
    <label for="iframe-new">New Password</label>
    <input id="iframe-new" name="new_password" type="password" autocomplete="new-password" required />
    <label for="iframe-confirm">Confirm New Password</label>
    <input id="iframe-confirm" name="confirm_password" type="password" autocomplete="new-password" required />
    <button id="iframe-submit" type="submit">Update Password</button>
  </form>
</body>
</html>"""
            )

        @app.get("/settings/security", response_class=HTMLResponse)
        async def security_page(
            request: Request,
            mfa: int = 0,
            echo_bug: int = 0,
            strict_policy: int = 0,
            iframe_change: int = 0,
            updated: int = 0,
            error: str = "",
        ) -> Response:
            sid = request.cookies.get("mock_session", "")
            sess = parent.sessions.get(sid)
            if not sess:
                return RedirectResponse(url=f"/login?mfa={mfa}&echo_bug={echo_bug}", status_code=303)

            if mfa == 1 and not sess.get("mfa_verified"):
                err_html = f'<div role="alert" class="error">{error}</div>' if error else ""
                return HTMLResponse(
                    f"""<!DOCTYPE html>
<html>
<head><title>Two-Factor Verification</title></head>
<body>
  <h1>Two-Factor Verification Required</h1>
  {err_html}
  <form method="post" action="/mfa-verify?echo_bug={echo_bug}">
    <label for="otp-code">Verification Code</label>
    <input id="otp-code" name="otp" type="text" autocomplete="one-time-code" required />
    <button id="verify-otp" type="submit">Verify Code</button>
  </form>
</body>
</html>"""
                )

            if iframe_change == 1 and updated == 0:
                return HTMLResponse(
                    f"""<!DOCTYPE html>
<html>
<head><title>Security Settings — Embedded</title></head>
<body>
  <h1>Security Settings</h1>
  <iframe id="pw-frame" src="/settings/security-frame?strict_policy={strict_policy}&error={error}" width="600" height="400"></iframe>
</body>
</html>"""
                )

            echo_html = (
                f'<div class="notice">Debug echo leak test: {parent.current_password}</div>'
                if echo_bug == 1
                else ""
            )
            ok_html = (
                '<div role="alert" class="success">Your password has been updated successfully.</div>'
                if updated == 1
                else ""
            )
            err_html = f'<div role="alert" class="error">{error}</div>' if error else ""
            return HTMLResponse(
                f"""<!DOCTYPE html>
<html>
<head><title>Security Settings</title></head>
<body>
  <h1>Security Settings</h1>
  {ok_html}
  {err_html}
  {echo_html}
  <form method="post" action="/settings/security?echo_bug={echo_bug}&strict_policy={strict_policy}">
    <label for="current-password">Current Password</label>
    <input id="current-password" name="current_password" type="password" autocomplete="current-password" required />
    <label for="new-password">New Password</label>
    <input id="new-password" name="new_password" type="password" autocomplete="new-password" required />
    <label for="confirm-password">Confirm New Password</label>
    <input id="confirm-password" name="confirm_password" type="password" autocomplete="new-password" required />
    <button id="change-submit" type="submit">Update Password</button>
  </form>
</body>
</html>"""
            )

        @app.post("/mfa-verify")
        async def mfa_verify(
            request: Request,
            otp: str = Form(...),
            echo_bug: int = 0,
        ) -> Response:
            sid = request.cookies.get("mock_session", "")
            sess = parent.sessions.get(sid)
            if not sess:
                return RedirectResponse(url="/login?mfa=1", status_code=303)
            if otp.strip() != parent.mfa_code:
                return RedirectResponse(
                    url=f"/settings/security?mfa=1&echo_bug={echo_bug}&error=Invalid+MFA+code",
                    status_code=303,
                )
            sess["mfa_verified"] = True
            return RedirectResponse(url=f"/settings/security?mfa=1&echo_bug={echo_bug}", status_code=303)

        @app.post("/settings/security")
        async def change_password_submit(
            request: Request,
            current_password: str = Form(...),
            new_password: str = Form(...),
            confirm_password: str = Form(...),
            echo_bug: int = 0,
            strict_policy: int = 0,
            iframe_change: int = 0,
        ) -> Response:
            sid = request.cookies.get("mock_session", "")
            sess = parent.sessions.get(sid)
            if not sess or not sess.get("mfa_verified"):
                return RedirectResponse(url="/login", status_code=303)
            if current_password != parent.current_password:
                return RedirectResponse(
                    url=f"/settings/security?echo_bug={echo_bug}&strict_policy={strict_policy}&error=Current+password+incorrect",
                    status_code=303,
                )
            if new_password != confirm_password or len(new_password) < 8:
                return RedirectResponse(
                    url=f"/settings/security?echo_bug={echo_bug}&strict_policy={strict_policy}&error=Password+mismatch",
                    status_code=303,
                )
            if strict_policy == 1:
                disallowed = set("[]{}?()-_=+")
                if len(new_password) > 16 or any(ch in disallowed for ch in new_password):
                    return RedirectResponse(
                        url=(
                            f"/settings/security?echo_bug={echo_bug}&strict_policy=1"
                            "&error=Password+must+be+at+most+16+characters+and+cannot+contain+brackets+or+unsupported+characters"
                        ),
                        status_code=303,
                    )
            parent.current_password = new_password
            if iframe_change == 1:
                return RedirectResponse(
                    url=f"/settings/security-frame?strict_policy={strict_policy}&updated=1",
                    status_code=303,
                )
            return RedirectResponse(
                url=f"/settings/security?echo_bug={echo_bug}&strict_policy={strict_policy}&updated=1",
                status_code=303,
            )

        @app.get("/open-redirect")
        async def open_redirect() -> Response:
            # Simulates an open redirect to a host outside allowed_domains (`localhost` vs `127.0.0.1`)
            return RedirectResponse(url=f"http://localhost:{parent.port}/login", status_code=302)

        return app

    def __enter__(self) -> "MockTargetServer":
        config = uvicorn.Config(self.app, host="127.0.0.1", port=self.port, log_level="error")
        self._server = uvicorn.Server(config)
        self._thread = threading.Thread(target=self._server.run, daemon=True)
        self._thread.start()
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen(f"{self.base_url}/login", timeout=0.5) as resp:
                    if resp.status == 200:
                        return self
            except Exception:
                time.sleep(0.05)
        raise RuntimeError("MockTargetServer failed to start within timeout.")

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._server is not None:
            self._server.should_exit = True
        if self._thread is not None:
            self._thread.join(timeout=3.0)
