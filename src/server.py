"""Local laptop MCP server for Gemini using MCPServer."""

from __future__ import annotations

import argparse
import base64
import html
import json
import os
import platform
import secrets
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import psutil
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    OAuthAuthorizationServerProvider,
    RefreshToken,
)
from mcp.server.auth.settings import (
    AuthSettings,
    ClientRegistrationOptions,
    RevocationOptions,
)
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from mcp.types import ImageContent, TextContent
from pydantic import AnyHttpUrl
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

IN_FLATPAK = Path("/.flatpak-info").exists()
BASE_DIR = (Path.home() / ".local" / "share" / "kobo") if IN_FLATPAK else Path(__file__).parent
if IN_FLATPAK:
    BASE_DIR.mkdir(parents=True, exist_ok=True)
TASKS_FILE = BASE_DIR / "tasks.json"
MEMORY_FILE = BASE_DIR / "memory.json"
OAUTH_STATE_FILE = BASE_DIR / "oauth_state.json"
DEFAULT_MAX_OUTPUT_CHARS = 20_000


def _build_redirect_url(redirect_uri: Any, params: dict[str, str]) -> str:
    parts = urlsplit(str(redirect_uri))
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    query.update({k: v for k, v in params.items() if v is not None})
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))


class _StaticOAuthClient(OAuthClientInformationFull):
    """Pre-registered OAuth client accepting standard HTTPS and localhost callbacks."""

    def validate_redirect_uri(self, redirect_uri: Any) -> Any:
        if redirect_uri is None:
            return super().validate_redirect_uri(redirect_uri)
        parsed = urlsplit(str(redirect_uri))
        if parsed.scheme == "https" or (
            parsed.scheme == "http" and parsed.hostname in ("localhost", "127.0.0.1")
        ):
            return redirect_uri
        return super().validate_redirect_uri(redirect_uri)


class KoboOAuthProvider(
    OAuthAuthorizationServerProvider[AuthorizationCode, RefreshToken, AccessToken]
):
    """In-memory OAuth 2.1 Authorization Server provider for Kobo."""

    def __init__(
        self,
        issuer_url: str,
        passcode: str,
        client_id: str = "",
        client_secret: str = "",
    ) -> None:
        self.issuer_url = issuer_url.rstrip("/")
        self.passcode = passcode
        self.clients: dict[str, OAuthClientInformationFull] = {}
        self.pending_requests: dict[str, tuple[OAuthClientInformationFull, AuthorizationParams, float]] = {}
        self.auth_codes: dict[str, AuthorizationCode] = {}
        self.access_tokens: dict[str, AccessToken] = {}
        self.refresh_tokens: dict[str, RefreshToken] = {}
        self._load_state()

        if client_id:
            self.clients[client_id] = _StaticOAuthClient(
                client_id=client_id,
                client_secret=client_secret or None,
                client_name="Kobo Static Client",
                redirect_uris=[
                    AnyHttpUrl("https://vertexaisearch.cloud.google.com/oauth-redirect"),
                    AnyHttpUrl("http://localhost/oauth/callback"),
                ],
                grant_types=["authorization_code", "refresh_token"],
                response_types=["code"],
                token_endpoint_auth_method="client_secret_post" if client_secret else "none",
            )

    def _load_state(self) -> None:
        if not OAUTH_STATE_FILE.exists():
            return
        try:
            data = json.loads(OAUTH_STATE_FILE.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        now = time.time()
        for cid, cdata in data.get("clients", {}).items():
            try:
                self.clients[cid] = OAuthClientInformationFull.model_validate(cdata)
            except Exception:
                pass
        for tok, tdata in data.get("access_tokens", {}).items():
            try:
                at = AccessToken.model_validate(tdata)
                if at.expires_at is None or at.expires_at > now:
                    self.access_tokens[tok] = at
            except Exception:
                pass
        for tok, rdata in data.get("refresh_tokens", {}).items():
            try:
                rt = RefreshToken.model_validate(rdata)
                if rt.expires_at is None or rt.expires_at > now:
                    self.refresh_tokens[tok] = rt
            except Exception:
                pass

    def _save_state(self) -> None:
        try:
            OAUTH_STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "clients": {
                    cid: c.model_dump(mode="json")
                    for cid, c in self.clients.items()
                    if not isinstance(c, _StaticOAuthClient)
                },
                "access_tokens": {t: a.model_dump(mode="json") for t, a in self.access_tokens.items()},
                "refresh_tokens": {t: r.model_dump(mode="json") for t, r in self.refresh_tokens.items()},
            }
            _atomic_write_json(OAUTH_STATE_FILE, payload)
            os.chmod(OAUTH_STATE_FILE, 0o600)
        except OSError:
            pass

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        return self.clients.get(client_id)

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        if client_info.client_id:
            self.clients[client_info.client_id] = client_info
            self._save_state()

    async def authorize(
        self, client: OAuthClientInformationFull, params: AuthorizationParams
    ) -> str:
        request_id = secrets.token_urlsafe(24)
        self.pending_requests[request_id] = (client, params, time.time() + 600)
        return f"{self.issuer_url}/oauth/login?request_id={request_id}"

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        code_obj = self.auth_codes.get(authorization_code)
        if code_obj is None:
            return None
        if code_obj.client_id != client.client_id or code_obj.expires_at < time.time():
            self.auth_codes.pop(authorization_code, None)
            return None
        return code_obj

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        self.auth_codes.pop(authorization_code.code, None)
        return self._issue_tokens(client.client_id or "", authorization_code.scopes)

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> RefreshToken | None:
        rt = self.refresh_tokens.get(refresh_token)
        if rt is None:
            return None
        if rt.client_id != client.client_id or (rt.expires_at is not None and rt.expires_at < time.time()):
            self.refresh_tokens.pop(refresh_token, None)
            return None
        return rt

    async def exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: RefreshToken,
        scopes: list[str],
    ) -> OAuthToken:
        self.refresh_tokens.pop(refresh_token.token, None)
        granted_scopes = scopes if scopes else refresh_token.scopes
        return self._issue_tokens(client.client_id or "", granted_scopes)

    async def load_access_token(self, token: str) -> AccessToken | None:
        at = self.access_tokens.get(token)
        if at is None:
            return None
        if at.expires_at is not None and at.expires_at < time.time():
            self.access_tokens.pop(token, None)
            return None
        return at

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        if isinstance(token, AccessToken):
            self.access_tokens.pop(token.token, None)
        elif isinstance(token, RefreshToken):
            self.refresh_tokens.pop(token.token, None)
        self._save_state()

    def _issue_tokens(self, client_id: str, scopes: list[str]) -> OAuthToken:
        now = int(time.time())
        access_str = secrets.token_urlsafe(32)
        refresh_str = secrets.token_urlsafe(32)
        self.access_tokens[access_str] = AccessToken(
            token=access_str,
            client_id=client_id,
            scopes=scopes,
            expires_at=now + 3600,
        )
        self.refresh_tokens[refresh_str] = RefreshToken(
            token=refresh_str,
            client_id=client_id,
            scopes=scopes,
            expires_at=now + 86400 * 30,
        )
        self._save_state()
        return OAuthToken(
            access_token=access_str,
            token_type="Bearer",
            expires_in=3600,
            scope=" ".join(scopes) if scopes else None,
            refresh_token=refresh_str,
        )

    def render_login_html(self, request_id: str, error: str = "") -> str:
        pending = self.pending_requests.get(request_id)
        client_name = "Unknown MCP Client"
        scopes_text = "default"
        if pending is not None:
            client, params, _ = pending
            client_name = client.client_name or client.client_id or client_name
            if params.scopes:
                scopes_text = ", ".join(params.scopes)

        err_html = f'<p class="error">{html.escape(error)}</p>' if error else ""
        return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Authorize Kobo MCP</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #1e1e1e; color: #f3f3f3;
         display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; }}
  .card {{ background: #2b2b2b; border: 1px solid #3c3c3c; border-radius: 14px; padding: 28px;
           width: 100%; max-width: 380px; box-shadow: 0 12px 32px rgba(0,0,0,.4); }}
  h1 {{ font-size: 20px; margin: 0 0 8px; }}
  p {{ color: #bdbdbd; font-size: 14px; line-height: 1.5; margin: 0 0 16px; }}
  .meta {{ background: #222; border-radius: 8px; padding: 10px 12px; font-size: 13px; margin-bottom: 16px; }}
  input[type=password] {{ width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 8px;
                          border: 1px solid #4a4a4a; background: #1b1b1b; color: #fff; font-size: 15px;
                          margin-bottom: 14px; }}
  .actions {{ display: flex; gap: 10px; }}
  button {{ flex: 1; padding: 10px; border-radius: 8px; border: none; font-size: 14px;
            font-weight: 600; cursor: pointer; }}
  .approve {{ background: #3584e4; color: #fff; }}
  .deny {{ background: #3d3d3d; color: #ddd; }}
  .error {{ color: #ff7b72; font-size: 13px; margin-bottom: 12px; }}
</style>
</head>
<body>
  <div class="card">
    <h1>Authorize Kobo MCP</h1>
    <p>An MCP client is requesting access to your Kobo server.</p>
    <div class="meta">
      <div><strong>Client:</strong> {html.escape(client_name)}</div>
      <div><strong>Scopes:</strong> {html.escape(scopes_text)}</div>
    </div>
    {err_html}
    <form method="post" action="/oauth/login">
      <input type="hidden" name="request_id" value="{html.escape(request_id)}">
      <input type="password" name="passcode" placeholder="Enter Kobo OAuth passcode" autofocus required>
      <div class="actions">
        <button class="deny" type="submit" name="action" value="deny" formnovalidate>Deny</button>
        <button class="approve" type="submit" name="action" value="approve">Authorize</button>
      </div>
    </form>
  </div>
</body>
</html>"""


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run the gemini-task-mcp server.")
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http", "sse"],
        default="stdio",
        help="MCP transport mode (default: stdio)",
    )
    parser.add_argument("--host", default="127.0.0.1", help="HTTP host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="HTTP port (default: 8000)")
    parser.add_argument("--oauth", action="store_true", help="Enable OAuth 2.1 for HTTP transports")
    parser.add_argument("--issuer-url", default="", help="Public OAuth issuer URL")
    parser.add_argument("--passcode", default="", help="OAuth approval passcode")
    parser.add_argument("--client-id", default="kobo-mcp", help="Pre-registered OAuth Client ID")
    parser.add_argument("--client-secret", default="", help="Pre-registered OAuth Client Secret")
    return parser.parse_known_args()[0]


_STARTUP_ARGS = _parse_args()
_OAUTH_PROVIDER: KoboOAuthProvider | None = None

if _STARTUP_ARGS.oauth and _STARTUP_ARGS.transport != "stdio":
    _issuer = (_STARTUP_ARGS.issuer_url or f"http://{_STARTUP_ARGS.host}:{_STARTUP_ARGS.port}").rstrip("/")
    _resource_path = "/sse" if _STARTUP_ARGS.transport == "sse" else "/mcp"
    _passcode = _STARTUP_ARGS.passcode or secrets.token_hex(4)
    _client_id = _STARTUP_ARGS.client_id or "kobo-mcp"
    _client_secret = _STARTUP_ARGS.client_secret or secrets.token_urlsafe(24)
    _OAUTH_PROVIDER = KoboOAuthProvider(
        issuer_url=_issuer,
        passcode=_passcode,
        client_id=_client_id,
        client_secret=_client_secret,
    )
    mcp = MCPServer(
        "Kobo",
        instructions=(
            "Kobo provides direct MCP access to the user's local Linux machine. "
            "Use Kobo's tools whenever the user asks to inspect, read, write, edit, or create files "
            "(including paths like ~/Projects), run terminal commands, check system info/processes, "
            "manage apps/services, or manage tasks and memories on their laptop."
        ),
        auth_server_provider=_OAUTH_PROVIDER,
        auth=AuthSettings(
            issuer_url=AnyHttpUrl(_issuer),
            resource_server_url=AnyHttpUrl(f"{_issuer}{_resource_path}"),
            validate_token_resource=False,
            client_registration_options=ClientRegistrationOptions(
                enabled=True,
                valid_scopes=["mcp", "openid", "profile", "email", "read", "write"],
                default_scopes=["mcp"],
            ),
            revocation_options=RevocationOptions(enabled=True),
        ),
    )

    @mcp.custom_route("/oauth/login", methods=["GET", "POST"])
    async def oauth_login(request: Request) -> Response:
        assert _OAUTH_PROVIDER is not None
        if request.method == "GET":
            req_id = request.query_params.get("request_id", "")
            pending = _OAUTH_PROVIDER.pending_requests.get(req_id)
            if pending is None or pending[2] < time.time():
                _OAUTH_PROVIDER.pending_requests.pop(req_id, None)
                return HTMLResponse("<h3>Authorization request expired or invalid.</h3>", status_code=400)
            return HTMLResponse(_OAUTH_PROVIDER.render_login_html(req_id))

        form = await request.form()
        req_id = str(form.get("request_id", ""))
        action = str(form.get("action", "approve"))
        passcode = str(form.get("passcode", ""))
        pending = _OAUTH_PROVIDER.pending_requests.get(req_id)
        if pending is None or pending[2] < time.time():
            _OAUTH_PROVIDER.pending_requests.pop(req_id, None)
            return HTMLResponse("<h3>Authorization request expired or invalid.</h3>", status_code=400)

        client, params, _ = pending
        if action == "deny":
            _OAUTH_PROVIDER.pending_requests.pop(req_id, None)
            err_params = {"error": "access_denied"}
            if params.state:
                err_params["state"] = params.state
            return RedirectResponse(_build_redirect_url(params.redirect_uri, err_params), status_code=302)

        if not secrets.compare_digest(passcode, _OAUTH_PROVIDER.passcode):
            return HTMLResponse(
                _OAUTH_PROVIDER.render_login_html(req_id, error="Invalid passcode."),
                status_code=401,
            )

        _OAUTH_PROVIDER.pending_requests.pop(req_id, None)
        code = secrets.token_urlsafe(24)
        _OAUTH_PROVIDER.auth_codes[code] = AuthorizationCode(
            code=code,
            scopes=params.scopes or [],
            expires_at=time.time() + 300,
            client_id=client.client_id or "",
            code_challenge=params.code_challenge,
            redirect_uri=params.redirect_uri,
            redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
            resource=params.resource,
        )
        ok_params = {"code": code}
        if params.state:
            ok_params["state"] = params.state
        return RedirectResponse(_build_redirect_url(params.redirect_uri, ok_params), status_code=302)
else:
    mcp = MCPServer(
        "Kobo",
        instructions=(
            "Kobo provides direct MCP access to the user's local Linux machine. "
            "Use Kobo's tools whenever the user asks to inspect, read, write, edit, or create files "
            "(including paths like ~/Projects), run terminal commands, check system info/processes, "
            "manage apps/services, or manage tasks and memories on their laptop."
        ),
    )


@mcp.custom_route("/icon.svg", methods=["GET"])
async def serve_icon(_request: Request) -> Response:
    for icon_path in (
        Path("/app/share/icons/hicolor/scalable/apps/com.cobaltty.Kobo.svg"),
        Path(__file__).resolve().parent.parent / "data" / "icons" / "hicolor" / "scalable" / "apps" / "com.cobaltty.Kobo.svg",
    ):
        if icon_path.exists():
            return Response(icon_path.read_bytes(), media_type="image/svg+xml")
    return Response(status_code=404)


def _truncate(text: str, max_chars: int = DEFAULT_MAX_OUTPUT_CHARS) -> str:
    if len(text) <= max_chars:
        return text
    return text[:max_chars] + "\n... [truncated]"


def _load_json_list(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (json.JSONDecodeError, OSError):
        return []


def _atomic_write_json(path: Path, data: Any) -> None:
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    tmp_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.replace(tmp_path, path)


CAPABILITIES_CONFIG_FILE = Path.home() / ".config" / "kobo" / "capabilities.json"
TOOL_GROUPS: dict[str, str] = {
    # Shell & Commands
    "run_shell": "shell",
    "run_root_command": "shell",
    "start_background_command": "shell",
    "get_command_status": "shell",
    "list_background_commands": "shell",
    "kill_command": "shell",
    # Files & Git
    "read_file": "files",
    "read_file_lines": "files",
    "write_file": "files",
    "edit_file": "files",
    "list_directory": "files",
    "search_files": "files",
    "move_file": "files",
    "copy_file": "files",
    "delete_file": "files",
    "find_files": "files",
    "download_file": "files",
    "git_status": "files",
    "git_diff": "files",
    "git_log": "files",
    # Screen & OCR
    "take_screenshot": "screen",
    "view_screen": "screen",
    "ocr_screenshot": "screen",
    # System & Power
    "get_system_info": "system",
    "list_processes": "system",
    "kill_process": "system",
    "get_network_info": "system",
    "list_installed_apps": "system",
    "launch_app": "system",
    "power_action": "system",
    "get_power_profile": "system",
    "set_power_profile": "system",
    "toggle_wifi": "system",
    "toggle_bluetooth": "system",
    "systemd_control": "system",
    "manage_flatpak": "system",
    "view_logs": "system",
    # Audio, Media & Display
    "media_control": "media",
    "get_volume": "media",
    "set_volume": "media",
    "get_brightness": "media",
    "set_brightness": "media",
    "list_audio_devices": "media",
    "set_default_audio_device": "media",
    "toggle_mic_mute": "media",
    # Clipboard & Input
    "send_notification": "input",
    "set_reminder": "input",
    "clipboard_get": "input",
    "clipboard_set": "input",
    "open_url_or_file": "input",
    "type_text": "input",
    "press_key": "input",
    # Tasks & Memory
    "add_task": "memory",
    "list_tasks": "memory",
    "complete_task": "memory",
    "delete_task": "memory",
    "update_task": "memory",
    "save_memory": "memory",
    "search_memory": "memory",
    "list_memories": "memory",
    "delete_memory": "memory",
}


def _is_capability_enabled(group: str) -> bool:
    try:
        if not CAPABILITIES_CONFIG_FILE.exists():
            return True
        data = json.loads(CAPABILITIES_CONFIG_FILE.read_text(encoding="utf-8"))
        if isinstance(data, dict) and group in data:
            return bool(data[group])
    except Exception:
        pass
    return True


def _check_capability(tool_name: str) -> str | None:
    group = TOOL_GROUPS.get(tool_name)
    if group and not _is_capability_enabled(group):
        return f"Permission denied: capability '{group}' is disabled in Kobo."
    return None


# ---------------------------------------------------------------------------
# Shell tool
# ---------------------------------------------------------------------------


@mcp.tool()
def run_shell(
    command: str,
    cwd: str | None = None,
    timeout_seconds: int = 30,
    max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS,
) -> dict[str, Any]:
    """Run a shell command on the laptop and return stdout, stderr, and exit code.

    Args:
        command: The shell command to execute.
        cwd: Optional working directory (defaults to user's home directory).
        timeout_seconds: Maximum execution time in seconds (default 30).
        max_output_chars: Maximum characters for stdout/stderr (default 20000).
    """
    if err := _check_capability("run_shell"):
        return {"error": err} if "run_shell" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    workdir = os.path.expanduser(cwd) if cwd else os.path.expanduser("~")
    env = os.environ.copy()
    env.pop("G_MESSAGES_DEBUG", None)
    proc: subprocess.Popen[str] | None = None
    try:
        if IN_FLATPAK:
            proc = subprocess.Popen(
                ["flatpak-spawn", "--host", f"--directory={workdir}", "sh", "-c", command],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
                start_new_session=True,
            )
        else:
            proc = subprocess.Popen(
                command,
                shell=True,
                cwd=workdir,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
                start_new_session=True,
            )
        stdout, stderr = proc.communicate(timeout=timeout_seconds)
        cleaned_stdout = "\n".join(
            line for line in stdout.splitlines() if not line.startswith("** (flatpak-spawn:")
        )
        cleaned_stderr = "\n".join(
            line for line in stderr.splitlines() if not line.startswith("** (flatpak-spawn:")
        )
        return {
            "returncode": proc.returncode,
            "stdout": _truncate(cleaned_stdout, max_output_chars),
            "stderr": _truncate(cleaned_stderr, max_output_chars),
        }
    except subprocess.TimeoutExpired:
        if proc is not None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except OSError:
                pass
            proc.wait()
        return {"error": f"Command timed out after {timeout_seconds}s"}
    except OSError as exc:
        return {"error": str(exc)}


@mcp.tool()
def run_root_command(
    command: str,
    cwd: str | None = None,
    timeout_seconds: int = 120,
    max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS,
) -> dict[str, Any]:
    """Run a shell command with root privileges via Polkit (pkexec).

    GNOME will show a native password prompt on the laptop; the password is never
    seen or stored by the MCP server or client.
    """
    if err := _check_capability("run_root_command"):
        return {"error": err} if "run_root_command" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    rc, out, err = _run_host_cmd(
        ["pkexec", "sh", "-c", command],
        cwd=cwd or os.path.expanduser("~"),
        timeout=timeout_seconds,
    )
    return {
        "returncode": rc,
        "stdout": _truncate(out, max_output_chars),
        "stderr": _truncate(err, max_output_chars),
    }


# ---------------------------------------------------------------------------
# File tools
# ---------------------------------------------------------------------------


@mcp.tool()
def read_file(path: str, max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS) -> str:
    """Read a text file from the laptop.

    Args:
        path: File path (supports ~ expansion).
        max_output_chars: Maximum characters to return (default 20000).
    """
    if err := _check_capability("read_file"):
        return {"error": err} if "read_file" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    target = Path(os.path.expanduser(path)).resolve()
    if not target.is_file():
        return f"Error: File not found: {target}"
    try:
        content = target.read_text(encoding="utf-8", errors="replace")
        return _truncate(content, max_output_chars)
    except OSError as exc:
        return f"Error reading file: {exc}"


@mcp.tool()
def read_file_lines(path: str, start_line: int = 1, end_line: int = 200) -> str:
    """Read a specific line range (1-indexed, inclusive) from a text file.

    Args:
        path: File path (supports ~ expansion).
        start_line: First line to read (1-indexed, default 1).
        end_line: Last line to read (inclusive, default 200).
    """
    if err := _check_capability("read_file_lines"):
        return {"error": err} if "read_file_lines" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    target = Path(os.path.expanduser(path)).resolve()
    if not target.is_file():
        return f"Error: File not found: {target}"
    if start_line < 1 or end_line < start_line:
        return "Error: Invalid line range (must have 1 <= start_line <= end_line)."
    try:
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        selected = lines[start_line - 1 : end_line]
        return "\n".join(f"{idx}: {line}" for idx, line in enumerate(selected, start=start_line))
    except OSError as exc:
        return f"Error reading file: {exc}"


@mcp.tool()
def write_file(path: str, content: str, append: bool = False) -> str:
    """Write or append text to a file on the laptop.

    Args:
        path: File path (supports ~ expansion).
        content: Text content to write.
        append: If True, append to the file instead of overwriting.
    """
    if err := _check_capability("write_file"):
        return {"error": err} if "write_file" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    target = Path(os.path.expanduser(path)).resolve()
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        mode = "a" if append else "w"
        with target.open(mode, encoding="utf-8") as f:
            f.write(content)
        return f"Successfully wrote to {target}"
    except OSError as exc:
        return f"Error writing file: {exc}"


@mcp.tool()
def edit_file(path: str, target: str, replacement: str) -> str:
    """Replace an exact snippet in a text file.

    Args:
        path: File path (supports ~ expansion).
        target: Exact text snippet to find and replace.
        replacement: New text to substitute.
    """
    if err := _check_capability("edit_file"):
        return {"error": err} if "edit_file" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    file_path = Path(os.path.expanduser(path)).resolve()
    if not file_path.is_file():
        return f"Error: File not found: {file_path}"
    try:
        content = file_path.read_text(encoding="utf-8", errors="replace")
        count = content.count(target)
        if count == 0:
            return f"Error: Target snippet not found in {file_path}"
        if count > 1:
            return f"Error: Target snippet matched {count} times in {file_path}; provide more context."
        updated = content.replace(target, replacement, 1)
        file_path.write_text(updated, encoding="utf-8")
        return f"Successfully edited {file_path}"
    except OSError as exc:
        return f"Error editing file: {exc}"


@mcp.tool()
def list_directory(
    path: str = "~",
    include_hidden: bool = False,
    sort_by: str = "name",
    limit: int = 200,
) -> list[dict[str, Any]] | str:
    """List files and folders in a directory on the laptop.

    Args:
        path: Directory path (defaults to ~).
        include_hidden: Include dotfiles/dotdirs if True (default False).
        sort_by: Sort key: 'name', 'size', or 'type' (default 'name').
        limit: Maximum number of entries to return (default 200).
    """
    if err := _check_capability("list_directory"):
        return {"error": err} if "list_directory" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    if IN_FLATPAK:
        env = os.environ.copy()
        env.pop("G_MESSAGES_DEBUG", None)
        host_script = (
            "import json, os, sys\n"
            "from pathlib import Path\n"
            "target = Path(os.path.expanduser(sys.argv[1])).resolve()\n"
            "include_hidden = sys.argv[2] == '1'\n"
            "if not target.is_dir():\n"
            "    print(json.dumps({'error': f'Error: Not a directory: {target}'}))\n"
            "    sys.exit(0)\n"
            "entries = []\n"
            "try:\n"
            "    for item in target.iterdir():\n"
            "        if not include_hidden and item.name.startswith('.'):\n"
            "            continue\n"
            "        try:\n"
            "            is_dir = item.is_dir()\n"
            "            size_bytes = None if is_dir else item.stat().st_size\n"
            "        except OSError:\n"
            "            is_dir = False\n"
            "            size_bytes = None\n"
            "        entries.append({'name': item.name, 'type': 'dir' if is_dir else 'file', 'size_bytes': size_bytes})\n"
            "    print(json.dumps({'entries': entries}))\n"
            "except OSError as exc:\n"
            "    print(json.dumps({'error': f'Error listing directory: {exc}'}))\n"
        )
        try:
            res = subprocess.run(
                ["flatpak-spawn", "--host", "python3", "-c", host_script, path, "1" if include_hidden else "0"],
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
            )
            if res.returncode != 0:
                err = "\n".join(
                    line for line in res.stderr.splitlines() if not line.startswith("** (flatpak-spawn:")
                ).strip()
                return f"Error listing directory: {err or f'exit code {res.returncode}'}"
            data = json.loads(res.stdout)
            if "error" in data:
                return data["error"]
            entries = data["entries"]
        except (subprocess.TimeoutExpired, OSError, json.JSONDecodeError, KeyError) as exc:
            return f"Error listing directory: {exc}"
    else:
        target = Path(os.path.expanduser(path)).resolve()
        if not target.is_dir():
            return f"Error: Not a directory: {target}"
        entries = []
        try:
            for item in target.iterdir():
                if not include_hidden and item.name.startswith("."):
                    continue
                try:
                    is_dir = item.is_dir()
                    size_bytes = None if is_dir else item.stat().st_size
                except OSError:
                    is_dir = False
                    size_bytes = None
                entries.append(
                    {
                        "name": item.name,
                        "type": "dir" if is_dir else "file",
                        "size_bytes": size_bytes,
                    }
                )
        except OSError as exc:
            return f"Error listing directory: {exc}"

    if sort_by == "size":
        entries.sort(key=lambda e: (e["size_bytes"] is None, -(e["size_bytes"] or 0), e["name"].lower()))
    elif sort_by == "type":
        entries.sort(key=lambda e: (e["type"], e["name"].lower()))
    else:
        entries.sort(key=lambda e: (e["type"] != "dir", e["name"].lower()))
    return entries[:limit]


@mcp.tool()
def search_files(query: str, path: str = ".", max_results: int = 50) -> list[dict[str, Any]] | str:
    """Search for text across files using ripgrep (rg) with a Python fallback.

    Args:
        query: Text or regex pattern to search for.
        path: Directory or file to search (defaults to current directory).
        max_results: Maximum number of matching lines to return (default 50).
    """
    if err := _check_capability("search_files"):
        return {"error": err} if "search_files" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    target = Path(os.path.expanduser(path)).resolve()
    if not target.exists():
        return f"Error: Path not found: {target}"

    rg_bin = shutil.which("rg")
    if rg_bin:
        try:
            res = subprocess.run(
                [rg_bin, "--line-number", "--no-heading", "--max-count", str(max_results), query, str(target)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            matches = []
            for line in res.stdout.splitlines()[:max_results]:
                parts = line.split(":", 2)
                if len(parts) == 3:
                    matches.append({"file": parts[0], "line": int(parts[1]), "text": parts[2]})
            return matches
        except (subprocess.TimeoutExpired, OSError, ValueError):
            pass

    matches = []
    files = [target] if target.is_file() else target.rglob("*")
    for file_path in files:
        if not file_path.is_file():
            continue
        try:
            for idx, line in enumerate(file_path.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
                if query in line:
                    matches.append({"file": str(file_path), "line": idx, "text": line})
                    if len(matches) >= max_results:
                        return matches
        except OSError:
            continue
    return matches


# ---------------------------------------------------------------------------
# System info tool
# ---------------------------------------------------------------------------


@mcp.tool()
def get_system_info() -> dict[str, Any]:
    """Get laptop system information (OS, CPU, memory, disk, and battery)."""
    if err := _check_capability("get_system_info"):
        return {"error": err} if "get_system_info" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    mem = psutil.virtual_memory()
    disk = psutil.disk_usage("/")
    battery = psutil.sensors_battery()
    return {
        "os": f"{platform.system()} {platform.release()}",
        "machine": platform.machine(),
        "cpu_cores_logical": psutil.cpu_count(logical=True),
        "cpu_percent": psutil.cpu_percent(interval=0.2),
        "memory_total_gb": round(mem.total / (1024**3), 2),
        "memory_used_percent": mem.percent,
        "disk_total_gb": round(disk.total / (1024**3), 2),
        "disk_used_percent": disk.percent,
        "battery": (
            {
                "percent": battery.percent,
                "plugged_in": battery.power_plugged,
            }
            if battery
            else None
        ),
    }


# ---------------------------------------------------------------------------
# Task management tools
# ---------------------------------------------------------------------------


@mcp.tool()
def add_task(
    title: str,
    notes: str = "",
    priority: str | None = None,
    due_date: str | None = None,
    tags: list[str] | None = None,
) -> dict[str, Any]:
    """Add a new task to the local task list.

    Args:
        title: Short title of the task.
        notes: Optional details or notes.
        priority: Optional priority (e.g., 'low', 'medium', 'high').
        due_date: Optional due date string (e.g., '2026-12-20').
        tags: Optional list of tags.
    """
    if err := _check_capability("add_task"):
        return {"error": err} if "add_task" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    tasks = _load_json_list(TASKS_FILE)
    next_id = max((t["id"] for t in tasks), default=0) + 1
    task = {
        "id": next_id,
        "title": title,
        "notes": notes,
        "priority": priority,
        "due_date": due_date,
        "tags": tags or [],
        "done": False,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    tasks.append(task)
    _atomic_write_json(TASKS_FILE, tasks)
    return task


@mcp.tool()
def list_tasks(include_done: bool = False) -> list[dict[str, Any]]:
    """List tasks from the local task list.

    Args:
        include_done: If True, include completed tasks.
    """
    if err := _check_capability("list_tasks"):
        return {"error": err} if "list_tasks" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    tasks = _load_json_list(TASKS_FILE)
    if include_done:
        return tasks
    return [t for t in tasks if not t.get("done", False)]


@mcp.tool()
def complete_task(task_id: int) -> dict[str, Any] | str:
    """Mark a task as completed by its ID."""
    if err := _check_capability("complete_task"):
        return {"error": err} if "complete_task" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    tasks = _load_json_list(TASKS_FILE)
    for task in tasks:
        if task["id"] == task_id:
            task["done"] = True
            task["completed_at"] = datetime.now(timezone.utc).isoformat()
            _atomic_write_json(TASKS_FILE, tasks)
            return task
    return f"Task #{task_id} not found"


@mcp.tool()
def delete_task(task_id: int) -> str:
    """Delete a task by its ID."""
    if err := _check_capability("delete_task"):
        return {"error": err} if "delete_task" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    tasks = _load_json_list(TASKS_FILE)
    new_tasks = [t for t in tasks if t["id"] != task_id]
    if len(new_tasks) == len(tasks):
        return f"Task #{task_id} not found"
    _atomic_write_json(TASKS_FILE, new_tasks)
    return f"Deleted task #{task_id}"


# ---------------------------------------------------------------------------
# Memory tools
# ---------------------------------------------------------------------------


@mcp.tool()
def save_memory(key: str, text: str, tags: list[str] | None = None) -> dict[str, Any]:
    """Save or update a memory entry by key.

    Args:
        key: Unique identifier for the memory.
        text: Content to remember.
        tags: Optional list of tags.
    """
    if err := _check_capability("save_memory"):
        return {"error": err} if "save_memory" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    memories = _load_json_list(MEMORY_FILE)
    now = datetime.now(timezone.utc).isoformat()
    for mem in memories:
        if mem.get("key") == key:
            mem["text"] = text
            mem["tags"] = tags or []
            mem["updated_at"] = now
            _atomic_write_json(MEMORY_FILE, memories)
            return mem
    entry = {
        "key": key,
        "text": text,
        "tags": tags or [],
        "created_at": now,
        "updated_at": now,
    }
    memories.append(entry)
    _atomic_write_json(MEMORY_FILE, memories)
    return entry


@mcp.tool()
def search_memory(query: str) -> list[dict[str, Any]]:
    """Search saved memories by key, text, or tags (case-insensitive)."""
    if err := _check_capability("search_memory"):
        return {"error": err} if "search_memory" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    q = query.lower()
    memories = _load_json_list(MEMORY_FILE)
    return [
        m
        for m in memories
        if q in str(m.get("key", "")).lower()
        or q in str(m.get("text", "")).lower()
        or any(q in str(t).lower() for t in m.get("tags", []))
    ]


@mcp.tool()
def delete_memory(key: str) -> str:
    """Delete a memory entry by key."""
    if err := _check_capability("delete_memory"):
        return {"error": err} if "delete_memory" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    memories = _load_json_list(MEMORY_FILE)
    new_memories = [m for m in memories if m.get("key") != key]
    if len(new_memories) == len(memories):
        return f"Memory '{key}' not found"
    _atomic_write_json(MEMORY_FILE, new_memories)
    return f"Deleted memory '{key}'"


# ---------------------------------------------------------------------------
# Shared host command helper
# ---------------------------------------------------------------------------


def _clean_spawn_lines(text: str) -> str:
    return "\n".join(line for line in text.splitlines() if not line.startswith("** (flatpak-spawn:"))


def _run_host_cmd(
    argv: list[str],
    *,
    cwd: str | None = None,
    input_text: str | None = None,
    timeout: int = 15,
) -> tuple[int, str, str]:
    env = os.environ.copy()
    env.pop("G_MESSAGES_DEBUG", None)
    cmd = ["flatpak-spawn", "--host"] if IN_FLATPAK else []
    if IN_FLATPAK and cwd:
        cmd.append(f"--directory={os.path.expanduser(cwd)}")
    cmd.extend(argv)
    try:
        res = subprocess.run(
            cmd,
            cwd=None if IN_FLATPAK else (os.path.expanduser(cwd) if cwd else None),
            input=input_text,
            capture_output=True,
            text=True,
            env=env,
            timeout=timeout,
        )
        return res.returncode, _clean_spawn_lines(res.stdout), _clean_spawn_lines(res.stderr)
    except FileNotFoundError:
        return 127, "", f"Command not found: {argv[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"Command timed out after {timeout}s"
    except OSError as exc:
        return 1, "", str(exc)


# ---------------------------------------------------------------------------
# Desktop & System Control tools
# ---------------------------------------------------------------------------


@mcp.tool()
def send_notification(title: str, body: str = "", urgency: str = "normal") -> str:
    """Send a desktop notification on the laptop.

    Args:
        title: Notification title.
        body: Optional notification body text.
        urgency: One of 'low', 'normal', or 'critical'.
    """
    if err := _check_capability("send_notification"):
        return {"error": err} if "send_notification" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    urg = urgency if urgency in ("low", "normal", "critical") else "normal"
    argv = ["notify-send", "-u", urg, title]
    if body:
        argv.append(body)
    rc, _, err = _run_host_cmd(argv, timeout=10)
    if rc != 0:
        return f"Error sending notification: {err or f'exit code {rc}'}"
    return f"Notification sent: {title}"


@mcp.tool()
def clipboard_get(max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS) -> str:
    """Read the current text from the laptop clipboard (Wayland/X11)."""
    if err := _check_capability("clipboard_get"):
        return {"error": err} if "clipboard_get" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    errors: list[str] = []
    for cmd in (["wl-paste", "--no-newline"], ["xclip", "-o", "-selection", "clipboard"]):
        rc, out, err = _run_host_cmd(cmd, timeout=5)
        if rc == 0:
            return _truncate(out, max_output_chars)
        errors.append(f"{cmd[0]}: {err.strip() or f'exit code {rc}'}")
    return f"Error reading clipboard ({'; '.join(errors)})"


@mcp.tool()
def clipboard_set(text: str) -> str:
    """Copy text to the laptop clipboard (Wayland/X11)."""
    if err := _check_capability("clipboard_set"):
        return {"error": err} if "clipboard_set" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    errors: list[str] = []
    for cmd in (["wl-copy"], ["xclip", "-i", "-selection", "clipboard"]):
        rc, _, err = _run_host_cmd(cmd, input_text=text, timeout=5)
        if rc == 0:
            return f"Copied {len(text)} characters to clipboard."
        errors.append(f"{cmd[0]}: {err.strip() or f'exit code {rc}'}")
    return f"Error writing clipboard ({'; '.join(errors)})"


@mcp.tool()
def open_url_or_file(target: str) -> str:
    """Open a URL, file, or folder in the laptop's default application."""
    if err := _check_capability("open_url_or_file"):
        return {"error": err} if "open_url_or_file" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    expanded = os.path.expanduser(target) if not target.startswith(("http://", "https://", "mailto:")) else target
    rc, _, err = _run_host_cmd(["xdg-open", expanded], timeout=10)
    if rc != 0:
        return f"Error opening '{target}': {err or f'exit code {rc}'}"
    return f"Opened: {target}"


def _screenshot_via_portal(dest: str) -> tuple[bool, str]:
    """Capture a screenshot using org.freedesktop.portal.Screenshot (no extra binaries)."""
    script = (
        "import shutil, sys, urllib.parse\n"
        "from gi.repository import Gio, GLib\n"
        "dest = sys.argv[1]\n"
        "bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)\n"
        "loop = GLib.MainLoop()\n"
        "result = {'ok': False, 'err': 'Cancelled or timed out'}\n"
        "def on_response(conn, sender, path, iface, sig, params, *args):\n"
        "    code, res = params.unpack()\n"
        "    if code == 0 and 'uri' in res:\n"
        "        src = urllib.parse.unquote(urllib.parse.urlparse(res['uri']).path)\n"
        "        shutil.copy2(src, dest)\n"
        "        result['ok'] = True\n"
        "        result['err'] = ''\n"
        "    else:\n"
        "        result['err'] = f'Portal returned code {code}'\n"
        "    loop.quit()\n"
        "sub_id = bus.signal_subscribe(\n"
        "    'org.freedesktop.portal.Desktop',\n"
        "    'org.freedesktop.portal.Request',\n"
        "    'Response', None, None,\n"
        "    Gio.DBusSignalFlags.NONE, on_response, None\n"
        ")\n"
        "opts = {'interactive': GLib.Variant('b', False), 'modal': GLib.Variant('b', False)}\n"
        "bus.call_sync(\n"
        "    'org.freedesktop.portal.Desktop',\n"
        "    '/org/freedesktop/portal/desktop',\n"
        "    'org.freedesktop.portal.Screenshot',\n"
        "    'Screenshot',\n"
        "    GLib.Variant('(sa{sv})', ('', opts)),\n"
        "    None, Gio.DBusCallFlags.NONE, -1, None\n"
        ")\n"
        "GLib.timeout_add_seconds(30, lambda: (loop.quit() or False))\n"
        "loop.run()\n"
        "bus.signal_unsubscribe(sub_id)\n"
        "if not result['ok']:\n"
        "    print(result['err'], file=sys.stderr)\n"
        "    sys.exit(1)\n"
    )
    rc, _, err = _run_host_cmd(["python3", "-c", script, dest], timeout=35)
    if rc == 0 and Path(dest).exists():
        return True, ""
    return False, err.strip() or f"exit code {rc}"


@mcp.tool()
def take_screenshot(save_path: str = "") -> str:
    """Capture a screenshot on the laptop and return the saved file path.

    Args:
        save_path: Optional destination path (defaults to ~/Pictures/kobo-<timestamp>.png).
    """
    if err := _check_capability("take_screenshot"):
        return {"error": err} if "take_screenshot" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    if save_path:
        dest = str(Path(os.path.expanduser(save_path)).resolve())
    else:
        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        dest = str(Path.home() / "Pictures" / f"kobo-{ts}.png")
    Path(dest).parent.mkdir(parents=True, exist_ok=True)
    errors: list[str] = []
    ok, portal_err = _screenshot_via_portal(dest)
    if ok:
        return f"Screenshot saved to {dest}"
    errors.append(f"portal: {portal_err}")
    candidates = [
        ["gnome-screenshot", "-f", dest],
        ["grim", dest],
        ["import", "-window", "root", dest],
    ]
    for cmd in candidates:
        rc, _, err = _run_host_cmd(cmd, timeout=15)
        if rc == 0 and Path(dest).exists():
            return f"Screenshot saved to {dest}"
        errors.append(f"{cmd[0]}: {err.strip() or f'exit code {rc}'}")
    return f"Error taking screenshot ({'; '.join(errors)})"


@mcp.tool()
def view_screen(
    save_path: str = "",
    include_text: bool = True,
    max_width: int = 0,
    as_jpeg: bool = False,
) -> list[TextContent | ImageContent] | str:
    """Capture a screenshot and return the image so the model can see the screen.

    Args:
        save_path: Optional destination path for the raw PNG screenshot.
        include_text: If False, return only the ImageContent block.
        max_width: If > 0 and Pillow is installed, downscale width to at most this many pixels.
        as_jpeg: If True and Pillow is installed, encode as JPEG (quality=80) to shrink payload size.
    """
    if err := _check_capability("view_screen"):
        return {"error": err} if "view_screen" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    shot_result = take_screenshot(save_path)
    if not shot_result.startswith("Screenshot saved to "):
        return shot_result
    img_path = Path(shot_result.removeprefix("Screenshot saved to ").strip())
    mime_type = "image/png"
    try:
        raw = img_path.read_bytes()
    except OSError as exc:
        return f"Error reading screenshot {img_path}: {exc}"
    if max_width > 0 or as_jpeg:
        try:
            import io
            from PIL import Image

            with Image.open(io.BytesIO(raw)) as img:
                if max_width > 0 and img.width > max_width:
                    new_h = max(1, int(img.height * (max_width / img.width)))
                    img = img.resize((max_width, new_h), Image.Resampling.LANCZOS)
                buf = io.BytesIO()
                if as_jpeg:
                    img.convert("RGB").save(buf, format="JPEG", quality=80, optimize=True)
                    mime_type = "image/jpeg"
                else:
                    img.save(buf, format="PNG", optimize=True)
                raw = buf.getvalue()
        except Exception:
            pass
    b64 = base64.b64encode(raw).decode("ascii")
    image_block = ImageContent(type="image", data=b64, mimeType=mime_type)
    if not include_text:
        return [image_block]
    return [TextContent(type="text", text=shot_result), image_block]


@mcp.tool()
def media_control(action: str = "status") -> str:
    """Control media playback or inspect the current track using playerctl.

    Args:
        action: One of 'status', 'play', 'pause', 'play-pause', 'next', 'previous', 'stop'.
    """
    if err := _check_capability("media_control"):
        return {"error": err} if "media_control" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    allowed = {"status", "play", "pause", "play-pause", "next", "previous", "stop"}
    if action not in allowed:
        return f"Error: Invalid action '{action}'. Use one of: {', '.join(sorted(allowed))}"
    if action == "status":
        rc, out, err = _run_host_cmd(
            ["playerctl", "metadata", "--format", "{{status}} | {{artist}} - {{title}} ({{album}})"],
            timeout=5,
        )
    else:
        rc, out, err = _run_host_cmd(["playerctl", action], timeout=5)
    if rc != 0:
        return f"Media error: {err or f'exit code {rc}'}"
    return out.strip() or f"Done: {action}"


@mcp.tool()
def get_volume() -> str:
    """Get the current default audio sink volume and mute status (WirePlumber)."""
    if err := _check_capability("get_volume"):
        return {"error": err} if "get_volume" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    rc, out, err = _run_host_cmd(["wpctl", "get-volume", "@DEFAULT_AUDIO_SINK@"], timeout=5)
    if rc != 0:
        return f"Error getting volume: {err or f'exit code {rc}'}"
    return out.strip()


@mcp.tool()
def set_volume(percent: int | None = None, mute: bool | None = None) -> str:
    """Set default audio sink volume (0-150%) and/or mute state (WirePlumber)."""
    if err := _check_capability("set_volume"):
        return {"error": err} if "set_volume" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    messages: list[str] = []
    if percent is not None:
        clamped = max(0, min(150, int(percent)))
        rc, _, err = _run_host_cmd(["wpctl", "set-volume", "@DEFAULT_AUDIO_SINK@", f"{clamped}%"], timeout=5)
        if rc != 0:
            return f"Error setting volume: {err or f'exit code {rc}'}"
        messages.append(f"volume={clamped}%")
    if mute is not None:
        state = "1" if mute else "0"
        rc, _, err = _run_host_cmd(["wpctl", "set-mute", "@DEFAULT_AUDIO_SINK@", state], timeout=5)
        if rc != 0:
            return f"Error setting mute: {err or f'exit code {rc}'}"
        messages.append(f"mute={'on' if mute else 'off'}")
    return f"Audio updated: {', '.join(messages)}" if messages else get_volume()


@mcp.tool()
def get_brightness() -> str:
    """Get the current screen brightness (0-100%) via GNOME D-Bus or /sys/class/backlight."""
    if err := _check_capability("get_brightness"):
        return {"error": err} if "get_brightness" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    for dest, path, iface in (
        ("org.gnome.Shell.Brightness", "/org/gnome/Shell/Brightness", "org.gnome.Shell.Brightness"),
        ("org.gnome.SettingsDaemon.Power", "/org/gnome/SettingsDaemon/Power", "org.gnome.SettingsDaemon.Power.Screen"),
    ):
        rc, out, err = _run_host_cmd(
            [
                "gdbus", "call", "--session",
                "--dest", dest,
                "--object-path", path,
                "--method", "org.freedesktop.DBus.Properties.Get",
                iface, "Brightness",
            ],
            timeout=5,
        )
        if rc == 0 and out.strip():
            return out.strip()
    bl_dir = Path("/sys/class/backlight")
    if bl_dir.is_dir():
        for dev in bl_dir.iterdir():
            try:
                cur = int((dev / "brightness").read_text().strip())
                mx = int((dev / "max_brightness").read_text().strip())
                if mx > 0:
                    return f"{round(cur * 100 / mx)}% ({dev.name})"
            except (OSError, ValueError):
                continue
    rc2, out2, err2 = _run_host_cmd(["brightnessctl", "-m"], timeout=5)
    if rc2 == 0:
        return out2.strip()
    return f"Error getting brightness: {err or err2 or f'exit code {rc}'}"


@mcp.tool()
def set_brightness(percent: int) -> str:
    """Set screen brightness percentage (1-100) via GNOME D-Bus or brightnessctl."""
    if err := _check_capability("set_brightness"):
        return {"error": err} if "set_brightness" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    clamped = max(1, min(100, int(percent)))
    for dest, path, iface in (
        ("org.gnome.Shell.Brightness", "/org/gnome/Shell/Brightness", "org.gnome.Shell.Brightness"),
        ("org.gnome.SettingsDaemon.Power", "/org/gnome/SettingsDaemon/Power", "org.gnome.SettingsDaemon.Power.Screen"),
    ):
        rc, _, err = _run_host_cmd(
            [
                "gdbus", "call", "--session",
                "--dest", dest,
                "--object-path", path,
                "--method", "org.freedesktop.DBus.Properties.Set",
                iface, "Brightness",
                f"<int32 {clamped}>",
            ],
            timeout=5,
        )
        if rc == 0:
            return f"Brightness set to {clamped}%"
    rc2, out2, err2 = _run_host_cmd(["brightnessctl", "set", f"{clamped}%"], timeout=5)
    if rc2 == 0:
        return f"Brightness set to {clamped}%\n{out2.strip()}".strip()
    return f"Error setting brightness: {err or err2 or f'exit code {rc}'}"


# ---------------------------------------------------------------------------
# Process & Network monitoring tools
# ---------------------------------------------------------------------------


@mcp.tool()
def list_processes(sort_by: str = "cpu", limit: int = 20) -> list[dict[str, Any]]:
    """List top running processes sorted by 'cpu' or 'memory'."""
    if err := _check_capability("list_processes"):
        return {"error": err} if "list_processes" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    procs: list[dict[str, Any]] = []
    for p in psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent", "status"]):
        try:
            info = p.info
            procs.append(
                {
                    "pid": info["pid"],
                    "name": info["name"],
                    "cpu_percent": info["cpu_percent"] or 0.0,
                    "memory_percent": round(info["memory_percent"] or 0.0, 2),
                    "status": info["status"],
                }
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    key = "memory_percent" if sort_by == "memory" else "cpu_percent"
    procs.sort(key=lambda item: item[key], reverse=True)
    return procs[: max(1, min(100, limit))]


@mcp.tool()
def kill_process(pid: int, force: bool = False) -> str:
    """Terminate a process by PID (SIGTERM by default, SIGKILL if force=True)."""
    if err := _check_capability("kill_process"):
        return {"error": err} if "kill_process" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    sig = "-9" if force else "-15"
    rc, _, err = _run_host_cmd(["kill", sig, str(pid)], timeout=5)
    if rc != 0:
        return f"Error killing PID {pid}: {err or f'exit code {rc}'}"
    return f"Sent {'SIGKILL' if force else 'SIGTERM'} to PID {pid}"


@mcp.tool()
def get_network_info() -> dict[str, Any]:
    """Get network interfaces, IP addresses, and Tailscale IP if available."""
    if err := _check_capability("get_network_info"):
        return {"error": err} if "get_network_info" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    ifaces: dict[str, list[str]] = {}
    for name, addrs in psutil.net_if_addrs().items():
        ips = [a.address for a in addrs if getattr(a.family, "name", "") in ("AF_INET", "AF_INET6")]
        if ips:
            ifaces[name] = ips
    rc, ts_out, _ = _run_host_cmd(["tailscale", "ip", "-4"], timeout=5)
    return {
        "interfaces": ifaces,
        "tailscale_ipv4": ts_out.strip() if rc == 0 else None,
    }


# ---------------------------------------------------------------------------
# Smarter File & Git tools
# ---------------------------------------------------------------------------


@mcp.tool()
def move_file(src: str, dst: str) -> str:
    """Move or rename a file or directory."""
    if err := _check_capability("move_file"):
        return {"error": err} if "move_file" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    s = Path(os.path.expanduser(src)).resolve()
    d = Path(os.path.expanduser(dst)).resolve()
    if not s.exists():
        return f"Error: Source not found: {s}"
    try:
        d.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(s), str(d))
        return f"Moved {s} -> {d}"
    except OSError as exc:
        return f"Error moving file: {exc}"


@mcp.tool()
def copy_file(src: str, dst: str) -> str:
    """Copy a file or directory."""
    if err := _check_capability("copy_file"):
        return {"error": err} if "copy_file" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    s = Path(os.path.expanduser(src)).resolve()
    d = Path(os.path.expanduser(dst)).resolve()
    if not s.exists():
        return f"Error: Source not found: {s}"
    try:
        d.parent.mkdir(parents=True, exist_ok=True)
        if s.is_dir():
            shutil.copytree(s, d, dirs_exist_ok=True)
        else:
            shutil.copy2(s, d)
        return f"Copied {s} -> {d}"
    except OSError as exc:
        return f"Error copying file: {exc}"


@mcp.tool()
def delete_file(path: str, permanent: bool = False) -> str:
    """Delete a file or directory (moves to Trash via 'gio trash' unless permanent=True)."""
    if err := _check_capability("delete_file"):
        return {"error": err} if "delete_file" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    target = Path(os.path.expanduser(path)).resolve()
    if not target.exists():
        return f"Error: Path not found: {target}"
    if not permanent:
        rc, _, err = _run_host_cmd(["gio", "trash", str(target)], timeout=10)
        if rc == 0:
            return f"Moved to Trash: {target}"
        return f"Error moving to Trash (use permanent=True to force delete): {err or f'exit code {rc}'}"
    try:
        if target.is_dir():
            shutil.rmtree(target)
        else:
            target.unlink()
        return f"Permanently deleted: {target}"
    except OSError as exc:
        return f"Error deleting {target}: {exc}"


@mcp.tool()
def find_files(pattern: str, path: str = "~", max_results: int = 100) -> list[str] | str:
    """Find files matching a glob pattern (e.g. '*.py', '*report*')."""
    if err := _check_capability("find_files"):
        return {"error": err} if "find_files" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    root = Path(os.path.expanduser(path)).resolve()
    if not root.is_dir():
        return f"Error: Directory not found: {root}"
    matches: list[str] = []
    try:
        for item in root.rglob(pattern):
            matches.append(str(item))
            if len(matches) >= max_results:
                break
        return matches
    except OSError as exc:
        return f"Error finding files: {exc}"


@mcp.tool()
def git_status(path: str = ".") -> str:
    """Show concise git status for a repository."""
    if err := _check_capability("git_status"):
        return {"error": err} if "git_status" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    rc, out, err = _run_host_cmd(["git", "status", "-sb"], cwd=path, timeout=10)
    if rc != 0:
        return f"Git error: {err or f'exit code {rc}'}"
    return out.strip() or "(clean)"


@mcp.tool()
def git_diff(
    path: str = ".",
    staged: bool = False,
    file_path: str = "",
    max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS,
) -> str:
    """Show git diff for a repository."""
    if err := _check_capability("git_diff"):
        return {"error": err} if "git_diff" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    argv = ["git", "diff"]
    if staged:
        argv.append("--staged")
    if file_path:
        argv.extend(["--", file_path])
    rc, out, err = _run_host_cmd(argv, cwd=path, timeout=15)
    if rc != 0:
        return f"Git error: {err or f'exit code {rc}'}"
    return _truncate(out, max_output_chars) if out.strip() else "(no differences)"


@mcp.tool()
def git_log(path: str = ".", limit: int = 15) -> str:
    """Show recent git commits in a repository."""
    if err := _check_capability("git_log"):
        return {"error": err} if "git_log" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    n = max(1, min(100, int(limit)))
    rc, out, err = _run_host_cmd(["git", "log", f"-n{n}", "--oneline", "--decorate"], cwd=path, timeout=10)
    if rc != 0:
        return f"Git error: {err or f'exit code {rc}'}"
    return out.strip() or "(no commits)"


# ---------------------------------------------------------------------------
# Background command execution tools
# ---------------------------------------------------------------------------

_BG_JOBS: dict[str, dict[str, Any]] = {}


@mcp.tool()
def start_background_command(command: str, cwd: str | None = None) -> dict[str, Any]:
    """Start a long-running shell command in the background and return a job ID."""
    if err := _check_capability("start_background_command"):
        return {"error": err} if "start_background_command" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    workdir = os.path.expanduser(cwd) if cwd else os.path.expanduser("~")
    job_id = secrets.token_hex(6)
    log_dir = BASE_DIR / "bg_jobs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / f"{job_id}.log"
    env = os.environ.copy()
    env.pop("G_MESSAGES_DEBUG", None)
    log_file = log_path.open("w", encoding="utf-8")
    try:
        if IN_FLATPAK:
            proc = subprocess.Popen(
                ["flatpak-spawn", "--host", f"--directory={workdir}", "sh", "-c", command],
                stdout=log_file,
                stderr=subprocess.STDOUT,
                text=True,
                env=env,
                start_new_session=True,
            )
        else:
            proc = subprocess.Popen(
                command,
                shell=True,
                cwd=workdir,
                stdout=log_file,
                stderr=subprocess.STDOUT,
                text=True,
                env=env,
                start_new_session=True,
            )
    except OSError as exc:
        log_file.close()
        return {"error": str(exc)}
    _BG_JOBS[job_id] = {
        "job_id": job_id,
        "command": command,
        "cwd": workdir,
        "pid": proc.pid,
        "proc": proc,
        "log_file": log_file,
        "log_path": log_path,
        "started_at": datetime.now(timezone.utc).isoformat(),
    }
    return {"job_id": job_id, "pid": proc.pid, "status": "running", "log_path": str(log_path)}


@mcp.tool()
def get_command_status(job_id: str, max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS) -> dict[str, Any]:
    """Check status and output of a background command started with start_background_command."""
    if err := _check_capability("get_command_status"):
        return {"error": err} if "get_command_status" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    job = _BG_JOBS.get(job_id)
    if job is None:
        return {"error": f"Unknown job_id: {job_id}"}
    proc: subprocess.Popen[str] = job["proc"]
    rc = proc.poll()
    if rc is not None and not job["log_file"].closed:
        job["log_file"].close()
    try:
        output = job["log_path"].read_text(encoding="utf-8", errors="replace")
    except OSError:
        output = ""
    return {
        "job_id": job_id,
        "command": job["command"],
        "pid": job["pid"],
        "status": "running" if rc is None else "exited",
        "returncode": rc,
        "output": _truncate(output, max_output_chars),
    }


@mcp.tool()
def list_background_commands() -> list[dict[str, Any]]:
    """List background commands started in this server session."""
    if err := _check_capability("list_background_commands"):
        return {"error": err} if "list_background_commands" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    items: list[dict[str, Any]] = []
    for job_id, job in _BG_JOBS.items():
        rc = job["proc"].poll()
        items.append(
            {
                "job_id": job_id,
                "command": job["command"],
                "pid": job["pid"],
                "status": "running" if rc is None else "exited",
                "returncode": rc,
                "started_at": job["started_at"],
            }
        )
    return items


@mcp.tool()
def kill_command(job_id: str) -> str:
    """Stop a running background command by job ID."""
    if err := _check_capability("kill_command"):
        return {"error": err} if "kill_command" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    job = _BG_JOBS.get(job_id)
    if job is None:
        return f"Unknown job_id: {job_id}"
    proc: subprocess.Popen[str] = job["proc"]
    if proc.poll() is not None:
        return f"Job {job_id} already exited with code {proc.returncode}"
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        proc.wait(timeout=5)
    except OSError as exc:
        return f"Error killing job {job_id}: {exc}"
    finally:
        if not job["log_file"].closed:
            job["log_file"].close()
    return f"Killed job {job_id}"


# ---------------------------------------------------------------------------
# Enhanced Memory & Task tools
# ---------------------------------------------------------------------------


@mcp.tool()
def list_memories(limit: int = 100) -> list[dict[str, Any]]:
    """List all saved memory entries."""
    if err := _check_capability("list_memories"):
        return {"error": err} if "list_memories" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    memories = _load_json_list(MEMORY_FILE)
    return memories[: max(1, min(500, limit))]


@mcp.tool()
def update_task(
    task_id: int,
    title: str | None = None,
    notes: str | None = None,
    priority: str | None = None,
    due_date: str | None = None,
    tags: list[str] | None = None,
    done: bool | None = None,
) -> dict[str, Any] | str:
    """Update fields on an existing task by ID."""
    if err := _check_capability("update_task"):
        return {"error": err} if "update_task" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    tasks = _load_json_list(TASKS_FILE)
    for task in tasks:
        if task["id"] == task_id:
            if title is not None:
                task["title"] = title
            if notes is not None:
                task["notes"] = notes
            if priority is not None:
                task["priority"] = priority
            if due_date is not None:
                task["due_date"] = due_date
            if tags is not None:
                task["tags"] = tags
            if done is not None:
                task["done"] = done
                if done:
                    task["completed_at"] = datetime.now(timezone.utc).isoformat()
                else:
                    task.pop("completed_at", None)
            _atomic_write_json(TASKS_FILE, tasks)
            return task
    return f"Task #{task_id} not found"


# ---------------------------------------------------------------------------
# MCP Resources & Prompts
# ---------------------------------------------------------------------------


@mcp.resource("kobo://system/summary")
def resource_system_summary() -> str:
    """Live snapshot of laptop system resources."""
    return json.dumps(get_system_info(), indent=2)


@mcp.resource("kobo://tasks/open")
def resource_open_tasks() -> str:
    """All currently open tasks."""
    return json.dumps(list_tasks(include_done=False), indent=2)


@mcp.resource("kobo://memory/all")
def resource_all_memories() -> str:
    """All saved memory entries."""
    return json.dumps(list_memories(), indent=2)


@mcp.prompt()
def diagnose_slowdown() -> str:
    """Prompt template to diagnose why the laptop feels slow."""
    return (
        "Check my laptop's performance using `get_system_info`, "
        "`list_processes(sort_by='cpu', limit=15)`, and "
        "`list_processes(sort_by='memory', limit=15)`. "
        "Summarize the top resource consumers and suggest safe fixes."
    )


@mcp.prompt()
def daily_task_review() -> str:
    """Prompt template to review open tasks and prioritize the day."""
    return (
        "Use `list_tasks(include_done=False)` and `list_memories()` to review my current "
        "open tasks and relevant context. Propose a prioritized plan for today."
    )


# ---------------------------------------------------------------------------
# App Control, Power, Services, Reminders & Input Automation
# ---------------------------------------------------------------------------


@mcp.tool()
def list_installed_apps(query: str = "", limit: int = 100) -> list[dict[str, str]]:
    """List installed desktop applications (.desktop entries) on the laptop."""
    if err := _check_capability("list_installed_apps"):
        return {"error": err} if "list_installed_apps" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    q = query.lower().strip()
    dirs = [
        Path.home() / ".local" / "share" / "applications",
        Path("/usr/share/applications"),
        Path("/var/lib/flatpak/exports/share/applications"),
        Path.home() / ".local" / "share" / "flatpak" / "exports" / "share" / "applications",
    ]
    apps: dict[str, dict[str, str]] = {}
    for d in dirs:
        if not d.is_dir():
            continue
        for f in d.glob("*.desktop"):
            app_id = f.stem
            if app_id in apps:
                continue
            name = app_id
            exec_cmd = ""
            no_display = False
            try:
                for line in f.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if line.startswith("Name=") and name == app_id:
                        name = line.split("=", 1)[1].strip()
                    elif line.startswith("Exec=") and not exec_cmd:
                        exec_cmd = line.split("=", 1)[1].strip()
                    elif line.strip() == "NoDisplay=true":
                        no_display = True
            except OSError:
                continue
            if no_display:
                continue
            if q and q not in name.lower() and q not in app_id.lower():
                continue
            apps[app_id] = {"id": app_id, "name": name, "exec": exec_cmd}
    result = sorted(apps.values(), key=lambda a: a["name"].lower())
    return result[: max(1, min(500, limit))]


@mcp.tool()
def launch_app(app_id: str) -> str:
    """Launch an installed desktop application by its desktop ID (e.g. 'org.gnome.Nautilus')."""
    if err := _check_capability("launch_app"):
        return {"error": err} if "launch_app" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    rc, _, err = _run_host_cmd(["gtk-launch", app_id], timeout=10)
    if rc != 0:
        return f"Error launching '{app_id}': {err or f'exit code {rc}'}"
    return f"Launched: {app_id}"


@mcp.tool()
def power_action(action: str) -> str:
    """Perform a session or power action: 'lock', 'suspend', 'reboot', or 'shutdown'."""
    if err := _check_capability("power_action"):
        return {"error": err} if "power_action" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    actions = {
        "lock": ["loginctl", "lock-session"],
        "suspend": ["systemctl", "suspend"],
        "reboot": ["pkexec", "systemctl", "reboot"],
        "shutdown": ["pkexec", "systemctl", "poweroff"],
    }
    if action not in actions:
        return f"Error: Invalid action '{action}'. Use one of: {', '.join(actions)}"
    rc, out, err = _run_host_cmd(actions[action], timeout=30)
    if rc != 0:
        return f"Power action '{action}' failed: {err or f'exit code {rc}'}"
    return out.strip() or f"Executed: {action}"


@mcp.tool()
def get_power_profile() -> str:
    """Get the current power profile via D-Bus (no extra binaries)."""
    if err := _check_capability("get_power_profile"):
        return {"error": err} if "get_power_profile" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    for dest, path in (
        ("org.freedesktop.UPower.PowerProfiles", "/org/freedesktop/UPower/PowerProfiles"),
        ("net.hadess.PowerProfiles", "/net/hadess/PowerProfiles"),
    ):
        rc, out, err = _run_host_cmd(
            [
                "gdbus", "call", "--system",
                "--dest", dest,
                "--object-path", path,
                "--method", "org.freedesktop.DBus.Properties.Get",
                dest, "ActiveProfile",
            ],
            timeout=5,
        )
        if rc == 0 and out.strip():
            return out.strip()
    rc2, out2, err2 = _run_host_cmd(["powerprofilesctl", "get"], timeout=5)
    if rc2 == 0:
        return out2.strip()
    return f"Error getting power profile: {err or err2 or f'exit code {rc}'}"


@mcp.tool()
def set_power_profile(profile: str) -> str:
    """Set the power profile: 'power-saver', 'balanced', or 'performance' via D-Bus."""
    if err := _check_capability("set_power_profile"):
        return {"error": err} if "set_power_profile" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    if profile not in ("power-saver", "balanced", "performance"):
        return "Error: Use 'power-saver', 'balanced', or 'performance'."
    for dest, path in (
        ("org.freedesktop.UPower.PowerProfiles", "/org/freedesktop/UPower/PowerProfiles"),
        ("net.hadess.PowerProfiles", "/net/hadess/PowerProfiles"),
    ):
        rc, _, err = _run_host_cmd(
            [
                "gdbus", "call", "--system",
                "--dest", dest,
                "--object-path", path,
                "--method", "org.freedesktop.DBus.Properties.Set",
                dest, "ActiveProfile",
                f"<'{profile}'>",
            ],
            timeout=5,
        )
        if rc == 0:
            return f"Power profile set to {profile}"
    rc2, _, err2 = _run_host_cmd(["powerprofilesctl", "set", profile], timeout=5)
    if rc2 == 0:
        return f"Power profile set to {profile}"
    return f"Error setting power profile: {err or err2 or f'exit code {rc}'}"


@mcp.tool()
def toggle_wifi(enabled: bool) -> str:
    """Turn Wi-Fi on or off using nmcli."""
    if err := _check_capability("toggle_wifi"):
        return {"error": err} if "toggle_wifi" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    state = "on" if enabled else "off"
    rc, _, err = _run_host_cmd(["nmcli", "radio", "wifi", state], timeout=10)
    if rc != 0:
        return f"Error toggling Wi-Fi: {err or f'exit code {rc}'}"
    return f"Wi-Fi turned {state}"


@mcp.tool()
def toggle_bluetooth(enabled: bool) -> str:
    """Turn Bluetooth on or off using bluetoothctl."""
    if err := _check_capability("toggle_bluetooth"):
        return {"error": err} if "toggle_bluetooth" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    state = "on" if enabled else "off"
    rc, _, err = _run_host_cmd(["bluetoothctl", "power", state], timeout=10)
    if rc != 0:
        return f"Error toggling Bluetooth: {err or f'exit code {rc}'}"
    return f"Bluetooth turned {state}"


@mcp.tool()
def systemd_control(unit: str, action: str = "status", user: bool = True) -> str:
    """Control or inspect a systemd unit ('status', 'start', 'stop', 'restart', 'enable', 'disable')."""
    if err := _check_capability("systemd_control"):
        return {"error": err} if "systemd_control" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    if action not in ("status", "start", "stop", "restart", "enable", "disable"):
        return "Error: Invalid action."
    argv = ["systemctl", "--user", action, unit] if user else (
        ["systemctl", "status", unit] if action == "status" else ["pkexec", "systemctl", action, unit]
    )
    rc, out, err = _run_host_cmd(argv, timeout=30)
    text = (out or err).strip()
    if rc != 0 and action != "status":
        return f"systemctl {action} {unit} failed (exit {rc}): {text}"
    return _truncate(text, DEFAULT_MAX_OUTPUT_CHARS)


@mcp.tool()
def manage_flatpak(action: str = "list", app_id: str = "") -> str:
    """Manage Flatpak apps ('list', 'update', 'install', 'uninstall', 'info')."""
    if err := _check_capability("manage_flatpak"):
        return {"error": err} if "manage_flatpak" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    if action == "list":
        argv = ["flatpak", "list", "--app", "--columns=application,name,version"]
    elif action == "update":
        argv = ["flatpak", "update", "-y"] + ([app_id] if app_id else [])
    elif action in ("install", "uninstall", "info"):
        if not app_id:
            return f"Error: app_id is required for '{action}'."
        argv = ["flatpak", action] + (["-y"] if action in ("install", "uninstall") else []) + [app_id]
    else:
        return "Error: Use 'list', 'update', 'install', 'uninstall', or 'info'."
    rc, out, err = _run_host_cmd(argv, timeout=180)
    if rc != 0:
        return f"Flatpak error: {(err or out).strip() or f'exit code {rc}'}"
    return _truncate((out or "Done").strip(), DEFAULT_MAX_OUTPUT_CHARS)


@mcp.tool()
def view_logs(unit: str = "", lines: int = 50, user: bool = False) -> str:
    """View recent systemd journal logs (journalctl)."""
    if err := _check_capability("view_logs"):
        return {"error": err} if "view_logs" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    n = max(1, min(500, int(lines)))
    argv = ["journalctl", "-n", str(n), "--no-pager"]
    if user:
        argv.append("--user")
    if unit:
        argv.extend(["-u", unit])
    rc, out, err = _run_host_cmd(argv, timeout=15)
    if rc != 0:
        return f"journalctl error: {(err or out).strip() or f'exit code {rc}'}"
    return _truncate(out.strip(), DEFAULT_MAX_OUTPUT_CHARS)


@mcp.tool()
def set_reminder(message: str, delay_seconds: int = 60, title: str = "Kobo Reminder") -> str:
    """Schedule a desktop notification reminder after delay_seconds."""
    if err := _check_capability("set_reminder"):
        return {"error": err} if "set_reminder" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    delay = max(1, int(delay_seconds))
    cmd = f"sleep {delay} && notify-send {json.dumps(title)} {json.dumps(message)}"
    job = start_background_command(cmd)
    if "error" in job:
        return f"Error scheduling reminder: {job['error']}"
    return f"Reminder scheduled in {delay}s (job {job['job_id']}): {message}"


@mcp.tool()
def type_text(text: str) -> str:
    """Type text into the currently focused window (uses wtype or ydotool)."""
    if err := _check_capability("type_text"):
        return {"error": err} if "type_text" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    for cmd in (["wtype", text], ["ydotool", "type", text]):
        rc, _, err = _run_host_cmd(cmd, timeout=10)
        if rc == 0:
            return f"Typed {len(text)} characters."
        last_err = err
    return f"Error typing text: {last_err}"


@mcp.tool()
def press_key(key: str) -> str:
    """Press a key or combo in the focused window (e.g. 'Return', 'Escape', via wtype/ydotool)."""
    if err := _check_capability("press_key"):
        return {"error": err} if "press_key" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    for cmd in (["wtype", "-k", key], ["ydotool", "key", key]):
        rc, _, err = _run_host_cmd(cmd, timeout=5)
        if rc == 0:
            return f"Pressed key: {key}"
        last_err = err
    return f"Error pressing key: {last_err}"


# ---------------------------------------------------------------------------
# Audio Devices, Downloads & OCR
# ---------------------------------------------------------------------------


@mcp.tool()
def list_audio_devices() -> str:
    """List available audio sinks and sources using WirePlumber (wpctl status)."""
    if err := _check_capability("list_audio_devices"):
        return {"error": err} if "list_audio_devices" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    rc, out, err = _run_host_cmd(["wpctl", "status"], timeout=10)
    if rc != 0:
        return f"Error listing audio devices: {err or f'exit code {rc}'}"
    return _truncate(out.strip(), DEFAULT_MAX_OUTPUT_CHARS)


@mcp.tool()
def set_default_audio_device(device_id: int) -> str:
    """Set the default audio sink or source by WirePlumber ID."""
    if err := _check_capability("set_default_audio_device"):
        return {"error": err} if "set_default_audio_device" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    rc, _, err = _run_host_cmd(["wpctl", "set-default", str(device_id)], timeout=5)
    if rc != 0:
        return f"Error setting default audio device {device_id}: {err or f'exit code {rc}'}"
    return f"Default audio device set to {device_id}"


@mcp.tool()
def toggle_mic_mute(mute: bool | None = None) -> str:
    """Mute, unmute, or toggle the default microphone (WirePlumber)."""
    if err := _check_capability("toggle_mic_mute"):
        return {"error": err} if "toggle_mic_mute" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    arg = "toggle" if mute is None else ("1" if mute else "0")
    rc, _, err = _run_host_cmd(["wpctl", "set-mute", "@DEFAULT_AUDIO_SOURCE@", arg], timeout=5)
    if rc != 0:
        return f"Error toggling mic mute: {err or f'exit code {rc}'}"
    _, status, _ = _run_host_cmd(["wpctl", "get-volume", "@DEFAULT_AUDIO_SOURCE@"], timeout=5)
    return status.strip() or f"Mic mute: {arg}"


@mcp.tool()
def download_file(url: str, dest: str = "~/Downloads") -> str:
    """Download a file from a URL to the laptop using curl."""
    if err := _check_capability("download_file"):
        return {"error": err} if "download_file" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    target = Path(os.path.expanduser(dest)).resolve()
    if target.is_dir() or dest.endswith("/"):
        target.mkdir(parents=True, exist_ok=True)
        filename = Path(urlsplit(url).path).name or "download"
        target = target / filename
    else:
        target.parent.mkdir(parents=True, exist_ok=True)
    rc, _, err = _run_host_cmd(
        ["curl", "-fSL", "-o", str(target), url],
        timeout=180,
    )
    if rc != 0:
        return f"Error downloading '{url}': {err or f'exit code {rc}'}"
    return f"Downloaded to {target}"


@mcp.tool()
def ocr_screenshot(save_path: str = "", lang: str = "eng") -> str:
    """Take a screenshot and extract visible text using tesseract OCR."""
    if err := _check_capability("ocr_screenshot"):
        return {"error": err} if "ocr_screenshot" in {"run_shell", "run_root_command", "get_system_info", "get_network_info", "add_task", "save_memory", "start_background_command", "get_command_status"} else err
    shot_result = take_screenshot(save_path)
    if not shot_result.startswith("Screenshot saved to "):
        return shot_result
    img_path = shot_result.removeprefix("Screenshot saved to ").strip()
    rc, out, err = _run_host_cmd(["tesseract", img_path, "stdout", "-l", lang], timeout=30)
    if rc != 0:
        return f"OCR error (screenshot saved at {img_path}): {err or f'exit code {rc}'}"
    return _truncate(out.strip(), DEFAULT_MAX_OUTPUT_CHARS) or "(no text detected)"


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the gemini-task-mcp server.")
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http", "sse"],
        default="stdio",
        help="MCP transport mode (default: stdio)",
    )
    parser.add_argument("--host", default="127.0.0.1", help="HTTP host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="HTTP port (default: 8000)")
    parser.add_argument("--oauth", action="store_true", help="Enable OAuth 2.1 for HTTP transports")
    parser.add_argument("--issuer-url", default="", help="Public OAuth issuer URL")
    parser.add_argument("--passcode", default="", help="OAuth approval passcode")
    parser.add_argument("--client-id", default="kobo-mcp", help="Pre-registered OAuth Client ID")
    parser.add_argument("--client-secret", default="", help="Pre-registered OAuth Client Secret")
    args = parser.parse_args()

    if args.transport == "stdio":
        mcp.run(transport="stdio")
    else:
        if _OAUTH_PROVIDER is not None:
            print(f"OAuth 2.1 enabled (issuer: {_OAUTH_PROVIDER.issuer_url})", flush=True)
        run_kwargs: dict[str, Any] = {
            "transport": args.transport,
            "transport_security": TransportSecuritySettings(enable_dns_rebinding_protection=False),
        }
        if args.transport == "streamable-http":
            run_kwargs["stateless_http"] = True
        mcp.run(**run_kwargs)


if __name__ == "__main__":
    main()
