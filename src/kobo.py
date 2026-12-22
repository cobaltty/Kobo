#!/usr/bin/env python3
"""Kobo — GNOME (GTK4 + Libadwaita) controller for gemini-task-mcp."""

from __future__ import annotations

import json
import os
import re
import secrets
import signal
import subprocess
import sys
import threading
from datetime import datetime
from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, Gtk, Pango  # noqa: E402

try:
    from .welcome import KoboWelcomeDialog, needs_onboarding
except ImportError:
    from welcome import KoboWelcomeDialog, needs_onboarding

MCP_DIR = Path.home() / "Projects" / "gemini-task-mcp"
VENV_PYTHON = MCP_DIR / ".venv" / "bin" / "python"
SERVER_SCRIPT = MCP_DIR / "server.py"
TS_URL_RE = re.compile(r"(https://[a-zA-Z0-9.-]+\.ts\.net)")
IN_FLATPAK = Path("/.flatpak-info").exists()


def _host_cmd(cmd: list[str]) -> list[str]:
    return ["flatpak-spawn", "--host", *cmd] if IN_FLATPAK else cmd


@Gtk.Template(filename=str(Path(__file__).resolve().parent / "kobo.ui"))
class KoboWindow(Adw.ApplicationWindow):
    __gtype_name__ = "KoboWindow"
    OAUTH_CONFIG_FILE = Path.home() / ".config" / "kobo" / "oauth.json"
    CAPABILITIES_CONFIG_FILE = Path.home() / ".config" / "kobo" / "capabilities.json"
    DEFAULT_CAPABILITIES = {
        "shell": True,
        "files": True,
        "screen": True,
        "system": True,
        "media": True,
        "input": True,
        "memory": True,
    }

    toast_overlay: Adw.ToastOverlay = Gtk.Template.Child()
    tailscale_banner: Adw.Banner = Gtk.Template.Child()
    status_row: Adw.ActionRow = Gtk.Template.Child()
    toggle_btn: Gtk.Button = Gtk.Template.Child()
    start_spinner: Gtk.Spinner = Gtk.Template.Child()
    toggle_label: Gtk.Label = Gtk.Template.Child()
    transport_row: Adw.ComboRow = Gtk.Template.Child()
    port_row: Adw.EntryRow = Gtk.Template.Child()
    oauth_row: Adw.ExpanderRow = Gtk.Template.Child()
    client_id_row: Adw.ActionRow = Gtk.Template.Child()
    copy_client_id_btn: Gtk.Button = Gtk.Template.Child()
    client_secret_row: Adw.ActionRow = Gtk.Template.Child()
    reveal_secret_btn: Gtk.ToggleButton = Gtk.Template.Child()
    regen_secret_btn: Gtk.Button = Gtk.Template.Child()
    copy_secret_btn: Gtk.Button = Gtk.Template.Child()
    passcode_row: Adw.ActionRow = Gtk.Template.Child()
    reveal_passcode_btn: Gtk.ToggleButton = Gtk.Template.Child()
    regenerate_btn: Gtk.Button = Gtk.Template.Child()
    copy_passcode_btn: Gtk.Button = Gtk.Template.Child()
    sessions_row: Adw.ActionRow = Gtk.Template.Child()
    revoke_tokens_btn: Gtk.Button = Gtk.Template.Child()
    url_row: Adw.ActionRow = Gtk.Template.Child()
    copy_btn: Gtk.Button = Gtk.Template.Child()
    copy_logs_btn: Gtk.Button = Gtk.Template.Child()
    clear_logs_btn: Gtk.Button = Gtk.Template.Child()
    logs_toggle_btn: Gtk.ToggleButton = Gtk.Template.Child()
    log_revealer: Gtk.Revealer = Gtk.Template.Child()
    log_view: Gtk.TextView = Gtk.Template.Child()
    cap_shell_row: Adw.SwitchRow = Gtk.Template.Child()
    cap_files_row: Adw.SwitchRow = Gtk.Template.Child()
    cap_screen_row: Adw.SwitchRow = Gtk.Template.Child()
    cap_system_row: Adw.SwitchRow = Gtk.Template.Child()
    cap_media_row: Adw.SwitchRow = Gtk.Template.Child()
    cap_input_row: Adw.SwitchRow = Gtk.Template.Child()
    cap_memory_row: Adw.SwitchRow = Gtk.Template.Child()

    def __init__(self, app: Adw.Application) -> None:
        super().__init__(application=app)
        self.set_size_request(360, -1)
        self.server_proc: subprocess.Popen[str] | None = None
        self.funnel_proc: subprocess.Popen[str] | None = None
        self.endpoint_url: str = ""
        self.oauth_client_id: str = "kobo-mcp"
        self.oauth_passcode, self.oauth_client_secret = self._load_or_create_oauth_config()
        self.capabilities = self._load_capabilities()
        self._logs_visible: bool = True

        self._init_ui_bindings()
        self._init_capabilities_bindings()
        self._init_actions()
        self.connect("close-request", self._on_close_request)

        if needs_onboarding():
            GLib.idle_add(self._show_welcome_dialog)

    def _show_welcome_dialog(self) -> bool:
        dialog = KoboWelcomeDialog()
        dialog.present(self)
        return False

    def _load_capabilities(self) -> dict[str, bool]:
        caps = dict(self.DEFAULT_CAPABILITIES)
        try:
            if self.CAPABILITIES_CONFIG_FILE.exists():
                data = json.loads(self.CAPABILITIES_CONFIG_FILE.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    for key in caps:
                        if key in data:
                            caps[key] = bool(data[key])
        except Exception:
            pass
        return caps

    def _save_capabilities(self) -> None:
        self.CAPABILITIES_CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
        self.CAPABILITIES_CONFIG_FILE.write_text(
            json.dumps(self.capabilities, indent=2),
            encoding="utf-8",
        )

    def _init_capabilities_bindings(self) -> None:
        row_map = {
            "shell": self.cap_shell_row,
            "files": self.cap_files_row,
            "screen": self.cap_screen_row,
            "system": self.cap_system_row,
            "media": self.cap_media_row,
            "input": self.cap_input_row,
            "memory": self.cap_memory_row,
        }
        for key, row in row_map.items():
            row.set_active(self.capabilities.get(key, True))
            row.connect("notify::active", self._on_capability_toggled, key)

    def _on_capability_toggled(self, row: Adw.SwitchRow, _param: object, key: str) -> None:
        self.capabilities[key] = row.get_active()
        self._save_capabilities()

    def _init_actions(self) -> None:
        shortcuts_action = Gio.SimpleAction.new("show-help-overlay", None)
        shortcuts_action.connect("activate", self._on_show_shortcuts)
        self.add_action(shortcuts_action)

        welcome_action = Gio.SimpleAction.new("show-welcome", None)
        welcome_action.connect("activate", lambda _a, _p: self._show_welcome_dialog())
        self.add_action(welcome_action)

    def _on_show_shortcuts(self, _action: Gio.SimpleAction, _param: GLib.Variant | None) -> None:
        dialog = Gtk.ShortcutsWindow(transient_for=self, modal=True)
        section = Gtk.ShortcutsSection(visible=True)
        group = Gtk.ShortcutsGroup(title="General", visible=True)
        for title, accel in (
            ("Keyboard Shortcuts", "<Ctrl>question"),
            ("Close Window", "<Ctrl>w"),
            ("Quit", "<Ctrl>q"),
        ):
            group.append(Gtk.ShortcutsShortcut(title=title, accelerator=accel, visible=True))
        section.append(group)
        dialog.set_child(section)
        dialog.present()

    def _init_ui_bindings(self) -> None:
        self.client_id_row.set_subtitle(self.oauth_client_id)
        self.client_secret_row.set_subtitle("••••••••")
        self.passcode_row.set_subtitle("••••••••")

        self.tailscale_banner.connect("button-clicked", lambda b: b.set_revealed(False))
        self.toggle_btn.connect("clicked", self._on_toggle_clicked)
        self.port_row.connect("apply", self._on_port_applied)
        self.copy_client_id_btn.connect(
            "clicked",
            lambda _b: self._copy_text(self.oauth_client_id, "OAuth Client ID copied"),
        )
        self.reveal_secret_btn.connect("toggled", self._on_reveal_secret_toggled)
        self.regen_secret_btn.connect("clicked", self._on_regenerate_secret_clicked)
        self.copy_secret_btn.connect(
            "clicked",
            lambda _b: self._copy_text(self.oauth_client_secret, "OAuth Client Secret copied"),
        )
        self.reveal_passcode_btn.connect("toggled", self._on_reveal_passcode_toggled)
        self.regenerate_btn.connect("clicked", self._on_regenerate_passcode_clicked)
        self.copy_passcode_btn.connect("clicked", self._on_copy_passcode_clicked)
        self.revoke_tokens_btn.connect("clicked", self._on_revoke_tokens_clicked)
        self._oauth_guard: bool = False
        self.oauth_row.connect("notify::enable-expansion", self._on_oauth_expansion_toggled)
        self.copy_btn.connect("clicked", self._on_copy_clicked)
        self.copy_logs_btn.connect("clicked", self._on_copy_logs_clicked)
        self.clear_logs_btn.connect("clicked", lambda _b: self.log_buffer.set_text(""))
        self.logs_toggle_btn.connect("toggled", self._on_logs_toggled)

        self.log_buffer = self.log_view.get_buffer()
        self._setup_log_tags()

    def _setup_log_tags(self) -> None:
        self.log_buffer.create_tag("timestamp", foreground="#888a85")
        self.log_buffer.create_tag("error", foreground="#e01b24", weight=Pango.Weight.SEMIBOLD)
        self.log_buffer.create_tag("warning", foreground="#e5a50a")
        self.log_buffer.create_tag("success", foreground="#2ec27e")
        self.log_buffer.create_tag("info", foreground="#3584e4")

    def _on_copy_logs_clicked(self, _btn: Gtk.Button) -> None:
        start, end = self.log_buffer.get_bounds()
        text = self.log_buffer.get_text(start, end, False)
        if text:
            self._copy_text(text, "Logs copied")

    def _on_logs_toggled(self, btn: Gtk.ToggleButton) -> None:
        visible = btn.get_active()
        self._logs_visible = visible
        self.log_revealer.set_reveal_child(visible)
        btn.set_icon_name("pan-down-symbolic" if visible else "pan-end-symbolic")
        btn.set_tooltip_text("Hide logs" if visible else "Show logs")

    def _classify_log_line(self, line: str) -> str | None:
        lower = line.lower()
        if any(k in lower for k in ("error", "traceback", "exception", "failed", "fatal")):
            return "error"
        if any(k in lower for k in ("warn", "deprecated")):
            return "warning"
        if any(k in lower for k in ("https://", "listening", "oauth 2.1 enabled", "started", "uvicorn running")):
            return "success"
        if any(k in lower for k in ("info:", "starting", "stopped.")):
            return "info"
        return None

    def _append_log(self, text: str) -> None:
        stamp = datetime.now().strftime("%H:%M:%S")
        raw_lines = text.splitlines(keepends=True)
        lines = []
        for line in raw_lines:
            if line.startswith("** (flatpak-spawn:"):
                continue
            cleaned = re.sub(r"^(INFO|WARNING|ERROR|DEBUG):\s+", r"\1: ", line)
            lines.append(cleaned)
        if not lines:
            return

        def _do() -> bool:
            for line in lines:
                end_iter = self.log_buffer.get_end_iter()
                if line.strip():
                    self.log_buffer.insert_with_tags_by_name(end_iter, f"[{stamp}] ", "timestamp")
                    end_iter = self.log_buffer.get_end_iter()
                    tag = self._classify_log_line(line)
                    if tag:
                        self.log_buffer.insert_with_tags_by_name(end_iter, line, tag)
                    else:
                        self.log_buffer.insert(end_iter, line)
                else:
                    self.log_buffer.insert(end_iter, line)
            mark = self.log_buffer.create_mark(None, self.log_buffer.get_end_iter(), False)
            self.log_view.scroll_to_mark(mark, 0.0, False, 0.0, 0.0)
            return False

        GLib.idle_add(_do)

    def _set_running_ui(self, running: bool) -> None:
        self.transport_row.set_sensitive(not running)
        self.port_row.set_sensitive(not running)
        self.regenerate_btn.set_sensitive(not running)
        self.regen_secret_btn.set_sensitive(not running)
        self.revoke_tokens_btn.set_sensitive(not running)
        if running:
            self.status_row.set_subtitle("Starting…")
            self.start_spinner.set_visible(True)
            self.toggle_label.set_label("Starting…")
            self.toggle_btn.set_sensitive(False)
            self.toggle_btn.remove_css_class("suggested-action")
            self.toggle_btn.add_css_class("destructive-action")
        else:
            self.status_row.set_subtitle("Stopped")
            self.start_spinner.set_visible(False)
            self.toggle_label.set_label("Start")
            self.toggle_btn.set_sensitive(True)
            self.toggle_btn.remove_css_class("destructive-action")
            self.toggle_btn.add_css_class("suggested-action")
            self.url_row.set_subtitle("Not running")
            self.copy_btn.set_sensitive(False)
            self.endpoint_url = ""

    def _on_toggle_clicked(self, _btn: Gtk.Button) -> None:
        if self.server_proc is not None:
            self._stop_services()
        else:
            self._start_services()

    def _load_or_create_oauth_config(self) -> tuple[str, str]:
        try:
            if self.OAUTH_CONFIG_FILE.exists():
                data = json.loads(self.OAUTH_CONFIG_FILE.read_text(encoding="utf-8"))
                passcode = str(data.get("passcode", ""))
                client_secret = str(data.get("client_secret", ""))
                if passcode and client_secret:
                    return passcode, client_secret
        except (OSError, json.JSONDecodeError):
            pass
        passcode = secrets.token_hex(4)
        client_secret = secrets.token_urlsafe(24)
        self._save_oauth_config(passcode, client_secret)
        return passcode, client_secret

    def _save_oauth_config(self, passcode: str, client_secret: str) -> None:
        try:
            self.OAUTH_CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
            self.OAUTH_CONFIG_FILE.write_text(
                json.dumps({"passcode": passcode, "client_secret": client_secret}, indent=2),
                encoding="utf-8",
            )
            os.chmod(self.OAUTH_CONFIG_FILE, 0o600)
        except OSError:
            pass

    def _copy_text(self, value: str, toast_title: str) -> None:
        clipboard = Gdk.Display.get_default().get_clipboard()
        clipboard.set(value)
        self.toast_overlay.add_toast(Adw.Toast(title=toast_title))

    def _on_revoke_tokens_clicked(self, _btn: Gtk.Button) -> None:
        def _do() -> None:
            removed = False
            for state_path in (
                Path.home() / ".local" / "share" / "kobo" / "oauth_state.json",
                Path(__file__).resolve().parent / "oauth_state.json",
            ):
                try:
                    if state_path.exists():
                        state_path.unlink()
                        removed = True
                except OSError:
                    pass
            if self.server_proc is not None:
                self.toast_overlay.add_toast(
                    Adw.Toast(title="Saved tokens cleared; restart server to disconnect active sessions")
                )
            elif removed:
                self.toast_overlay.add_toast(Adw.Toast(title="All saved OAuth sessions revoked"))
            else:
                self.toast_overlay.add_toast(Adw.Toast(title="No saved OAuth sessions found"))

        self._confirm_with_passcode(
            "Revoke All OAuth Sessions?",
            "Enter your current OAuth passcode to invalidate all saved tokens and clients.",
            _do,
        )

    def _on_port_applied(self, row: Adw.EntryRow) -> None:
        try:
            port = int(row.get_text().strip() or "8000")
            if not (1024 <= port <= 65535):
                raise ValueError
            if row.get_text() != str(port):
                row.set_text(str(port))
            self.toast_overlay.add_toast(Adw.Toast(title=f"Port set to {port}"))
        except ValueError:
            row.set_text("8000")
            self.toast_overlay.add_toast(Adw.Toast(title="Invalid port; reset to 8000"))

    def _on_reveal_secret_toggled(self, btn: Gtk.ToggleButton) -> None:
        revealed = btn.get_active()
        self.client_secret_row.set_subtitle(self.oauth_client_secret if revealed else "••••••••")
        btn.set_icon_name("view-conceal-symbolic" if revealed else "view-reveal-symbolic")
        btn.set_tooltip_text("Hide Client Secret" if revealed else "Show Client Secret")

    def _on_reveal_passcode_toggled(self, btn: Gtk.ToggleButton) -> None:
        revealed = btn.get_active()
        self.passcode_row.set_subtitle(self.oauth_passcode if revealed else "••••••••")
        btn.set_icon_name("view-conceal-symbolic" if revealed else "view-reveal-symbolic")
        btn.set_tooltip_text("Hide Passcode" if revealed else "Show Passcode")

    def _confirm_with_passcode(self, _heading: str, _body: str, on_confirmed: object) -> None:
        def _worker() -> None:
            try:
                res = subprocess.run(
                    _host_cmd(["pkexec", "true"]),
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                ok = res.returncode == 0
            except (OSError, subprocess.SubprocessError):
                ok = False

            def _finish() -> bool:
                if ok:
                    on_confirmed()  # type: ignore[operator]
                else:
                    self.toast_overlay.add_toast(Adw.Toast(title="Authentication cancelled or failed"))
                return False

            GLib.idle_add(_finish)

        threading.Thread(target=_worker, daemon=True).start()

    def _on_oauth_expansion_toggled(self, row: Adw.ExpanderRow, _pspec: object) -> None:
        if self._oauth_guard:
            return
        new_state = row.get_enable_expansion()

        def _worker() -> None:
            try:
                res = subprocess.run(
                    _host_cmd(["pkexec", "true"]),
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                ok = res.returncode == 0
            except (OSError, subprocess.SubprocessError):
                ok = False

            def _finish() -> bool:
                if not ok:
                    self._oauth_guard = True
                    row.set_enable_expansion(not new_state)
                    self._oauth_guard = False
                    self.toast_overlay.add_toast(Adw.Toast(title="Authentication cancelled or failed"))
                return False

            GLib.idle_add(_finish)

        threading.Thread(target=_worker, daemon=True).start()

    def _on_regenerate_passcode_clicked(self, _btn: Gtk.Button) -> None:
        def _do() -> None:
            self.oauth_passcode = secrets.token_hex(4)
            if self.reveal_passcode_btn.get_active():
                self.passcode_row.set_subtitle(self.oauth_passcode)
            self._save_oauth_config(self.oauth_passcode, self.oauth_client_secret)
            self.toast_overlay.add_toast(Adw.Toast(title="OAuth passcode regenerated"))

        self._confirm_with_passcode(
            "Regenerate OAuth Passcode?",
            "Enter your current OAuth passcode to generate a new one.",
            _do,
        )

    def _on_regenerate_secret_clicked(self, _btn: Gtk.Button) -> None:
        def _do() -> None:
            self.oauth_client_secret = secrets.token_urlsafe(24)
            if self.reveal_secret_btn.get_active():
                self.client_secret_row.set_subtitle(self.oauth_client_secret)
            self._save_oauth_config(self.oauth_passcode, self.oauth_client_secret)
            self.toast_overlay.add_toast(Adw.Toast(title="OAuth Client Secret regenerated"))

        self._confirm_with_passcode(
            "Regenerate Client Secret?",
            "Enter your current OAuth passcode to generate a new Client Secret.",
            _do,
        )

    def _on_copy_passcode_clicked(self, _btn: Gtk.Button) -> None:
        self._copy_text(self.oauth_passcode, "OAuth passcode copied")

    def _detect_tailscale_status(self) -> tuple[str, str]:
        """Return (https_base_url, error_message)."""
        try:
            res = subprocess.run(
                _host_cmd(["tailscale", "status", "--json"]),
                capture_output=True,
                text=True,
                timeout=5,
            )
            if res.returncode != 0 or not res.stdout:
                return "", ""
            cleaned = "\n".join(
                line for line in res.stdout.splitlines() if not line.startswith("** (flatpak-spawn:")
            )
            data = json.loads(cleaned)
            backend_state = str(data.get("BackendState", ""))
            if backend_state and backend_state != "Running":
                return "", f"Tailscale is {backend_state}. Log in to Tailscale to expose the public endpoint."
            dns_name = str(data.get("Self", {}).get("DNSName", "")).rstrip(".")
            if dns_name:
                return f"https://{dns_name}", ""
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
            pass
        return "", ""

    def _on_copy_clicked(self, _btn: Gtk.Button) -> None:
        if not self.endpoint_url:
            return
        clipboard = Gdk.Display.get_default().get_clipboard()
        clipboard.set(self.endpoint_url)
        self.toast_overlay.add_toast(Adw.Toast(title="Endpoint URL copied"))

    def _start_services(self) -> None:
        transport_label = self.transport_row.get_selected_item().get_string()
        transport = transport_label.lower().replace(" ", "-")
        try:
            port = int(self.port_row.get_text().strip() or "8000")
            if not (1024 <= port <= 65535):
                raise ValueError
        except ValueError:
            port = 8000
            self.port_row.set_text("8000")
            self.toast_overlay.add_toast(Adw.Toast(title="Invalid port; using 8000"))
        issuer_url, ts_error = self._detect_tailscale_status()
        if ts_error:
            self.tailscale_banner.set_title(ts_error)
            self.tailscale_banner.set_revealed(True)
        else:
            self.tailscale_banner.set_revealed(False)

        if IN_FLATPAK:
            server_cmd = [
                sys.executable,
                "/app/bin/kobo-server",
                "--transport",
                transport,
                f"--port={port}",
            ]
            server_cwd = None
        else:
            if not VENV_PYTHON.exists() or not SERVER_SCRIPT.exists():
                self._append_log(f"Error: Expected {VENV_PYTHON} and {SERVER_SCRIPT}\n")
                return
            server_cmd = [
                str(VENV_PYTHON),
                str(SERVER_SCRIPT),
                "--transport",
                transport,
                f"--port={port}",
            ]
            server_cwd = str(MCP_DIR)

        self.log_buffer.set_text("")
        self._append_log(f"Starting server (--transport {transport}, port {port})...\n")

        self.funnel_proc = subprocess.Popen(
            _host_cmd(["tailscale", "funnel", str(port)]),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            start_new_session=True,
        )
        suffix = "/sse" if transport == "sse" else "/mcp"
        self._current_suffix = suffix

        if not issuer_url and self.funnel_proc.stdout is not None:
            found_url: list[str] = []
            done_evt = threading.Event()

            def _wait_funnel_url() -> None:
                assert self.funnel_proc is not None and self.funnel_proc.stdout is not None
                for line in self.funnel_proc.stdout:
                    self._append_log(line)
                    m = TS_URL_RE.search(line)
                    if m:
                        found_url.append(m.group(1))
                        done_evt.set()
                        break

            threading.Thread(target=_wait_funnel_url, daemon=True).start()
            done_evt.wait(timeout=3.0)
            if found_url:
                issuer_url = found_url[0]

        if issuer_url:
            self.endpoint_url = issuer_url + suffix
            self._update_url_row(self.endpoint_url)

        if self.oauth_row.get_enable_expansion():
            server_cmd.extend(
                [
                    "--oauth",
                    f"--passcode={self.oauth_passcode}",
                    f"--client-id={self.oauth_client_id}",
                    f"--client-secret={self.oauth_client_secret}",
                ]
            )
            if issuer_url:
                server_cmd.append(f"--issuer-url={issuer_url}")

        self.server_proc = subprocess.Popen(
            server_cmd,
            cwd=server_cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            start_new_session=True,
        )
        threading.Thread(target=self._stream_output, args=(self.server_proc, ""), daemon=True).start()
        threading.Thread(
            target=self._stream_output, args=(self.funnel_proc, suffix), daemon=True
        ).start()

        self._set_running_ui(True)

    def _stream_output(self, proc: subprocess.Popen[str], url_suffix: str) -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            self._append_log(line)
            if not url_suffix and "Uvicorn running on" in line:
                GLib.idle_add(self._mark_server_ready)
            if not self.endpoint_url:
                match = TS_URL_RE.search(line)
                if match:
                    url = match.group(1) + (url_suffix or getattr(self, "_current_suffix", "/mcp"))
                    self.endpoint_url = url
                    GLib.idle_add(self._update_url_row, url)

    def _mark_server_ready(self) -> bool:
        self.status_row.set_subtitle("Running")
        self.start_spinner.set_visible(False)
        self.toggle_label.set_label("Stop")
        self.toggle_btn.set_sensitive(True)
        return False

    def _update_url_row(self, url: str) -> bool:
        self.status_row.set_subtitle("Running")
        self.start_spinner.set_visible(False)
        self.toggle_label.set_label("Stop")
        self.toggle_btn.set_sensitive(True)
        self.url_row.set_subtitle(url)
        self.url_row.set_visible(True)
        self.copy_btn.set_sensitive(True)
        return False

    def _stop_services(self) -> None:
        for proc in (self.funnel_proc, self.server_proc):
            if proc is not None and proc.poll() is None:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                except OSError:
                    pass
        self.funnel_proc = None
        self.server_proc = None
        self._append_log("Stopped.\n")
        self._set_running_ui(False)

    def _on_close_request(self, _win: Gtk.Window) -> bool:
        app = self.get_application()
        keep_running = app.get_setting("run_in_background", True) if isinstance(app, KoboApp) else True
        if keep_running and self.server_proc is not None and self.server_proc.poll() is None:
            self.set_visible(False)
            if isinstance(app, KoboApp):
                app.ensure_background_hold()
            return True
        self._stop_services()
        return False


AUTOSTART_FILE = Path.home() / ".config" / "autostart" / "com.cobaltty.Kobo.desktop"
SETTINGS_FILE = Path.home() / ".config" / "kobo" / "settings.json"


def _load_settings() -> dict[str, bool]:
    defaults = {"run_in_background": True, "auto_start_server": False}
    if not SETTINGS_FILE.exists():
        return defaults
    try:
        data = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            defaults.update({k: bool(v) for k, v in data.items() if k in defaults})
    except (OSError, json.JSONDecodeError):
        pass
    return defaults


def _save_settings(settings: dict[str, bool]) -> None:
    try:
        SETTINGS_FILE.parent.mkdir(parents=True, exist_ok=True)
        SETTINGS_FILE.write_text(json.dumps(settings, indent=2), encoding="utf-8")
    except OSError:
        pass


def _autostart_exec_cmd() -> str:
    if IN_FLATPAK:
        return "flatpak run com.cobaltty.Kobo --background"
    return f"{sys.executable} {Path(__file__).resolve()} --background"


def _is_autostart_enabled() -> bool:
    return AUTOSTART_FILE.exists()


def _set_autostart(enabled: bool) -> None:
    if enabled:
        AUTOSTART_FILE.parent.mkdir(parents=True, exist_ok=True)
        content = (
            "[Desktop Entry]\n"
            "Type=Application\n"
            "Name=Kobo\n"
            "Comment=Kobo MCP server and Tailscale Funnel\n"
            f"Exec={_autostart_exec_cmd()}\n"
            "Icon=com.cobaltty.Kobo\n"
            "Terminal=false\n"
            "X-GNOME-Autostart-enabled=true\n"
        )
        AUTOSTART_FILE.write_text(content, encoding="utf-8")
    else:
        AUTOSTART_FILE.unlink(missing_ok=True)


class KoboApp(Adw.Application):
    def __init__(self, version: str = "1.0") -> None:
        super().__init__(
            application_id="com.cobaltty.Kobo",
            flags=Gio.ApplicationFlags.HANDLES_COMMAND_LINE,
        )
        self.version = version
        self._window: KoboWindow | None = None
        self._holding: bool = False
        self._start_in_background: bool = False
        self._settings: dict[str, bool] = _load_settings()

        prefs_action = Gio.SimpleAction.new("preferences", None)
        prefs_action.connect("activate", self._on_preferences)
        self.add_action(prefs_action)

        about_action = Gio.SimpleAction.new("about", None)
        about_action.connect("activate", self._on_about)
        self.add_action(about_action)

        autostart_action = Gio.SimpleAction.new_stateful(
            "autostart", None, GLib.Variant.new_boolean(_is_autostart_enabled())
        )
        autostart_action.connect("change-state", self._on_autostart_changed)
        self.add_action(autostart_action)

        quit_action = Gio.SimpleAction.new("quit", None)
        quit_action.connect("activate", self._on_quit)
        self.add_action(quit_action)

        self.set_accels_for_action("app.preferences", ["<Ctrl>comma"])
        self.set_accels_for_action("app.quit", ["<Ctrl>q"])
        self.set_accels_for_action("window.close", ["<Ctrl>w"])
        self.set_accels_for_action("win.show-help-overlay", ["<Ctrl>question"])

    def get_setting(self, key: str, default: bool = False) -> bool:
        return bool(self._settings.get(key, default))

    def set_setting(self, key: str, value: bool) -> None:
        self._settings[key] = bool(value)
        _save_settings(self._settings)

    def _on_preferences(self, _action: Gio.SimpleAction, _param: GLib.Variant | None) -> None:
        dialog = Adw.PreferencesDialog()
        dialog.set_title("Preferences")

        page = Adw.PreferencesPage()
        page.set_title("General")
        page.set_icon_name("preferences-system-symbolic")

        startup_group = Adw.PreferencesGroup()
        startup_group.set_title("Startup & Background")

        autostart_row = Adw.SwitchRow()
        autostart_row.set_title("Start on Login")
        autostart_row.set_subtitle("Launch Kobo in the background when you log in")
        autostart_row.set_active(_is_autostart_enabled())
        autostart_row.connect(
            "notify::active",
            lambda row, _pspec: self.change_action_state(
                "autostart", GLib.Variant.new_boolean(row.get_active())
            ),
        )
        startup_group.add(autostart_row)

        bg_row = Adw.SwitchRow()
        bg_row.set_title("Run in Background")
        bg_row.set_subtitle("Keep the MCP server running when closing the window")
        bg_row.set_active(self.get_setting("run_in_background", True))
        bg_row.connect(
            "notify::active",
            lambda row, _pspec: self.set_setting("run_in_background", row.get_active()),
        )
        startup_group.add(bg_row)

        auto_srv_row = Adw.SwitchRow()
        auto_srv_row.set_title("Auto-start Server")
        auto_srv_row.set_subtitle("Automatically start the MCP server when Kobo opens")
        auto_srv_row.set_active(self.get_setting("auto_start_server", False))
        auto_srv_row.connect(
            "notify::active",
            lambda row, _pspec: self.set_setting("auto_start_server", row.get_active()),
        )
        startup_group.add(auto_srv_row)

        page.add(startup_group)
        dialog.add(page)
        dialog.present(self._window or self.props.active_window)

    def ensure_background_hold(self) -> None:
        if not self._holding:
            self.hold()
            self._holding = True

    def _release_background_hold(self) -> None:
        if self._holding:
            self.release()
            self._holding = False

    def _on_autostart_changed(self, action: Gio.SimpleAction, value: GLib.Variant) -> None:
        enabled = value.get_boolean()
        _set_autostart(enabled)
        action.set_state(value)
        if self._window is not None:
            msg = "Autostart enabled (starts in background on login)" if enabled else "Autostart disabled"
            self._window.toast_overlay.add_toast(Adw.Toast(title=msg))

    def _on_quit(self, _action: Gio.SimpleAction, _param: GLib.Variant | None) -> None:
        if self._window is not None:
            self._window._stop_services()
        self._release_background_hold()
        self.quit()

    def _on_about(self, _action: Gio.SimpleAction, _param: GLib.Variant | None) -> None:
        about = Adw.AboutDialog(
            application_name="Kobo",
            application_icon="com.cobaltty.Kobo",
            version=self.version,
            developer_name="Riqi Ramadhan",
            comments="GNOME controller for Kobo MCP server and Tailscale Funnel",
        )
        about.present(self._window or self.props.active_window)

    def do_command_line(self, command_line: Gio.ApplicationCommandLine) -> int:
        args = command_line.get_arguments()
        self._start_in_background = "--background" in args
        self.activate()
        return 0

    def do_activate(self) -> None:
        is_first_window = self._window is None
        if self._window is None:
            self._window = KoboWindow(self)
        if self._start_in_background:
            self._start_in_background = False
            self.ensure_background_hold()
            if self._window.server_proc is None or self._window.server_proc.poll() is not None:
                self._window._start_services()
            self._window.set_visible(False)
        else:
            if (
                is_first_window
                and self.get_setting("auto_start_server", False)
                and (self._window.server_proc is None or self._window.server_proc.poll() is not None)
            ):
                self._window._start_services()
            self._window.present()


def main(version: str = "1.0") -> int:
    return KoboApp(version=version).run(sys.argv)


if __name__ == "__main__":
    sys.exit(main())
