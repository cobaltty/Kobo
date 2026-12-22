"""First-run onboarding / welcome dialog for Kobo (Bottles-style Adw.Carousel)."""

from __future__ import annotations

import json
import shutil
import subprocess
import threading
from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, GLib, Gtk  # noqa: E402

IN_FLATPAK = Path("/.flatpak-info").exists()
ONBOARDING_FILE = Path.home() / ".config" / "kobo" / "onboarding.json"


def _host_cmd(cmd: list[str]) -> list[str]:
    return ["flatpak-spawn", "--host", *cmd] if IN_FLATPAK else cmd


def needs_onboarding() -> bool:
    try:
        if not ONBOARDING_FILE.exists():
            return True
        data = json.loads(ONBOARDING_FILE.read_text(encoding="utf-8"))
        return not bool(data.get("completed", False))
    except Exception:
        return True


def mark_onboarding_done() -> None:
    ONBOARDING_FILE.parent.mkdir(parents=True, exist_ok=True)
    ONBOARDING_FILE.write_text(json.dumps({"completed": True}, indent=2), encoding="utf-8")


class KoboWelcomeDialog(Adw.Dialog):
    """Bottles-style multi-page welcome & one-click setup dialog."""

    def __init__(self, on_done: callable | None = None) -> None:
        super().__init__()
        self._on_done = on_done
        self.set_title("Welcome to Kobo")
        self.set_content_width(480)
        self.set_content_height(500)
        self.set_can_close(True)

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        self.set_child(root)

        # Top bar with carousel dots + close button
        header = Adw.HeaderBar()
        header.set_show_title(False)
        header.add_css_class("flat")
        self.dots = Adw.CarouselIndicatorDots()
        header.set_title_widget(self.dots)
        root.append(header)

        # Carousel
        self.carousel = Adw.Carousel()
        self.carousel.set_allow_scroll_wheel(True)
        self.carousel.set_vexpand(True)
        self.carousel.set_hexpand(True)
        self.dots.set_carousel(self.carousel)
        root.append(self.carousel)

        self.carousel.append(self._build_page_intro())
        self.carousel.append(self._build_page_permissions())
        self.carousel.append(self._build_page_requirements())
        self.carousel.append(self._build_page_tailscale())

        # Bottom navigation bar
        nav = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        nav.set_margin_top(12)
        nav.set_margin_bottom(20)
        nav.set_margin_start(24)
        nav.set_margin_end(24)

        self.prev_btn = Gtk.Button(icon_name="go-previous-symbolic")
        self.prev_btn.add_css_class("circular")
        self.prev_btn.set_tooltip_text("Previous")
        self.prev_btn.set_sensitive(False)
        self.prev_btn.connect("clicked", lambda _b: self._step(-1))
        nav.append(self.prev_btn)

        spacer = Gtk.Box()
        spacer.set_hexpand(True)
        nav.append(spacer)

        self.next_btn = Gtk.Button(icon_name="go-next-symbolic")
        self.next_btn.add_css_class("circular")
        self.next_btn.add_css_class("suggested-action")
        self.next_btn.set_tooltip_text("Next")
        self.next_btn.connect("clicked", lambda _b: self._step(1))
        nav.append(self.next_btn)

        self.finish_btn = Gtk.Button(label="Get Started")
        self.finish_btn.add_css_class("pill")
        self.finish_btn.add_css_class("suggested-action")
        self.finish_btn.set_visible(False)
        self.finish_btn.connect("clicked", self._on_finish)
        nav.append(self.finish_btn)

        root.append(nav)
        self.carousel.connect("page-changed", self._on_page_changed)

    def _build_page_intro(self) -> Gtk.Widget:
        page = Adw.StatusPage()
        page.set_icon_name("com.cobaltty.Kobo")
        page.set_title("Welcome to Kobo")
        page.set_description(
            "Run your local MCP server and Tailscale Funnel without touching the terminal.\n"
            "Connect your Linux workstation to Gemini with local machine capabilities."
        )
        return page

    def _build_page_permissions(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        box.set_valign(Gtk.Align.CENTER)
        box.set_margin_start(32)
        box.set_margin_end(32)

        icon = Gtk.Image(icon_name="preferences-system-privacy-symbolic")
        icon.set_pixel_size(64)
        icon.add_css_class("accent")
        box.append(icon)

        title = Gtk.Label(label="You Call the Shots")
        title.add_css_class("title-1")
        box.append(title)

        desc = Gtk.Label(
            label=(
                "Flip switches for what Kobo can touch—shell commands, files, "
                "screenshots, audio, and more.\n\n"
                "Changes apply right away, no server restart needed."
            )
        )
        desc.set_wrap(True)
        desc.set_justify(Gtk.Justification.CENTER)
        desc.add_css_class("dim-label")
        box.append(desc)
        return box

    def _build_page_requirements(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.set_valign(Gtk.Align.CENTER)
        box.set_margin_start(32)
        box.set_margin_end(32)

        icon = Gtk.Image(icon_name="computer-symbolic")
        icon.set_pixel_size(56)
        icon.add_css_class("accent")
        box.append(icon)

        title = Gtk.Label(label="Quick System Check")
        title.add_css_class("title-1")
        box.append(title)

        desc = Gtk.Label(label="Making sure your machine has what Kobo needs:")
        desc.set_wrap(True)
        desc.set_justify(Gtk.Justification.CENTER)
        desc.add_css_class("dim-label")
        box.append(desc)

        group = Adw.PreferencesGroup()
        self.req_rows: dict[str, Adw.ActionRow] = {}
        checks = [
            ("python3", "Python 3", "Required to run the MCP server"),
            ("tailscale", "Tailscale", "Exposes Kobo securely via Funnel"),
            ("flatpak-spawn", "Flatpak Spawn", "Needed for host commands in Flatpak"),
            ("wl-copy", "wl-clipboard", "Optional: clipboard read/write"),
            ("tesseract", "Tesseract OCR", "Optional: ocr_screenshot tool"),
            ("playerctl", "playerctl", "Optional: media playback controls"),
        ]
        for cmd, label, subtitle in checks:
            row = Adw.ActionRow(title=label, subtitle=subtitle)
            status_icon = Gtk.Image(icon_name="content-loading-symbolic")
            row.add_suffix(status_icon)
            row._status_icon = status_icon  # type: ignore[attr-defined]
            group.add(row)
            self.req_rows[cmd] = row
        box.append(group)

        self.req_btn = Gtk.Button(label="Re-check Requirements")
        self.req_btn.add_css_class("pill")
        self.req_btn.set_halign(Gtk.Align.CENTER)
        self.req_btn.connect("clicked", lambda _b: self._run_requirements_check())
        box.append(self.req_btn)

        GLib.idle_add(self._run_requirements_check)
        return box

    def _run_requirements_check(self) -> bool:
        self.req_btn.set_sensitive(False)

        def worker() -> None:
            results: dict[str, bool] = {}
            for cmd in self.req_rows:
                if cmd == "flatpak-spawn":
                    results[cmd] = shutil.which("flatpak-spawn") is not None
                    continue
                try:
                    res = subprocess.run(
                        _host_cmd(["which", cmd]),
                        capture_output=True,
                        text=True,
                        timeout=5,
                    )
                    results[cmd] = res.returncode == 0
                except Exception:
                    results[cmd] = False
            GLib.idle_add(self._apply_requirements_results, results)

        threading.Thread(target=worker, daemon=True).start()
        return False

    def _apply_requirements_results(self, results: dict[str, bool]) -> bool:
        for cmd, ok in results.items():
            row = self.req_rows.get(cmd)
            if not row:
                continue
            icon: Gtk.Image = row._status_icon  # type: ignore[attr-defined]
            if ok:
                icon.set_from_icon_name("object-select-symbolic")
                icon.remove_css_class("error")
                icon.add_css_class("success")
            else:
                icon.set_from_icon_name("dialog-warning-symbolic")
                icon.remove_css_class("success")
                icon.add_css_class("error")
        self.req_btn.set_sensitive(True)
        return False

    def _build_page_tailscale(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        box.set_valign(Gtk.Align.CENTER)
        box.set_margin_start(32)
        box.set_margin_end(32)

        icon = Gtk.Image(icon_name="network-wired-symbolic")
        icon.set_pixel_size(64)
        icon.add_css_class("accent")
        box.append(icon)

        title = Gtk.Label(label="Tailscale Check")
        title.add_css_class("title-1")
        box.append(title)

        self.ts_status = Gtk.Label(
            label="Hit the button below to check if Tailscale is ready to go."
        )
        self.ts_status.set_wrap(True)
        self.ts_status.set_justify(Gtk.Justification.CENTER)
        self.ts_status.add_css_class("dim-label")
        box.append(self.ts_status)

        self.ts_spinner = Gtk.Spinner()
        self.ts_spinner.set_visible(False)
        box.append(self.ts_spinner)

        self.ts_btn = Gtk.Button(label="Check Tailscale")
        self.ts_btn.add_css_class("pill")
        self.ts_btn.add_css_class("suggested-action")
        self.ts_btn.set_halign(Gtk.Align.CENTER)
        self.ts_btn.connect("clicked", self._on_check_tailscale)
        box.append(self.ts_btn)

        return box

    def _on_check_tailscale(self, _btn: Gtk.Button) -> None:
        self.ts_btn.set_sensitive(False)
        self.ts_spinner.set_visible(True)
        self.ts_spinner.start()
        self.ts_status.set_text("Checking Tailscale status...")

        def worker() -> None:
            try:
                res = subprocess.run(
                    _host_cmd(["tailscale", "status", "--json"]),
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if res.returncode == 0:
                    data = json.loads(res.stdout or "{}")
                    dns = (data.get("Self") or {}).get("DNSName", "").rstrip(".")
                    state = data.get("BackendState", "")
                    if state == "Running" and dns:
                        msg = f"Ready! Tailscale connected as:\nhttps://{dns}"
                    else:
                        msg = "Tailscale is installed, but not logged in yet.\nRun 'sudo tailscale up' in Terminal to connect."
                else:
                    msg = "Tailscale isn't running or isn't installed yet.\nInstall it via 'sudo dnf install tailscale', then click Start in Kobo."
            except FileNotFoundError:
                msg = "Tailscale command not found.\nInstall it with 'sudo dnf install tailscale' and log in."
            except Exception as exc:
                msg = f"Could not check Tailscale: {exc}"

            GLib.idle_add(self._finish_tailscale_check, msg)

        threading.Thread(target=worker, daemon=True).start()

    def _finish_tailscale_check(self, message: str) -> bool:
        self.ts_spinner.stop()
        self.ts_spinner.set_visible(False)
        self.ts_btn.set_sensitive(True)
        self.ts_status.set_text(message)
        return False

    def _step(self, delta: int) -> None:
        idx = int(round(self.carousel.get_position()))
        target = max(0, min(self.carousel.get_n_pages() - 1, idx + delta))
        self.carousel.scroll_to(self.carousel.get_nth_page(target), True)

    def _on_page_changed(self, _carousel: Adw.Carousel, index: int) -> None:
        last = self.carousel.get_n_pages() - 1
        self.prev_btn.set_sensitive(index > 0)
        self.next_btn.set_visible(index < last)
        self.finish_btn.set_visible(index == last)

    def _on_finish(self, _btn: Gtk.Button) -> None:
        mark_onboarding_done()
        if self._on_done:
            self._on_done()
        self.close()
