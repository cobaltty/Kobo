# Kobo

A native GNOME (GTK4 + Libadwaita) app to run, manage, and monitor your local MCP server (`gemini-task-mcp`) and Tailscale Funnel without living in the terminal.

## What's Inside

* **One-click MCP server & Tailscale Funnel** — hit **Start**, Kobo auto-handles port `8000`, checks `tailscale status --json`, and spins up your Funnel URL.
* **Live Tool Permissions** — toggle 7 capability groups right from the app (`Shell & Commands`, `Files & Git`, `Screen & OCR`, `System & Power`, `Audio, Media & Display`, `Clipboard & Input`, `Tasks & Memory`). Changes save to `~/.config/kobo/capabilities.json` and apply immediately—no server restart needed.
* **First-Run Welcome Screen** — a quick onboarding dialog that walks through what Kobo does, checks your system requirements, and verifies Tailscale setup (you can reopen it anytime from the hamburger menu).
* **OAuth 2.1 Support** — built-in Client ID, Client Secret, Passcode, and one-click session revoke for the public endpoint.

## Requirements

* **Fedora / Linux** with GNOME & **Flatpak** (`org.gnome.Platform//51` and `org.gnome.Sdk//51`)
* **Tailscale** installed, logged in, and with **MagicDNS**, **HTTPS Certificates**, and **Funnel** enabled in your Tailscale Admin Console
* **Python 3** (if running directly without Flatpak)
* **Optional host tools:** `wl-clipboard` (clipboard read/write), `tesseract` (OCR screenshots), `playerctl` (media controls)

## Build & Run (Flatpak)

```bash
cd ~/Projects/Kobo
flatpak-builder --user --install --force-clean build-dir com.cobaltty.Kobo.json
flatpak run com.cobaltty.Kobo
```

## Run Directly with Python

If you just want to test it quickly without building the Flatpak (make sure `mcp`, `psutil`, and `pillow` are installed):

```bash
python3 ~/Projects/Kobo/src/kobo.py
```

## Quick Tailscale Setup

1. Install and start Tailscale:
   ```bash
   sudo dnf install tailscale
   sudo systemctl enable --now tailscaled
   sudo tailscale up
   ```
2. Turn on **MagicDNS**, **HTTPS Certificates**, and **Funnel** in the Tailscale Admin Console.
3. Open **Kobo** and hit **Start**—it takes care of the rest!
