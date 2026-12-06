# Cloudflare DDNS Updater Worker, Web GUI & Desktop Client

> **Disclaimer:** This project (including the Cloudflare Worker backend, encrypted KV storage layer, standalone Web GUI, and desktop client integration) was developed with the assistance of **AI**. Please review the configuration and secrets setup before deploying to production.

A lightweight, self-hosted **Dynamic DNS (DDNS)** solution built on **Cloudflare Workers** featuring an optional **Web GUI** (`public/index.html`), **end-to-end encrypted Cloudflare KV** persistence (`DDNS_KV`), and a companion **Windows Desktop Client** (`DDNS Updater.py` / `DDNS Updater.exe`).

## Features

* **Cloudflare DNS `A` Record Management:** Automatically detects your external IPv4 address (`CF-Connecting-IP` with `api.ipify.org` fallback) and updates your Cloudflare DNS `A` record via the Cloudflare v4 API.
* **Authoritative DNS Record TTL Reporting:** Reads and displays the actual configured TTL directly from the Cloudflare DNS record (rather than decaying DNS cache counters or unapplied UI dropdown selections).
* **Proxied & DNS-Only Support:** Preserves your existing Cloudflare proxy (`orange cloud`) status on updates and automatically handles `Auto` (`ttl: 1`) when proxied.
* **Full KV Encryption at Rest (`AES-256-GCM`):** When `KV_ENC_KEY` is set, **all** KV records—including admin credentials (`gui:auth:v1`), session tokens (`gui:session:*`), and saved updater profiles (`gui:state:v1`)—are encrypted with PBKDF2-derived `AES-256-GCM` keys and key-bound Additional Authenticated Data (AAD), leaving zero plain-text usernames, hostnames, or secrets in KV.
* **Standalone Multi-Slot Web GUI:**
  * Manage multiple DDNS hostnames/endpoints from one browser dashboard.
  * Default `Admin` / `Admin` login with mandatory strong-password rotation on first sign-in.
  * Dark and Light theme toggle, custom IP override, `Update`, `Force Update`, and `Check` actions, plus automatic hourly check scheduling.
  * Can be completely disabled at runtime by setting `WEB_GUI = "false"`.
* **Windows Desktop Client (`.py` & `.exe`):**
  * Includes the Python desktop GUI (`client/DDNS Updater.py`) with custom application icon (`client/app.ico`) and standalone Windows executable (`DDNS Updater.exe` via GitHub Releases).
  * Communicates directly with the Worker REST API using `Authorization: Bearer <DDNS_SECRET>`.

## Repository Structure

```text
├── client/
│   ├── DDNS Updater.py     # Desktop Python DDNS client GUI
│   └── app.ico             # Application icon for the Python script and PyInstaller build
├── dist/                   # PyInstaller build output (gitignored; attach .exe to GitHub Releases)
│   └── DDNS Updater.exe
├── public/
│   └── index.html          # Web GUI control panel (served when WEB_GUI is "true")
├── src/
│   └── worker.js           # Cloudflare Worker entry point (DDNS API, Auth, KV & Encryption)
├── .gitignore
├── README.md
└── wrangler.toml
```

## Prerequisites

1. A **Cloudflare account** with a domain managed by Cloudflare DNS.
2. A **Cloudflare API Token** with `Zone -> DNS -> Edit` permission for your target zone.
3. Your domain's **Zone ID** (found on the domain's **Overview** page in the Cloudflare Dashboard).
4. A **GitHub repository** containing this project structure.

## Deploying from GitHub (Cloudflare Workers Builds)

This Worker is designed to deploy cleanly from GitHub **before** any secrets are configured—secrets are evaluated at request time, not during build or deployment.

### 1. Connect Your GitHub Repository

1. Log in to the **Cloudflare Dashboard** and go to **Workers & Pages**.
2. Select **Create application → GitHub** (or open an existing Worker → **Settings → Builds → Connect**).
3. Authorize the **Cloudflare Workers & Pages** GitHub app, select your repository, and choose your production branch (e.g., `main`).

### 2. Configure the Build Command (Automatic KV Creation)

In the Cloudflare Worker deployment/build settings, set the **Build command** to automatically look up or create the `DDNS_KV` namespace and inject its ID into `wrangler.toml`:

```bash
KV_ID=$(npx wrangler kv namespace list | node -e 'const fs=require("fs");const d=JSON.parse(fs.readFileSync(0,"utf8"));const n=d.find(x=>x.title==="DDNS_KV");if(n)console.log(n.id)'); [ -z "$KV_ID" ] && KV_ID=$(npx wrangler kv namespace create "DDNS_KV" | grep -oE "[a-f0-9]{32}" | head -n 1); sed -i "s/REPLACE_WITH_KV_ID/$KV_ID/g" wrangler.toml
```

### 3. Deploy

Trigger the initial deployment. Once complete, your Worker and static assets (`public/index.html`) will be live on your `*.workers.dev` URL (or custom domain).

## Environment Variables & Secrets

After the initial deployment succeeds, configure your secrets in the Cloudflare Dashboard under **Workers & Pages → `<your-worker>` → Settings → Variables and Secrets** (or via `npx wrangler secret put <NAME>`):

| Name | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `DDNS_SECRET` | **Secret** | Yes | Shared bearer token required to authorize DDNS `check` / `update` / `force_update` calls from the Web GUI and Desktop Client. |
| `CF_API_TOKEN` | **Secret** | Yes | Cloudflare API Token with **DNS Edit** permission for your zone. |
| `CF_ZONE_ID` | **Secret** | Yes | Cloudflare Zone ID for the domain you are updating. |
| `KV_ENC_KEY` | **Secret** | Recommended | Passphrase used to derive `AES-256-GCM` keys to encrypt all `DDNS_KV` records (auth, sessions, and saved slots). |
| `WEB_GUI` | **Variable** | Optional | Set to `"true"` (default in `wrangler.toml`) to serve the Web GUI, or `"false"` to run headless API-only for the desktop client. |

> **Important Note on `KV_ENC_KEY`:** If you log into the Web GUI or save state *before* adding `KV_ENC_KEY`, delete any existing `gui:auth:v1` and `gui:state:v1` keys in `DDNS_KV` after adding `KV_ENC_KEY` so the Worker initializes fresh `enc:v1:...` encrypted records.

## Desktop Client (`DDNS Updater.py` & `DDNS Updater.exe`)

You can run the desktop client either directly via Python or as a standalone Windows executable:

### Option A: Prebuilt Windows Executable (`DDNS Updater.exe`)

1. Download `DDNS Updater.exe` from the repository's **GitHub Releases** page (or build it locally into `dist/DDNS Updater.exe`).
2. Launch `DDNS Updater.exe` and enter your **Hostname**, **Worker URL**, **DDNS Secret**, optional custom **IP Address**, and desired **TTL**.

### Option B: Run from Python Source (`client/DDNS Updater.py`)

```bash
python "client/DDNS Updater.py"
```

### Building the `.exe` with PyInstaller

To package `client/DDNS Updater.py` with `client/app.ico` into `dist/DDNS Updater.exe`:

```bash
pyinstaller --noconfirm --onefile --windowed --icon="client/app.ico" --name="DDNS Updater" "client/DDNS Updater.py"
```

## First-Time Web GUI Setup

1. Open your Worker URL in a browser (ensure `WEB_GUI = "true"`).
2. Enter your **Worker Base URL** and log in with the default credentials:
   * **Username:** `Admin`
   * **Password:** `Admin`
3. You will be prompted immediately to set a strong new password (minimum 8 characters, at least 1 uppercase letter, 1 lowercase letter, 1 number, and 1 symbol).
4. Add one or more DDNS updater cards with your **Hostname**, **Worker URL**, **DDNS Secret**, optional custom **IP Address**, and desired **TTL**, then click **Save Parameters**.

## API Reference

All DDNS actions use `POST /` with JSON payloads and a `Bearer` token matching `DDNS_SECRET`.

### Headers

```http
Content-Type: application/json
Authorization: Bearer YOUR_DDNS_SECRET
```

### Request Body

```json
{
  "action": "update",
  "hostname": "home.example.com",
  "ip": "",
  "ttl": 1
}
```

* `action`:
  * `"check"` — Compares the current DNS `A` record IP against your detected external IPv4 and returns the actual DNS record TTL without modifying Cloudflare DNS.
  * `"update"` — Updates the DNS `A` record only if the IP differs from the target IP (or forces an update if `"force_update"` is passed).
  * `"force_update"` — Unconditionally writes the target IP and TTL to Cloudflare DNS.
* `hostname`: Fully qualified domain name to check or update (must belong to `CF_ZONE_ID`).
* `ip` *(optional)*: Custom IPv4 address. Leave empty (`""`) to use the caller's detected external IPv4.
* `ttl` *(optional)*: Desired record TTL in seconds (`1` for `Auto`, or `60`, `120`, `300`, `600`, `900`, `1800`, `3600`, `7200`, `18000`, `43200`, `86400`).

### Example Response (`check`)

```json
{
  "ok": true,
  "hostname": "home.example.com",
  "record_type": "A",
  "proxy_status": "DNS Only",
  "configured_ip": "203.0.113.42",
  "external_ip": "203.0.113.42",
  "ttl": 1,
  "match": true
}
```

## Security Notes

* **Zero Plain-Text KV Entries:** All Web GUI authentication records, session tokens, and updater configurations stored in `DDNS_KV` are encrypted using `AES-256-GCM` with per-record random IVs and key-specific AAD when `KV_ENC_KEY` is configured.
* **Password Hashing:** User passwords are salted with 128-bit random values and hashed with `SHA-256` before being encrypted into KV.
* **Headless Mode:** Setting `WEB_GUI = "false"` disables all `GET` asset serving and `/api/*` endpoints, exposing only the authenticated `POST /` DDNS endpoint for the desktop client or scripts.