# DeltaDrop

Fast, end-to-end encrypted file sync across Windows, Linux, and macOS using a lightweight self-hosted relay.

## Features

- **Zero-knowledge account login:** Sign in with Relay URL + Username + Password. Argon2id derives `auth_key` and `vault_key` locally; `vault_key` never leaves your device. Relay URLs automatically default to `http://` for Tailscale (`100.64.0.0/10`, `*.ts.net`), `localhost`, `127.0.0.1`, and LAN `:port` addresses, and `https://` otherwise.
- **Multi-user admin & isolated workspaces:** Admins can create, reset, disable, or delete sub-users; each user has an isolated encrypted chunk workspace.
- **Two-way async relay cache:** Publishing or editing a folder uploads deduplicated, encrypted FastCDC chunks to the relay cache so another PC (such as a laptop) can pull changes hours later even while the first PC is asleep or offline. Chunks are evicted automatically by `CHUNK_TTL_HOURS` / `MAX_CACHE_GB` LRU and re-seeded on demand if ever evicted.
- **Safe folder assignment & drive guard:** Assigning a remote share to a parent folder (like `Desktop`) always creates a dedicated `<Parent>/<ShareName>` subfolder and refuses raw OS roots, preventing loose files from ever being dumped onto your Desktop. A hidden `.deltadrop-share` marker protects previously synced shares from pushing mass deletes if a drive is unmounted or a folder is missing.
- **Real E2E encryption:** File contents, filenames, folder names, and device names are encrypted client-side with ChaCha20-Poly1305 before leaving your device.
- **Streaming FastCDC delta sync & lock resilience:** Large files are streamed through a bounded rolling buffer into content-addressed FastCDC chunks and deduplicated before upload without spiking RAM. Locked files (e.g., Unity/IDE locks) are retried briefly and skipped/re-queued instead of failing the entire sync.
- **Two-way 3-way merge & dual-boot baseline:** Concurrent offline edits are detected via baseline tracking (including an in-folder `.deltadrop-baseline.json` so dual-booting Windows/Linux on a shared partition shares one baseline) and preserve your local copy as `*.sync-conflict-*` backups before applying remote changes.
- **Auto-detected ignore presets:** Built-in toggles for Unity (`Library/`, `Temp/`, `Logs/`), Rust (`target/`), Node/Web (`node_modules/`), Python, C/C++/IDE, and Git/OS Junk synced across all devices via the encrypted manifest, plus live path testing.
- **SHA-256 verified auto-updates:** `deltadrop-relay` automatically checks and applies verified updates on every service restart (`ExecStartPre`), and `deltadrop-client` automatically detects when the relay is newer and updates itself on start.

---

## Quick Start (End Users)

### 1. Deploy the Relay (choose one)

#### Option A: Proxmox LXC (one command on your Proxmox node Shell)

Open your Proxmox node **Shell** (not a container Console) as `root` and run:

```bash
curl -fsSL https://raw.githubusercontent.com/LensError/DeltaDrop/main/deploy/setup-proxmox-lxc.sh -o /tmp/setup-proxmox-lxc.sh && bash /tmp/setup-proxmox-lxc.sh
```

The script creates a Debian 12 LXC, downloads and verifies the static `deltadrop-relay` binary, configures your initial admin account, cache limits (`MAX_CACHE_GB`, `CHUNK_TTL_HOURS`), automatic updates on service restart, and ingress (**Tailscale only**, **Caddy2 HTTPS**, or **Cloudflare Tunnel**).

To create additional users from inside the LXC:
```bash
DELTADROP_DATA_DIR=/var/lib/deltadrop deltadrop-relay user create --username alice --password '...'
```

To update an existing LXC later:
- From the Proxmox node Shell: `bash /tmp/setup-proxmox-lxc.sh --update <CTID>`
- Or from inside the LXC: `deltadrop-update`

#### Option B: Docker / Docker Compose

```bash
git clone https://github.com/LensError/DeltaDrop.git
cd DeltaDrop/deploy
docker compose up -d
docker compose exec deltadrop-relay deltadrop-relay user create --username admin --password 'your-password' --admin
```

To enable automatic HTTPS with Caddy:

```bash
TLS_DOMAIN="relay.example.com" docker compose --profile tls up -d
```

---

### 2. Install & Sign In on the Desktop Client

1. Download the latest release for your OS from [GitHub Releases](https://github.com/LensError/DeltaDrop/releases/latest):
   - **Windows:** `deltadrop-client-windows-x86_64.zip`
   - **Linux:** `deltadrop-client-linux-x86_64.tar.gz`
   - **macOS:** `deltadrop-client-macos-arm64.tar.gz`
2. Launch `deltadrop-client`.
3. Sign in with your **Relay URL**, **Username**, **Password**, and **This PC Name**.
4. Choose **+ Add Local Folder** or **Assign Folder** on an unassigned remote share to start two-way syncing.

---

## CLI Flags

- `--config <path>`: Use a custom `deltadrop-config.json` path (default: OS app data directory).
- `--minimized`: Start minimized to the system tray (shows window on first-run setup).
- `--headless`: Run sync daemon without a GUI window (for servers/systemd).

---

## `.deltadropignore`

Ignore rules are stored in `.deltadropignore` at the root of each sync folder and synced across peers. Internal safety patterns (`*.sync-conflict-*`, `.deltadrop-tmp*`, `*.deltadrop-tmp*`, `.deltadropignore`, `.deltadropignore.tmp`, `.deltadrop-share`, `.deltadrop-baseline.json`, `.deltadrop-baseline.json.tmp*`) are always excluded from sync. Example:

```gitignore
*.tmp
*.bak
*.iso
scratch/
```

---

## Building from Source

Requires Rust (`stable`). On Linux, building `deltadrop-client` also requires `libgtk-3-dev`, `libxdo-dev`, and `libayatana-appindicator3-dev` (or pass `-p deltadrop-relay` to build only the relay).

```bash
git clone https://github.com/LensError/DeltaDrop.git
cd DeltaDrop
cargo build --release
```

Binaries are output to `target/release/deltadrop-relay` and `target/release/deltadrop-client` (`.exe` on Windows).
