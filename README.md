# rust-apctl

A lightweight, self-hosted controller for **UniFi access points**. It replaces the UniFi
Network Application on sites that only have UniFi APs. apctl is a single Rust binary with
an embedded web UI and stores everything in SQLite. It speaks the APs' own inform protocol,
so the APs need no changes.

> Not affiliated with Ubiquiti Inc. UniFi is a trademark of Ubiquiti Inc.

![Overview](docs/screenshots/overview.png)

## Overview

### Features

- Monitoring of APs, radios, networks and clients, with a year of history
- Figures the official app doesn't show: each AP's latency to its gateway, its flash wear,
  its failures to reach the controller and its radios' timeouts, and each client's TCP
  round trips
- Events, browser alerts, a connection log with per-stage timings, and roaming analysis
- AP syslog with full-text search
- Neighbouring networks, channel planning and nightly auto-channel
- SSID, AP and site settings editors with per-AP previews, plus schedules, speed limits
  and SNMP
- Adoption, firmware upgrades, device and client actions, a browser terminal on the APs
  (SSH), and backups, encrypted with a key you provide

Tested with U6-Mesh APs on firmware 8.8, against Network Application 10.6.

| | |
|---|---|
| ![AP](docs/screenshots/device.png) | ![Client](docs/screenshots/client.png) |
| ![Clients](docs/screenshots/clients.png) | ![Networks](docs/screenshots/networks.png) |
| ![Radios](docs/screenshots/radios.png) | ![Events](docs/screenshots/events.png) |

These screenshots use mock data from `informdump demo`.

### Not supported yet

- **Wireless meshing.** apctl always sends the APs meshing off, whatever the imported
  settings say. Don't switch a site whose APs mesh (or need to) over to apctl yet.
- A tagged management VLAN, guest portals, Hotspot 2.0, and 6 GHz / Wi-Fi 7 features.

## Usage

### Quick start

1. **Start apctl:**

   ```sh
   docker run -d --name apctl --restart unless-stopped -v apctl-data:/data \
     -p 8090:8090 -p 8080:8080 -p 5514:5514/udp -p 3478:3478/udp ghcr.io/trexx/rust-apctl
   ```

2. **Make the account.** Open `http://<host>:8090`. It asks for a setup code: run
   `docker logs apctl` to see it. apctl prints it at each start until an account exists.

3. **Bring in your site.** The Overview offers two ways:
   - [Move over from the UniFi Network Application](#moving-from-the-unifi-network-application)
     by uploading its backup.
   - [Start a new site](#starting-a-new-site) from nothing.

Until it has settings, apctl leaves the APs alone. Once it has them, it is the APs'
controller: whatever informs to it is answered and configured.

apctl uses the same ports as the UniFi Network Application. On the host where that runs,
download its backup and stop it before starting apctl, or run apctl on another host.

### Moving from the UniFi Network Application

1. In the Network Application, download a **settings-only backup** (a `.unf` file). Only
   the format that Network Application 10.6 writes can be read.
2. In apctl, upload it on the Overview (or later, on the Settings page). That brings the
   APs and their keys, the SSIDs, the networks and the site settings, and the names of
   your clients.
3. Stop the other controller (already done if apctl took its place on the same host). The
   APs inform to apctl as soon as the name or address they inform to (often `unifi`)
   reaches apctl's port 8080 instead.

The file holds the APs' keys and your Wi-Fi passwords, so keep it private.

What an import keeps of the clients: those with a name, a note or a setting (speed
limit, block, AP lock, fixed address). The rest are only MACs the other controller ever
saw. Names you set in apctl are kept; other clients take the other controller's names.
An import replaces apctl's other settings.

Instead of a backup, apctl also takes a snapshot (a `.json` file) made with `informdump
import`, which reads the other controller's database directly (see
[development](docs/development.md)).

### Starting a new site

Choose the country and time zone where the APs are, then:

1. Add your SSIDs on the **Config** page.
2. Adopt the APs on the **Overview**. They appear there once they inform to apctl: an AP
   that is reset to factory settings looks for `http://unifi:8080/inform`, so point the
   name `unifi` at apctl on your DNS. Or use **Adopt by IP**: apctl logs in to the AP over
   SSH (with the login you give, or else the site's and then the factory ones) and points
   it here.

### Running it

**Ports.** 8090/tcp is the web UI. The APs use 8080/tcp (inform), 5514/udp (syslog) and
3478/udp (STUN). The configs apctl pushes name the ports it listens on, so if you change
the syslog port with `--syslog-listen`, the APs follow.

**Data.** Everything is in `/data` (`--data-dir`). Backups are made and restored on the
Settings page. They hold the APs' keys and the Wi-Fi passphrases, and are encrypted only
with `--backup-key` (`APCTL_BACKUP_KEY`): a file holding a 64-hex-character key, for
example from `openssl rand -hex 32`. Keep a copy of the key elsewhere, since an encrypted
backup can't be restored without it, and with a key apctl restores only backups sealed
with it.

apctl counts on being started again when it ends: it ends itself to apply a restore (exit
status 75), and when its engine or its database writer has stopped (70). Hence
`--restart unless-stopped` above.

**If apctl refuses to start** because its stored settings cannot be read (it would push
configs made from none), start it once with `--active=false` (`APCTL_ACTIVE=false`),
restore a backup or import the settings again, then start it without. A restart policy
only repeats the refusal.

### More

- [Kubernetes](docs/kubernetes.md): an example StatefulSet.
- [Shadow mode](docs/shadow-mode.md): run apctl next to the official controller, learning
  from a capture of its traffic without talking to the APs, to compare their configs
  before switching.

## Configuration

**The account.** apctl keeps one, in its data directory (the file `accounts`). You change
its password on the Settings page, which asks for the current one. Backups don't include
it, so a restore keeps it. Two alternatives:

- `--users-file` (`APCTL_USERS_FILE`) reads the account from a file you keep by hand, for
  example as a Kubernetes secret: one `username:hash` line, the hash made by
  `apctl hash-password`.
- `--no-login` (`APCTL_NO_LOGIN`) runs without an account. Anyone who can reach port 8090
  sees everything except the Wi-Fi passphrases, the SNMP community and backup downloads,
  and can neither change anything nor open an AP terminal.

**Behind a reverse proxy**, list its addresses with `--trusted-proxies`
(`APCTL_TRUSTED_PROXIES`, IPs or CIDR ranges). Only then is its `X-Forwarded-For` header
used, so the login throttle sees each client rather than the proxy.

`apctl serve --help` lists every option, each with its environment variable.

## Development

The demo, building, the checks and CI: [docs/development.md](docs/development.md).

## Releases

Version tags publish the images; [docs/development.md](docs/development.md#releases)
has the steps.

## License

[MIT](LICENSE)
