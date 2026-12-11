# rust-apctl

A lightweight, self-hosted controller for **UniFi access points**. It replaces the UniFi
Network Application on sites that only have UniFi APs. apctl is a single Rust binary with
an embedded web UI and stores everything in SQLite. It speaks the APs' own inform protocol,
so the APs need no changes.

> Not affiliated with Ubiquiti Inc. UniFi is a trademark of Ubiquiti Inc.

![Overview](docs/screenshots/overview.png)

## Features

- Monitoring of APs, radios, networks and clients, with a year of history
- Events, browser alerts, a connection log with per-stage timings, and roaming analysis
- AP syslog with full-text search
- Neighbouring networks, channel planning and nightly auto-channel
- SSID, AP and site settings editors with per-AP previews, plus schedules, speed limits
  and SNMP
- Adoption, firmware upgrades, device and client actions, a browser terminal on the APs
  (SSH), and encrypted backups

Tested with U6-Mesh APs on firmware 8.8, against Network Application 10.6.

| | |
|---|---|
| ![AP](docs/screenshots/device.png) | ![Client](docs/screenshots/client.png) |
| ![Clients](docs/screenshots/clients.png) | ![Networks](docs/screenshots/networks.png) |
| ![Radios](docs/screenshots/radios.png) | ![Events](docs/screenshots/events.png) |

These screenshots use mock data from `informdump demo`.

## Not supported yet

- **Wireless meshing.** apctl always sends the APs meshing off, whatever the imported
  settings say. Don't switch a site whose APs mesh (or need to) over to apctl yet.
- A tagged management VLAN, guest portals, Hotspot 2.0, and 6 GHz / Wi-Fi 7 features.

## Modes

- **Active** (default): apctl is the controller. It uses 8080/tcp (inform),
  5514/udp (syslog) and 3478/udp (STUN), and takes over the APs' keys from the
  imported settings. The configs it pushes name the ports it listens on, so APs
  sending syslog "to this controller" use the `--syslog-listen` port (5514 unless set).
  Until settings are imported it pushes nothing to the APs.
  If its stored settings cannot be read, active mode refuses to start (it would push
  configs made from none): start apctl with `--active=false` (`APCTL_ACTIVE=false`),
  restore a backup or import the settings again, then start it without (a restart
  policy only repeats the refusal).
- **Shadow** (`--shadow` or `--shadow-cmd`): learns everything from a packet capture of
  an existing controller's traffic and never talks to the APs. A dry run compares that
  controller's config pushes with apctl's.

## Run

```sh
docker run -d --name apctl --restart unless-stopped -v apctl-data:/data \
  -p 8090:8090 -p 8080:8080 -p 5514:5514/udp -p 3478:3478/udp ghcr.io/trexx/rust-apctl
docker logs apctl   # shows the setup code
```

Open port 8090 and make the first account with the setup code from the log (printed at
each start until an account exists). More accounts are added on the Settings page.

Then, on the Overview, import the other controller's settings or start a new site. To
import: in the UniFi Network Application, download a settings-only backup (a `.unf`
file) and upload it, or upload a snapshot made with `informdump import` (a `.json` file). That brings the
APs' keys, the SSIDs, the settings editor and the client names. An import names the
clients apctl has not named after the other controller's names, and keeps the names set
in apctl. Of the other controller's clients, an import keeps only those with a name, a
note or a setting (speed limit, block, AP lock, fixed address); the rest are only the
MACs it ever saw. Only backups in the format Network Application 10.6 writes (`bson`)
can be read. Then stop the other controller: the APs inform to apctl once the name or
address they inform to reaches it. A new site starts with no SSID: add them on the
Config page, then adopt the APs on the Overview (they appear there once they inform to
apctl, or adopt one by its address over SSH).

apctl counts on being started again when it ends: it ends itself to apply a restore chosen
in the UI (exit status 75), and when its engine or its database writer has stopped
(70). Hence `--restart unless-stopped` above; on Kubernetes the pod's restart policy
does it.

On Kubernetes (active mode), with the APs' ports on the node and the data on local storage:

```yaml
apiVersion: apps/v1
kind: StatefulSet
metadata: { name: apctl }
spec:
  serviceName: apctl
  selector: { matchLabels: { app: apctl } }
  template:
    metadata: { labels: { app: apctl } }
    spec:
      securityContext: { fsGroup: 65532 }
      containers:
        - name: apctl
          image: ghcr.io/trexx/rust-apctl:0.22.2
          ports:
            - { name: http, containerPort: 8090 }
            - { name: inform, containerPort: 8080, hostPort: 8080 }
            - { name: syslog, containerPort: 5514, hostPort: 5514, protocol: UDP }
            - { name: stun, containerPort: 3478, hostPort: 3478, protocol: UDP }
          readinessProbe: { httpGet: { path: /healthz, port: http } }
          # Not /healthz: a slow or failing writer (a disk full) must not restart apctl and
          # lose its queue; a dead engine or writer thread already exits with status 70.
          livenessProbe: { tcpSocket: { port: http } }
          # Five minutes to start, also not on /healthz: a restore chosen in the UI is applied at
          # start, and a writer failing then must not restart apctl either.
          startupProbe: { tcpSocket: { port: http }, periodSeconds: 5, failureThreshold: 60 }
          volumeMounts:
            - { name: data, mountPath: /data }
  volumeClaimTemplates:
    - metadata: { name: data }
      spec: { accessModes: [ReadWriteOnce], resources: { requests: { storage: 2Gi } } }
```

Expose port 8090 with a Service for the web UI. For shadow mode, drop the host ports, and
feed it a capture with `--shadow` or `--shadow-cmd`, and the other controller's keys
with `--keys` (an `informdump import` snapshot). The
`ghcr.io/trexx/rust-apctl-capture` image, published with each release under the same tags
as apctl's (or built with `podman build --target capture .`), is a tcpdump sidecar for that.
It writes into the pipe its `FIFO` names (creating it), capturing what `FILTER` selects (all
traffic when empty), and needs the `NET_RAW` and `NET_ADMIN` capabilities. Run it next to apctl in a pod
that sees the other controller's traffic (`hostNetwork` on its node), with an `emptyDir`
mounted at `/capture` in both containers, `FIFO=/capture/pcap` and
`FILTER='tcp port 8080 or udp port 5514'` (informs and syslog) on the sidecar, and
`--shadow /capture/pcap` on apctl. `apctl serve --help` lists every option.

In shadow mode the capture's packet timestamps drive apctl's time, so a capture taken on
another machine (a `--shadow-cmd` running tcpdump over SSH, say) needs that machine's clock
on UTC and steady: NTP-synced, not a system clock kept in local time, which steps at the
daylight-saving changes. A step of that clock is taken as time passing (ahead, the APs not
heard from since look silent until their next inform; back, nothing times out for the length
of the step). The sidecar above runs on apctl's node, on its clock.

apctl keeps its accounts in its data directory (the file `accounts`), changed on the
Settings page; they never travel in backups, so a restore keeps them. Instead,
`--users-file` (`APCTL_USERS_FILE`) reads them from a file of `username:hash` lines kept
by hand (`apctl hash-password` makes a line's hash, e.g. for a Kubernetes secret), and
`--no-login` (`APCTL_NO_LOGIN`) runs without accounts: anyone who can reach port 8090
sees everything except the Wi-Fi passphrases, the SNMP community and backup downloads,
and can neither change anything nor open an AP terminal.

Behind a reverse proxy or ingress, list its addresses with `--trusted-proxies`
(`APCTL_TRUSTED_PROXIES`, IPs or CIDR ranges). Only then is its `X-Forwarded-For` header
used, so the login throttle sees each client rather than the proxy.

## Demo

Try the UI without any APs. The demo is a made-up site with three APs and about twenty clients:

```sh
scripts/check.sh --web                # builds the web UI (web/dist, with docker or podman); apctl embeds it
cargo build --release                 # apctl
cargo build --release -p informdump   # on its own: it turns on serde_json features apctl is not built with
mkdir -p data   # git-ignored, and kept out of image builds
target/release/informdump demo-state > data/demo.json
printf '%s' 'demo-password' | target/release/apctl hash-password | sed 's/^/admin:/' > data/users
target/release/apctl serve --data-dir data/demo --keys data/demo.json --users-file data/users \
  --shadow-cmd "target/release/informdump demo --live"   # charts fill in after a minute or two
```

Open <http://127.0.0.1:8090> and log in as `admin` with `demo-password`. Then upload
`data/demo.json` on the Settings page for the SSIDs, the client names and the settings
editor.

## Build

```sh
scripts/check.sh --web                # lints and builds web/dist in the Dockerfile's Node image
cargo build --release -p controller   # or: podman build --target runtime .
```

`crates/informdump` decodes, imports, sanitises and simulates inform traffic. Run
`informdump --help` for its commands. `informdump import` reads the official controller's
MongoDB and needs `cargo build --release -p informdump --features mongo`.

Pushing a version tag (e.g. `0.15.1`) makes CI publish the images, apctl and the capture
sidecar; nothing else pushes them.
`scripts/check.sh` runs CI's Rust checks and `scripts/check.sh --web` its web check
(with `APCTL_ENGINE`, else docker, else podman; the files it writes are yours either way).
`scripts/release.sh 0.15.1` runs them all and builds and checks both images locally before
the tag goes out (crates/controller/Cargo.toml and the Kubernetes example above must name
that version). It stops before the checks unless the capture fixtures are there
(`APCTL_TESTDATA`, [docs/captures.md](docs/captures.md)): the tests built on them, which
compare the rendered config with the official controller's, pass without checking anything
when they are missing, as they do in CI. `--no-fixtures` runs the checks without them all
the same. `scripts/release.sh 0.15.1 --pin <manifest>` afterwards waits for
CI's image and for the tag's Build run to pass, then pins the image's digest in a manifest.
The Build run is checked with `gh`, which must be logged in; without `gh` installed it pins
without that check, with a note.

`scripts/check.sh --e2e` runs CI's browser tests (web/e2e, Playwright): it builds apctl,
informdump and web/dist, then drives the UI in the Playwright image against an apctl fed
by `informdump demo`. Arguments after `--e2e` go to `playwright test`, e.g.
`scripts/check.sh --e2e ssid` runs one file.

## License

[MIT](LICENSE)
