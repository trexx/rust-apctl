# Ports, files and exit statuses

What apctl needs from the host it runs on, and how it ends. The options named here are
described in the [command line reference](command-line.md#apctl-serve).

## Ports

| Port | Protocol | Used for | Option | Default |
|---|---|---|---|---|
| 8090 | TCP | web UI and API | `--listen` | `127.0.0.1:8090`; `0.0.0.0:8090` in the container image |
| 8080 | TCP | AP informs, and over HTTPS the APs' packet captures (active mode) | `--inform-listen` | `0.0.0.0:8080` |
| 5514 | UDP | AP syslog | `--syslog-listen` | `0.0.0.0:5514` in active mode |
| 3478 | UDP | STUN (active mode) | `--stun-listen` | `0.0.0.0:3478` |

- These are the UniFi Network Application's ports. In active mode apctl does not start
  if it cannot bind the inform port.
- Without `--syslog-listen`, apctl runs without AP syslog if port 5514 is taken. With
  it, a taken port fails the start.
- The configs apctl pushes name the syslog and STUN ports it listens on, so the APs
  follow a change of `--syslog-listen` or `--stun-listen`.
- In shadow mode apctl listens on the web UI's port, and for syslog only when
  `--syslog-listen` gives an address.
- On the inform port, a connection that opens with a TLS handshake is an AP uploading a
  [packet capture](../how-to/packet-capture.md); any other is an inform.
- A connection that sends no complete request headers in time, or stays idle that long
  between requests, is closed: after 30 s on the inform port, 120 s on the web UI's (longer
  than reverse proxies keep idle connections). A WebSocket (the live view, a terminal) is
  not affected once open.

## Data directory

`--data-dir` (`APCTL_DATA_DIR`), `/data` in the container image.

| Path | Holds |
|---|---|
| `config.db` | settings, devices, clients, events, config pushes and sessions (SQLite) |
| `metrics.db` | time series, in raw, 5-minute and 1-hour tiers (SQLite) |
| `logs.db` | AP syslog, with a full-text index (SQLite) |
| `accounts` | the account, one `username:argon2-hash` line; not with `--users-file` or `--no-login` |
| `backups/` | backups (`.apb`), each with a `.json` description |
| `restore/` | restores staged to be applied at the next start |
| `capture-key.pem` | the key of the certificate the APs upload packet captures to, made at the first active start; readable by apctl's user only |
| `ssh-key` | apctl's own SSH key (Ed25519, OpenSSH format), made at the first active start; readable by apctl's user only; not in backups |
| `captures/` | packet captures (`.tar`), each with a `.json` description; not in backups |

### Backup files

A backup (`.apb`) is a gzip-compressed tar of `manifest.json` and snapshots of
`config.db`, and, with history, of `metrics.db` and `logs.db`. It starts with
`APCTLBK1` and a flags byte (bit 0: encrypted). An encrypted backup is sealed with
AES-256-GCM in 1 MiB chunks under the key from `--backup-key`. Backups do not hold the
`accounts` file or apctl's keys (`capture-key.pem`, `ssh-key`).

## HTTP endpoints

| Path | Answers |
|---|---|
| `/healthz` | `200 ok`; `503` with the reason when the database writer has stopped, is failing or is behind, or when the engine has stopped |

## Exit statuses

| Status | When |
|---|---|
| 0 | stopped by SIGTERM or Ctrl-C |
| 1 | an error, at the start or later; among them settings that cannot be read in active mode, and a port that cannot be bound |
| 70 | the engine or the database writer has stopped |
| 75 | to apply a restore chosen in the web UI |

apctl must be started again after 70 and 75, by a restart policy (Docker's
`--restart unless-stopped`, a pod's `restartPolicy`).

## Container images

| Image | Contents |
|---|---|
| `ghcr.io/trexx/rust-apctl` | apctl and the IEEE manufacturer list, on distroless `cc-debian12:nonroot` |
| `ghcr.io/trexx/rust-apctl-capture` | the tcpdump sidecar for [shadow mode](../how-to/shadow-mode.md) |
| `ghcr.io/trexx/rust-apctl-oui` | the IEEE manufacturer list alone, `/oui.csv`; a build input |

apctl and the capture sidecar are published for each release under the same tags.

### `ghcr.io/trexx/rust-apctl`

- Entrypoint `/usr/local/bin/apctl`, command `serve`.
- User 65532:65532. `/data` is owned by that user.
- Environment: `APCTL_DATA_DIR=/data`, `APCTL_LISTEN=0.0.0.0:8090`.
- The manufacturer list is `/usr/share/apctl/oui.csv` (`--oui-file`).

### `ghcr.io/trexx/rust-apctl-capture`

Runs `tcpdump -p -i any -U -s 0` and writes pcap into a FIFO, which it makes if it does
not exist.

| Variable | Value |
|---|---|
| `FIFO` | path of the FIFO, for example `/capture/pcap` |
| `FILTER` | tcpdump filter; empty captures all traffic. For shadow mode, `tcp port 8080 or udp port 5514` |

It needs the `NET_RAW` and `NET_ADMIN` capabilities. It runs as the image's user and
does not switch user.
