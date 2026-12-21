# rust-apctl

A lightweight, self-hosted controller for **UniFi access points**. It replaces the UniFi
Network Application on sites that only have UniFi APs. apctl is a single Rust binary with
an embedded web UI and stores everything in SQLite. It speaks the APs' own inform protocol,
so the APs need no changes.

> Not affiliated with Ubiquiti Inc. UniFi is a trademark of Ubiquiti Inc.

![Overview](docs/screenshots/overview.png)

## Status
As of 2026-12-01, rust-apctl is used in place of the official Unifi Network Controller for 
managing my own access points. Currently 2x wired U6-Meshes, usually on the latest or EA firmware.

## Features

- Monitoring of APs, radios, networks and clients, with a year of history
- Figures the official app doesn't show: each AP's latency to its gateway, its flash wear,
  its failures to reach the controller and its radios' timeouts, each client's TCP
  round trips, and a live link detail per client (MCS used each way, resends, signal per
  antenna), read from its AP over SSH
- A live spectrum analyser per AP radio, with a waterfall; on 5 GHz also of another 80 MHz
  block, with clients staying connected
- Events, browser alerts, a connection log with per-stage timings, and roaming analysis
- AP syslog with full-text search
- Neighbouring networks, channel planning, and Channel AI: nightly channel moves that can
  also narrow 5 GHz widths and turn power down where your own APs crowd each other
- SSID, AP and site settings editors with per-AP previews, plus schedules, speed limits
  and SNMP
- Adoption, firmware upgrades, device and client actions, a browser terminal on the APs
  (SSH), packet capture on the APs, and backups, encrypted with a key you provide

| | |
|---|---|
| ![AP](docs/screenshots/device.png) | ![Client](docs/screenshots/client.png) |
| ![Clients](docs/screenshots/clients.png) | ![Networks](docs/screenshots/networks.png) |
| ![Radios](docs/screenshots/radios.png) | ![Events](docs/screenshots/events.png) |

These screenshots use mock data from `informdump demo` (see the
[tutorial](docs/tutorials/demo.md)).

### Not supported yet
Functionality I do not use, and thus can't or don't intend on validating.

- **Wireless meshing.** apctl always sends the APs meshing off.
- A tagged management VLAN, guest portals, Hotspot 2.0, and 6 GHz / Wi-Fi 7 features.

See [Compatibility](docs/reference/compatibility.md) for what apctl is tested with.

## Quick start

1. **Start apctl:**

   ```sh
   docker run -d --name apctl --restart unless-stopped -v apctl-data:/data \
     -p 8090:8090 -p 8080:8080 -p 5514:5514/udp -p 3478:3478/udp ghcr.io/trexx/rust-apctl
   ```

   apctl uses the same ports as the UniFi Network Application: stop that first, or run
   apctl on another host.

2. **Make the account.** Open `http://<host>:8090`. It asks for a setup code: run
   `docker logs apctl` to see it.

3. **Bring in your site**, on the Overview:
   [move it over from the UniFi Network Application](docs/how-to/move-from-unifi.md) by
   uploading its backup, or [start a new site](docs/how-to/start-new-site.md).

Until it has settings, apctl leaves the APs alone. Once it has them, it is the APs'
controller.

## Documentation

The documentation is in [`docs/`](docs/README.md), and published as this repository's
[wiki](https://github.com/trexx/rust-apctl/wiki).

- **[Tutorial](docs/tutorials/demo.md)**: explore apctl with a made-up site, no APs needed.
- **[How-to guides](docs/how-to/README.md)**: Docker and Kubernetes, moving a site over,
  shadow mode, backups, the login, reverse proxies, recovery.
- **[Reference](docs/reference/README.md)**: every option, the ports, the data directory,
  the exit statuses, the images.
- **[Explanation](docs/explanation/README.md)**: how apctl takes over the APs, shadow mode,
  restarts, secrets.
- **[Development](docs/development/README.md)**: building, testing, CI and releases.

## License

[MIT](LICENSE)
