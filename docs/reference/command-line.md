# Command line

apctl's commands and options, and those of `informdump`, the companion tool for inform
traffic. `apctl <command> --help` prints the same descriptions.

## apctl

```text
apctl <COMMAND>
```

| Command | Does |
|---|---|
| `serve` | runs the controller |
| `hash-password` | reads a password from stdin and prints its Argon2id hash, for `--users-file` |
| `debug-render` | prints the config apctl would generate for one AP |
| `debug-syslog` | decodes AP syslog datagrams in a pcap file by trying each known syslog key |

`apctl --version` prints the version. The container image runs `apctl serve`.

## apctl serve

```text
apctl serve [OPTIONS]
```

Each option can also be set with its environment variable. An option given on the
command line takes precedence.

### Mode

| Option | Variable | Default | Description |
|---|---|---|---|
| `--active[=<bool>]` | `APCTL_ACTIVE` | `true`, unless a shadow source is given | Active mode: answer the APs' informs and push configs. `--active=false` starts neither mode, only the web UI over what is stored. Cannot be combined with `--shadow` or `--shadow-cmd`. |
| `--shadow <path>` | `APCTL_SHADOW` | | Shadow mode: the pcap stream to read: `-` for stdin, or a file or FIFO path. Cannot be combined with `--shadow-cmd`. |
| `--shadow-cmd <command>` | `APCTL_SHADOW_CMD` | | Shadow mode: a command whose stdout is a pcap stream. Restarted if it ends. |
| `--inform-port <port>,…` | `APCTL_INFORM_PORT` | `8080` | Shadow mode: the inform port(s) in the capture, comma-separated or repeated. |
| `--keys <file>` | `APCTL_KEYS` | | Device keys: a settings-only `.unf` backup of the Network Application, a settings snapshot (`.json`), or a JSON map of AP MAC to key. Shadow mode reads informs with them. Active mode takes each AP's key from the imported settings, and from this file only for an AP whose record has none. |
| `--emulate-version <version>` | `APCTL_EMULATE_VERSION` | `10.6.106` | The controller version claimed in rendered configs (`unifi.version`). |

### Listening

| Option | Variable | Default | Description |
|---|---|---|---|
| `--listen <addr:port>` | `APCTL_LISTEN` | `127.0.0.1:8090` (`0.0.0.0:8090` in the image) | Web UI and API. |
| `--inform-listen <addr:port>` | `APCTL_INFORM_LISTEN` | `0.0.0.0:8080` | Active mode: where informs are received. |
| `--syslog-listen <addr:port>` | `APCTL_SYSLOG_LISTEN` | `0.0.0.0:5514` in active mode; none in shadow mode | UDP address for AP syslog. Without this option, a taken port leaves apctl without syslog; with it, a taken port fails the start. In shadow mode syslog sent to the other controller on port 5514 is also read from the capture. |
| `--stun-listen <addr:port>` | `APCTL_STUN_LISTEN` | `0.0.0.0:3478` | Active mode: where STUN is answered (the APs' `stun_url`; also used to ask APs to inform at once). |
| `--inform-url <url>` | `APCTL_INFORM_URL` | the one the managed APs use | Active mode: the URL APs adopted over SSH are told to inform to, `http://host[:port]/inform`. Configs name its host and port only for an AP whose record has no inform URL. |
| `--trusted-proxies <addr or CIDR>,…` | `APCTL_TRUSTED_PROXIES` | none | Reverse proxies in front of apctl. Only on connections from these are `X-Forwarded-For` (the login throttle, AP addresses), `X-Forwarded-Host` (the origin check of the live socket and terminals) and `X-Forwarded-Proto` (the session cookie's Secure flag) believed. |

### Storage and login

| Option | Variable | Default | Description |
|---|---|---|---|
| `--data-dir <dir>` | `APCTL_DATA_DIR` | `data` (`/data` in the image) | The data directory; see [Ports, files and exit statuses](ports-and-files.md#data-directory). |
| `--backup-key <file>` | `APCTL_BACKUP_KEY` | | A file holding the 64-hex-character key that encrypts backups. Without it backups are written unencrypted. |
| `--users-file <file>` | `APCTL_USERS_FILE` | | The account, one `username:argon2-hash` line, kept by hand. Without it apctl keeps its own account in the data directory. Cannot be combined with `--no-login`. |
| `--no-login` | `APCTL_NO_LOGIN` | | No account and no login. Anyone who reaches the web UI sees everything but the Wi-Fi passphrases, the SNMP community, backup downloads and the AP terminals, and can change nothing. |
| `--oui-file <file>` | `APCTL_OUI_FILE` | `/usr/share/apctl/oui.csv` | IEEE MAC prefix registry for manufacturer names. Optional. |

## apctl hash-password

```text
apctl hash-password
```

Reads one line from stdin, the password, and prints its Argon2id hash. The password must
have at least 8 characters.

```sh
printf '%s\n' 'correct horse battery' | apctl hash-password
```

## apctl debug-render

```text
apctl debug-render --state <file> --inform <file> --mac <mac> [--cfgversion <token>]
```

| Option | Default | Description |
|---|---|---|
| `--state <file>` | | Settings: a `.unf` backup of the Network Application, or a settings snapshot (`.json`). |
| `--inform <file>` | | The AP's latest inform payload as JSON, for example from `informdump pcap --save`. |
| `--mac <mac>` | | The AP. |
| `--cfgversion <token>` | `0000000000000000` | The config version written into the config. |

Renders with the default `--emulate-version`.

## apctl debug-syslog

```text
apctl debug-syslog --keys <file> [--port <port>] <pcap>
```

| Option | Default | Description |
|---|---|---|
| `<pcap>` | | The pcap file. |
| `--keys <file>` | | Device keys, as for `serve --keys`. |
| `--port <port>` | `5514` | The syslog port in the capture. |

## informdump

```text
informdump <COMMAND>
```

Built separately: `cargo build --release -p informdump`. It is not in the container
image. `--keys <file>`, where a command has it, takes the same files as `serve --keys`.

| Command | Does |
|---|---|
| `decode` | decodes a single raw inform packet (an HTTP body) from a file |
| `pcap` | decodes every inform exchange in a pcap or pcapng file (`-` for stdin) |
| `sanitize` | writes sanitised copies of decoded payload files, and of a `.unf` backup as the JSON snapshot an import makes of it; refuses to write if any original value survives |
| `simulate` | replays the informs in a capture to a local controller as the APs, adopting pushed configs like an AP |
| `demo` | writes a made-up site's capture (three APs, their clients, syslog) as pcap to stdout (`--hours`, default 24, at most a year; `--live` to keep reporting in real time) |
| `demo-state` | prints the made-up site's settings and AP keys that go with `demo` |
| `watch` | follows a live capture on stdin and prints config pushes and new devices as they happen |

`informdump <command> --help` lists each command's options.
