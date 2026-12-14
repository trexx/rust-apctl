# How to build and test apctl

This guide builds apctl and `informdump` from source and runs the checks CI runs. To see
a build running against a made-up site, follow the
[demo tutorial](../tutorials/demo.md).

## Build

```sh
scripts/check.sh --web                # lints and builds web/dist in the Dockerfile's Node image
cargo build --release -p controller   # or: podman build --target runtime .
```

`crates/informdump` decodes, imports, sanitises and simulates inform traffic. Run
`informdump --help` for its commands. `informdump import` reads the official controller's
MongoDB and needs `cargo build --release -p informdump --features mongo`.

## Checks

`scripts/check.sh` runs CI's Rust checks and `scripts/check.sh --web` its web check
(with `APCTL_ENGINE`, else docker, else podman; the files it writes are yours either way).

`scripts/check.sh --e2e` runs CI's browser tests (web/e2e, Playwright): it builds apctl,
informdump and web/dist, then drives the UI in the Playwright image against an apctl fed
by `informdump demo`. Arguments after `--e2e` go to `playwright test`, e.g.
`scripts/check.sh --e2e ssid` runs one file.

Some tests compare the configs apctl renders with the official controller's, from
captures that are not in this repository ([Capture fixtures](captures.md)). They read them from
`APCTL_TESTDATA`, and pass without checking anything when it is not set, as in CI.

## Related

- What each CI workflow runs: [CI workflows](ci.md).
- Releasing: [How to release apctl](release.md).
