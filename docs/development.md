# Development

## Demo

Try the UI without any APs. The demo is a made-up site with three APs and about twenty
clients, played to apctl in [shadow mode](shadow-mode.md):

```sh
scripts/check.sh --web                # builds the web UI (web/dist, with docker or podman); apctl embeds it
cargo build --release                 # apctl
cargo build --release -p informdump   # on its own: it turns on serde_json features apctl is not built with
mkdir -p data   # git-ignored, and kept out of image builds
target/release/informdump demo-state > data/demo.json
target/release/apctl serve --data-dir data/demo --keys data/demo.json \
  --shadow-cmd "target/release/informdump demo --live"   # charts fill in after a minute or two
```

Open <http://127.0.0.1:8090> and make an account with the setup code apctl printed. Then
upload `data/demo.json` on the Settings page for the SSIDs, the client names and the
settings editor.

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
captures that are not in this repository ([captures.md](captures.md)). They read them from
`APCTL_TESTDATA`, and pass without checking anything when it is not set, as in CI.

## CI

- **Test** (`test.yml`), on pull requests and pushes to `main`: `scripts/check.sh`, its
  `--web` check and the `--e2e` browser tests, without the capture fixtures.
- **Container check** (`container-check.yml`), on pull requests and pushes to `main`:
  hadolint on every Dockerfile, through the shared trexx/actions workflow.
- **Image** (`image.yml`), when the Dockerfile, the Cargo manifests or the lock files
  change: builds the runtime image and the capture sidecar without publishing them, and
  checks that each runs (`scripts/image-check.sh` for apctl).
- **Build** (`build.yml`), on a version tag: checks the tag against
  crates/controller/Cargo.toml, runs the tests, publishes the images and checks the
  published ones.
- **Manufacturer list** (`oui.yml`), monthly: fetches the IEEE list (oui/Dockerfile) and
  publishes it as `ghcr.io/trexx/rust-apctl-oui` when it changed. The Dockerfile pins it
  by digest: Renovate opens the bump, the Image workflow builds apctl with the new list,
  and the bump is automerged.
- **Trivy**, daily: scans the published images (`trivy.yml`) and the repository's other
  dependencies, such as web/package-lock.json (`trivy-fs.yml`).

Renovate (`.github/renovate.json`) keeps the crates, npm packages, actions and image
digests up to date.

## Releases

Pushing a version tag (e.g. `0.15.1`) makes CI publish the images, apctl and the capture
sidecar; nothing else pushes them.

`scripts/release.sh 0.15.1` runs all the checks and builds and checks both images locally
before the tag goes out. crates/controller/Cargo.toml and the
[Kubernetes example](kubernetes.md) must name that version. It stops before the checks
unless the capture fixtures are there (`APCTL_TESTDATA`); `--no-fixtures` runs the checks
without them all the same.

`scripts/release.sh 0.15.1 --pin <manifest>` afterwards waits for CI's image and for the
tag's Build run to pass, then pins the image's digest in a manifest. The Build run is
checked with `gh`, which must be logged in; without `gh` installed it pins without that
check, with a note.
