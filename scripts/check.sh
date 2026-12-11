#!/usr/bin/env bash
# The checks a change must pass, listed once for CI (.github/workflows/test.yml) and
# the release gate (scripts/release.sh).
#
# Rust: informdump turns on serde_json's preserve_order, so it is tested on its own:
# the other crates are tested with the features the shipped binary is built with.
# informdump's MongoDB import is behind a feature; the last check keeps it compiling
# and linted.
#
# Web: lint (eslint, no warnings), type-check and build web/, in the Node image the
# Dockerfile builds it with, run by $APCTL_ENGINE, else docker, else podman (the rule
# scripts/image-check.sh follows). npm's download cache is $HOME/.npm, mounted into the
# container. What it writes (web/node_modules, web/dist, the cache) is the caller's:
# rootful Docker runs it as the caller's user; rootless engines (podman, rootless
# Docker) already map the container's root to the caller.
#
# Browser tests (web/e2e): builds apctl and informdump (debug, into $CARGO_TARGET_DIR,
# else target/) and web/dist, which a debug apctl reads from disk, then runs the
# Playwright suite in the Playwright image of web/e2e's @playwright/test version, by
# the same engine rule, on the host's network. The suite starts apctl on a free port
# with `informdump demo` as its capture. Arguments after --e2e go to `playwright test`
# (e.g. a file name, or --grep).
#
#   scripts/check.sh                                # runs the Rust checks in order, stopping at the first failure
#   scripts/check.sh --list                         # prints them, one per line
#   [APCTL_ENGINE=podman] scripts/check.sh --web    # runs the web check
#   [APCTL_ENGINE=podman] scripts/check.sh --e2e [playwright test arguments]
set -euo pipefail

checks=(
  "cargo test --workspace --exclude informdump --locked"
  "cargo test -p informdump --locked"
  "cargo clippy --workspace --all-targets --locked -- -D warnings"
  "cargo clippy -p informdump --features mongo --all-targets --locked -- -D warnings"
)

node_image=docker.io/library/node:26-slim@sha256:d1bc497dd8ceb2b022365a924f667bca16d1cfe64079911ede70f426a8346818
# web/e2e's @playwright/test is this release: the browsers it drives come with the image.
playwright_image=mcr.microsoft.com/playwright:v1.66.0-noble@sha256:34fd38488e4367bb217f88795119f8f07eb2822ee8684d7f24d3430945319bbe

# Sets $engine and $as_caller: the container engine, and what makes the container run
# as the caller where the engine would not (rootful Docker).
pick_engine() {
  engine=${APCTL_ENGINE:-$(command -v docker || command -v podman)} || { echo "the $1 check needs docker or podman" >&2; exit 1; }
  as_caller=()
  if [ "$(id -u)" != 0 ]; then
    # podman --version names podman, also behind a docker shim; rootless Docker lists
    # rootless among its security options.
    about="$("$engine" --version 2>&1 || true) $("$engine" info --format '{{.SecurityOptions}}' 2>/dev/null || true)"
    case $about in
      *podman* | *rootless*) ;;
      *) as_caller=(--user "$(id -u):$(id -g)" -e HOME=/tmp) ;;
    esac
  fi
  mkdir -p "$HOME/.npm"
}

# Runs the shell command $1 in web/ in the Node image.
in_node() {
  "$engine" run --rm ${as_caller[@]+"${as_caller[@]}"} -v "$PWD/web:/web:Z" -v "$HOME/.npm:/npm:Z" -e npm_config_cache=/npm -w /web \
    "$node_image" sh -c "$1"
}

case ${1:-} in
  --list)
    printf '%s\n' "${checks[@]}"
    exit 0 ;;
  --web)
    cd "$(dirname "$0")/.."
    pick_engine web
    in_node "npm ci --no-fund --no-audit && npm run lint && npm run build"
    exit ;;
  --e2e)
    shift
    cd "$(dirname "$0")/.."
    pick_engine e2e
    # informdump on its own: it turns on serde_json features apctl is not built with.
    cargo build --locked -p controller
    cargo build --locked -p informdump
    target=$(realpath "${CARGO_TARGET_DIR:-target}")
    in_node "npm ci --no-fund --no-audit && npm run build"
    # web/ is mounted where the debug apctl was built to read web/dist from: by way of
    # crates/controller/../../web/dist, so that directory has to exist (empty) too.
    exec "$engine" run --rm --network host --shm-size 512m ${as_caller[@]+"${as_caller[@]}"} -v "$PWD/web:$PWD/web:Z" --tmpfs "$PWD/crates/controller" \
      -v "$target/debug/apctl:/opt/apctl/apctl:ro,Z" -v "$target/debug/informdump:/opt/apctl/informdump:ro,Z" \
      -v "$HOME/.npm:/npm:Z" -e npm_config_cache=/npm -e APCTL_BIN=/opt/apctl/apctl -e APCTL_INFORMDUMP=/opt/apctl/informdump -e CI -w "$PWD/web/e2e" \
      "$playwright_image" sh -c 'npm ci --no-fund --no-audit && exec npx playwright test "$@"' sh "$@" ;;
  "") ;;
  *) echo "usage: scripts/check.sh [--list | --web | --e2e [playwright test arguments]]" >&2; exit 2 ;;
esac
cd "$(dirname "$0")/.."
for check in "${checks[@]}"; do
  echo "== $check"
  $check
done
