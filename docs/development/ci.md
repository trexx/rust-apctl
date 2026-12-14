# CI workflows

The workflows in `.github/workflows`, and when each runs. Most use the shared actions
and workflows in [trexx/actions](https://github.com/trexx/actions).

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
- **Wiki** (`wiki.yml`), on pushes to `main` that change `docs/`: publishes `docs/` as
  the repository's wiki with the shared `publish-wiki` action. On pull requests that
  change `docs/` it generates the pages without publishing them.
- **Trivy**, daily: scans the published images (`trivy.yml`) and the repository's other
  dependencies, such as web/package-lock.json (`trivy-fs.yml`).

Renovate (`.github/renovate.json`) keeps the crates, npm packages, actions and image
digests up to date.

