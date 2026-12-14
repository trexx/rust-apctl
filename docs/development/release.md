# How to release apctl

This guide publishes a new version of apctl and its capture sidecar. CI publishes the
images when a version tag is pushed; nothing else pushes them, so one tag never names
two builds.

## Before you begin

- `crates/controller/Cargo.toml` names the new version, and so does the image line of
  the [Kubernetes example](../how-to/kubernetes.md).
- The capture fixtures are in `APCTL_TESTDATA` (see [Capture fixtures](captures.md)).
  CI never has them, so this is the one place the tests built on them run before a
  release.

## Steps

1. Run the checks, and build and check both images locally:

   ```sh
   scripts/release.sh 0.15.1
   ```

   The script stops at the first failure, and before the checks if the fixtures are
   missing. `--no-fixtures` runs the checks without them all the same, with a note.

2. Tag the version and push the tag:

   ```sh
   git tag 0.15.1 && git push origin 0.15.1
   ```

   The Build workflow checks the tag against `crates/controller/Cargo.toml`, runs the
   tests, publishes `:0.15.1` and `:latest` of apctl and the capture sidecar, and checks
   the published images.

3. If you deploy from a manifest, pin the published image's digest in it:

   ```sh
   scripts/release.sh 0.15.1 --pin <manifest>
   ```

   This waits for CI's image and for the tag's Build run to pass, checks that the image
   was built from `HEAD`, then writes the digest. The Build run is checked with `gh`,
   which must be logged in; without `gh` installed it pins without that check, with a
   note.

## Related

- What the Build workflow runs: [CI workflows](ci.md).
