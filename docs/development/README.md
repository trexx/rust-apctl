# Development

For people who work on apctl. The [demo tutorial](../tutorials/demo.md) is the quickest
way to see a build of your own running.

## Working on the code

- [How to build and test apctl](build-and-test.md): the build, the checks CI runs, and
  the browser tests.
- [How to release apctl](release.md): tagging a version and pinning the published image.
- [CI workflows](ci.md): what each workflow runs, and when.

## What we know about the protocol

apctl's config generator is checked against the official controller's own pushes. These
pages record what those captures show.

- [Protocol observations from real captures](protocol-observations.md): the inform
  transport, config pushes, setting encodings and AP behaviour, as seen on the wire.
- [Capture fixtures](captures.md): the capture session behind the golden tests, how it
  was sanitised, and what each step changed.
