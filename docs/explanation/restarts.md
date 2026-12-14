# About restarts and health checks

apctl ends itself in some situations and expects to be started again. This page is
about why, and how that shapes the way it is deployed.

## Ending rather than limping

apctl's work is done by two threads: the engine, which turns what the APs send into the
live view, and the database writer. If either ends, by a panic, or because the writer
cannot open the databases, nothing more is processed or stored. apctl could go on
serving the web UI and report the problem only on `/healthz`, but a controller that
looks up and does nothing is worse than one that is down. So it exits with status 70
(sysexits' `EX_SOFTWARE`), and relies on its restart policy to start it fresh.

## Restores happen at the start

A restore replaces apctl's databases. That is safe only while nothing has them open, so
a restore chosen in the web UI is staged in the data directory; apctl then exits with
status 75, and applies the staged restore when it starts again, before it opens the
databases. It saves its current state as a backup first, so a restore can itself be
undone.

Both statuses are why apctl must run under a restart policy:
`--restart unless-stopped` with Docker, or a pod's restart policy on Kubernetes.

## Refusing to start

There is one case where a restart does not help. If apctl's stored settings cannot be
read, active mode would answer the APs with configs made from no settings, and so
reconfigure them (see [About apctl and the APs](apctl-and-the-aps.md#answering-means-configuring)).
apctl refuses to start instead, and a restart policy only repeats the refusal. Starting
it with `--active=false` serves the web UI without answering the APs, which is enough
to restore a backup or import the settings again; see
[How to recover when apctl refuses to start](../how-to/refuses-to-start.md).

## Why the probes avoid `/healthz`

`/healthz` answers 503 when the writer has stopped, is failing, or is falling behind,
or when the engine has stopped. That makes it a good readiness probe: a pod in that
state should not get traffic.

It is a poor liveness probe. A writer that is failing, because the disk is full, say, is
not helped by a restart, and a restart loses the writes still queued. A dead engine or
writer already ends apctl with status 70. So the
[Kubernetes example](../how-to/kubernetes.md) checks liveness with a TCP connection.

The start is the same. A restore is applied at the start, and a large one takes time;
a writer failing then must not restart apctl in the middle of it either. The example's
startup probe therefore also uses a TCP connection, and allows five minutes.
