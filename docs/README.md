# apctl documentation

apctl is a self-hosted controller for UniFi access points. It replaces the UniFi Network
Application on sites that have only UniFi APs. It is a single Rust binary with an embedded
web UI, and it stores everything in SQLite. It speaks the APs' own inform protocol, so the
APs need no changes.

![Overview](screenshots/overview.png)

The documentation has four parts, plus one for people who work on apctl itself.

## [Tutorials](tutorials/README.md)

Start here if you have not used apctl before. The tutorial runs apctl against a made-up
site, so you need no APs and nothing you do there reaches a real network.

## [How-to guides](how-to/README.md)

Directions for getting apctl running and keeping it running: installing it with Docker or
on Kubernetes, moving a site over from the UniFi Network Application or starting a new
one, checking apctl against your site before you switch, letting Channel AI tune widths and
power, and backups, logins and recovery.

## [Reference](reference/README.md)

The facts to look up while you work: every command-line option and its environment
variable, the ports, the files in the data directory, the exit statuses, the container
images, and what apctl supports.

## [Explanation](explanation/README.md)

Background to read away from the keyboard: how apctl takes the place of the other
controller, why shadow mode exists, how Channel AI decides, what DFS channels ask of an
AP, why apctl ends itself to be restarted, and where its secrets live.

## [Development](development/README.md)

For contributors: building and testing apctl, CI and releases, and what we have learned
from capturing the official controller's traffic.

> Not affiliated with Ubiquiti Inc. UniFi is a trademark of Ubiquiti Inc.
