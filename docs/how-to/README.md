# How-to guides

Each guide takes you to one result on your own site. They assume you know your network:
how your APs reach their controller, your DNS, and your container platform.

## Getting apctl running

Install apctl, then give it its settings, one way or the other.

- [How to run apctl with Docker](run-with-docker.md)
- [How to run apctl on Kubernetes](kubernetes.md)
- [How to move a site from the UniFi Network Application](move-from-unifi.md)
- [How to start a new site](start-new-site.md)

## Before you switch

Run apctl beside the controller you have, and see what it would do, before it manages
anything.

- [How to compare apctl with your controller in shadow mode](shadow-mode.md)

## Tuning the radios

- [How to let Channel AI change widths and power](channel-ai.md)

## Looking into a problem

- [How to capture an AP's traffic](packet-capture.md)
- [How to read a client's link detail](link-detail.md)
- [How to watch a radio's spectrum](spectrum-analyser.md)

## Keeping it running

- [How to back up and restore apctl](backups.md)
- [How to set up the login](login.md)
- [How to run apctl behind a reverse proxy](reverse-proxy.md)
- [How to recover when apctl refuses to start](refuses-to-start.md)
