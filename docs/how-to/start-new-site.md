# How to start a new site

This guide sets up a site in apctl from nothing, with no other controller, and adopts its
APs.

## Before you begin

apctl is running and you have made its account ([Docker](run-with-docker.md),
[Kubernetes](kubernetes.md)).

## Create the site

1. On the Overview, choose the country and the time zone where the APs are, and choose
   **Start a new site**.
2. On the **Config** page, add your SSIDs.

## Adopt the APs

APs appear on the Overview once they inform to apctl. Bring them there one of two ways:

- **By DNS.** An AP reset to factory settings looks for `http://unifi:8080/inform`. Point
  the name `unifi` at apctl's host on your DNS, and the APs show up on their own.
- **By IP.** Use **Adopt by IP** on the Overview. apctl logs in to the AP over SSH, with
  the login you give or else the site's and then the factory ones, and points the AP at
  apctl. To choose the inform URL the AP is given, start apctl with `--inform-url`
  (see the [command line reference](../reference/command-line.md#apctl-serve)).

Then adopt each AP on the Overview.

## Verify

Each adopted AP shows as connected on the Overview, and broadcasts the SSIDs you added.
