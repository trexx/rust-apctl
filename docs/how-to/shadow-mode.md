# How to compare apctl with your controller in shadow mode

This guide runs apctl beside the UniFi Network Application without touching the APs, so
you can see the configs apctl would push to each AP next to the ones the Network
Application pushes, before you switch. apctl reads a packet capture of the Network
Application's traffic and sends nothing.

## Before you begin

- **The APs' keys.** Make a snapshot of the Network Application's database with
  `informdump import` (a `.json` file; see
  [How to build and test apctl](../development/build-and-test.md#build) to build
  `informdump` with the `mongo` feature). A JSON map of AP MAC to key also works, but
  the snapshot is needed anyway in a later step.
- **A capture of the Network Application's traffic**, from a host that sees it: its own
  host, or the node it runs on. Capture informs and syslog
  (`tcp port 8080 or udp port 5514`).
- apctl does not need the APs' ports in shadow mode. Don't publish them on a host where
  the Network Application runs.

## Start apctl in shadow mode

Give apctl the keys with `--keys` and the capture in one of three ways.

- **On Kubernetes, with the capture sidecar.** Start from the
  [Kubernetes guide](kubernetes.md), without its host ports, on the node where the Network
  Application runs. Add the `ghcr.io/trexx/rust-apctl-capture` container beside apctl,
  with `hostNetwork: true` on the pod, the `NET_RAW` and `NET_ADMIN` capabilities on the
  sidecar, and an `emptyDir` mounted at `/capture` in both containers:
  - on the sidecar, `FIFO=/capture/pcap` and `FILTER='tcp port 8080 or udp port 5514'`;
  - on apctl, `--shadow /capture/pcap --keys <snapshot>`.

  The sidecar's image tags follow apctl's (see
  [Container images](../reference/ports-and-files.md#container-images)).
- **With a command that writes the capture**, such as tcpdump over SSH:

  ```sh
  apctl serve --keys snapshot.json \
    --shadow-cmd "ssh root@controller-host tcpdump -i any -U -s 0 -w - 'tcp port 8080 or udp port 5514'"
  ```

  apctl restarts the command if it ends. The capturing host's clock must be on UTC and
  NTP-synced: apctl takes the capture's timestamps as its time (see
  [About shadow mode](../explanation/shadow-mode.md#the-captures-clock)).
- **From a file or a pipe** with `--shadow <path>`, or `--shadow -` for stdin.

If the Network Application is not version 10.6.106, set `--emulate-version` to its
version, so that the configs apctl renders claim the same version as the ones it
compares them with.

## Import the settings

1. Open apctl's web UI and make its account (see
   [How to run apctl with Docker](run-with-docker.md#make-the-account)).
2. On the Overview, import the same snapshot (or a settings-only `.unf` backup).

apctl now sees the APs and their clients as the Network Application does.

## Compare the configs

On the **Config** page, open the **Dry run** tab. For each AP, **Now** compares what
apctl would push with what the Network Application pushed last, for `mgmt_cfg` and
`system_cfg`; **At each config push** keeps the comparison for each push the capture
showed.

To see how apctl handles a change, make it in the Network Application and watch the
comparison of the push it causes. If the tab says that settings changed on the current
controller since the import, import them again before you read the differences.

## Next

When the comparisons match, switch:
[How to move a site from the UniFi Network Application](move-from-unifi.md).
