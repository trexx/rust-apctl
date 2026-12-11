# Shadow mode

In shadow mode apctl runs next to the official controller and never talks to the APs. It
learns everything from a packet capture of that controller's traffic, and a dry run
compares that controller's config pushes with the ones apctl would send. Use it to check
apctl against your site before switching.

Start apctl with one of:

- `--shadow <file or pipe>`: reads a pcap stream.
- `--shadow-cmd <command>`: runs a command that writes one, for example tcpdump over SSH.

and with `--keys` (an `informdump import` snapshot of the other controller), for the APs'
keys to decode their traffic. Shadow mode is never active: it does not adopt, push configs
or answer the APs.

## The capture sidecar

The `ghcr.io/trexx/rust-apctl-capture` image is a tcpdump sidecar. It is published with
each release under the same tags as apctl's, or built with `podman build --target capture .`.

It writes into the pipe its `FIFO` variable names (creating it), capturing what `FILTER`
selects (all traffic when empty), and needs the `NET_RAW` and `NET_ADMIN` capabilities.
Run it next to apctl in a pod that sees the other controller's traffic (`hostNetwork` on
its node), with an `emptyDir` mounted at `/capture` in both containers:

- on the sidecar: `FIFO=/capture/pcap` and `FILTER='tcp port 8080 or udp port 5514'`
  (informs and syslog);
- on apctl: `--shadow /capture/pcap`.

Start from the [Kubernetes example](kubernetes.md), without its host ports.

## The capture's clock

In shadow mode the capture's packet timestamps drive apctl's time. A capture taken on
another machine (a `--shadow-cmd` running tcpdump over SSH, say) needs that machine's
clock on UTC and steady: NTP-synced, not a system clock kept in local time, which steps at
the daylight-saving changes. apctl takes a step of that clock as time passing. A step
ahead makes the APs that haven't informed since look silent until their next inform. A
step back means nothing times out for the length of the step. The sidecar runs on apctl's
node, on its clock.
