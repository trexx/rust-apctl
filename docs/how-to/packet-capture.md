# How to capture an AP's traffic

An AP can record the packets on its Wi-Fi networks or its wired uplink and send them to
apctl, which keeps them for you to download and open in Wireshark. This guide takes one
capture. It needs apctl in active mode, and a login.

## Before you start

- The AP uploads its capture over HTTPS to the address and port it informs to (8080
  unless you changed it). That connection must reach apctl as plain TCP: a port
  forward, a `hostPort` or a TCP load balancer passes it, an HTTP reverse proxy in front
  of the inform port does not. The certificate is apctl's own; the AP checks it by its
  key.
- apctl keeps the captures in its data directory. It refuses one when the data volume
  has less free than twice the size cap, plus 256 MB it keeps for its databases.

## Take a capture

1. Open the AP's page and press **Packet capture**, beside **Terminal**.
2. Choose what to capture:
   - **Wi-Fi, both bands**, **Wi-Fi 2.4 GHz** or **Wi-Fi 5 GHz**: every network of the
     AP on those bands, and the air on those radios.
   - **Network "name"**: that network on every band it is on, and the air on those
     radios.
   - **Wired uplink**.
3. Choose how long it runs, up to 5 minutes, and its size cap, up to 50 MB. The AP stops
   at whichever comes first, or sooner if it runs low on memory (the row then says so).
4. Press **Start**. The AP starts with its next report.

The row follows it: capturing (with the time left), uploading, then done. **Stop** ends
it early, and the AP uploads what it has. Closing the dialog leaves the capture running;
open it again to see where it is. If the page says why an AP cannot capture now
(for example "its firmware cannot capture"), **Start** stays off.

## Open it

Press **Download**. The file is a tar, gzipped on some firmware, of one pcap file per
interface, each named for its interface, and for a Wi-Fi one with its frequency and
network. Unpack it with `tar xf` and open the files in Wireshark. To see them as one,
merge them with `mergecap -w capture.pcapng *.pcap`.

- A network's file holds its clients' traffic as Ethernet frames, decrypted.
- The air's file holds every 802.11 frame the radio heard, from your networks and your
  neighbours', with each frame's radio details. Frames of protected networks stay
  encrypted there.

## Keep in mind

- A capture holds your clients' traffic. Only someone logged in can start or download
  one. Without a login (`--no-login`) the button is not shown, and downloads are
  withheld.
- The firmware turns off the AP's packet acceleration while it captures, so the AP may
  forward less traffic until the capture ends.
- An AP's firmware upgrade waits until its capture ends.
- apctl keeps each AP's five newest captures for a week. **Delete** removes one sooner.
  Backups do not include captures.
