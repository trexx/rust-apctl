# How to read a client's link detail

A client's page shows what its AP reports every minute: signal, rate and retries. The
link detail goes further, read from the AP's driver while you watch: the rates (MCS)
used each way, how often frames are sent again, and the client's signal on each of the
AP's antennas. This guide reads it for one client. It needs apctl in active mode, and a
login.

## Before you start

apctl reads the link detail over SSH, as its terminal does. In **Settings → Site → SSH
access to the APs**:

- **SSH** must be on.
- apctl logs in with its own key when **apctl's key** is on, else with the site's SSH
  password, so password logins must be on unless apctl's key is.

apctl checks the AP's SSH host key against the one the AP reports, and runs nothing on
an AP it can't confirm.

## Read it

1. Open the client's page (it must be connected) and press **Read link detail**.
2. The panel fills within a few seconds and is read again every 2 s while it stays open.
   It follows the client if it moves to another AP.
3. Press **Stop**, or leave the page, when you are done.

Nothing is read until you press the button: opening a client's page alone does not log
in to its AP.

## What it shows

- **Signal per antenna**: the client's signal, and its signal-to-noise ratio, on each
  of the AP's antennas, from the client's last acknowledgement. A large gap between
  antennas can point to the AP's mounting or an obstacle.
- **Last rate** and **average**: the PHY rates the AP last sent and received at, down
  (to the client) and up.
- **Width**: the channel width the client uses.
- **Resends down** and **up**: the share of sends that were resends, since the panel
  opened and since the client joined. A frame sent three times counts as three sends, two
  of them resends, so a poor link shows a high share. Frames the AP gave up on count
  under **Given up**.
- **The rates table**: how many frames used each rate since the panel opened, their
  share, and the share since the client joined. A client that sends at the lowest
  rates (1 Mbps, MCS 0–2) while its signal is weak is near the edge of its AP's range.

The counts since the panel opened start again when the client moves to another AP or
joins again.

## What it costs the AP

Each read is one run of the AP's `apstats` tool, which reads the driver's counters and
writes nothing. On a U6-Mesh, reading every second added about 2% of the AP's CPU in a
test, with no effect on its clients. apctl keeps one SSH session per AP open while it
reads and closes it 2 minutes after the last read. Several pages open on one client
share one read.

## If it can't be read

When the page can tell that apctl can't log in to the APs (outside active mode, with a
read-only login, or with SSH off in the site's settings), the button is greyed out and
says why, with a link to the settings where they are why. The AP page's **Terminal**
button is greyed out likewise.

Otherwise the panel says why and tries again every 10 s: SSH off in the site's settings, the AP
offline, a host key apctl doesn't know yet (it learns it from the AP's reports), or a
login the AP refuses. After a refused login, or a host key other than the one the AP
reports (also an event), apctl leaves that AP alone for a minute.
