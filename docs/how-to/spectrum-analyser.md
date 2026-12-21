# How to watch a radio's spectrum

The channel scan shows how busy each channel was when an AP last scanned it. The spectrum
analyser shows what one AP's radio hears right now, across its channels: Wi-Fi from
your own and neighbouring networks, and other things on the band, such as a microwave
oven, a video sender or a baby monitor. This guide watches one radio. It needs apctl in
active mode, and a login. It has been checked on the U6-Mesh only; other models say so.

## Before you start

apctl reads the spectrum over SSH, as it reads [a client's link detail](link-detail.md).
In **Settings → Site → SSH access to the APs**:

- **SSH** must be on.
- apctl logs in with its own key when **apctl's key** is on, else with the site's SSH
  password, so password logins must be on unless apctl's key is.

## Watch it

1. Open **Radios → Environment** and pick the band.
2. In **Spectrum analyser**, pick the AP. On 5 GHz, pick **Its own channels** for the
   block the radio serves, or another block to listen on (see below).
3. Press **Start**. The chart fills within a few seconds and is read again every second
   while it stays open.
4. Press **Stop**, or leave the page, when you are done.

Nothing is read until you press **Start**: opening the page alone does not log in to the AP. A
reading stops by itself, and says why, when the AP's radio goes off or no longer reads the
block picked (its width changed); it never moves on to another AP or block. Switching
band stops it too.

## What it shows

The radio measures the power in 64 slices of its block, the channels it serves: 20 MHz on
2.4 GHz, its width on 5 GHz. Each read is 50 of these measurements.

### Other 5 GHz blocks

A 5 GHz radio can also listen on another block of its own width while it serves its own,
as checked on a U6-Mesh (firmware 8.9.6):

| Radio's width | Other blocks it reads |
|---|---|
| 20 MHz | single channels, such as 52 |
| 40 MHz | pairs, such as 52–56 |
| 80 MHz | blocks of four, such as 52–64 |
| 160 MHz | none, nor its own block: the firmware reads nothing at this width |

Only blocks whose channels the AP may use in the site's country are offered (indoor or
outdoor, as set), and not the radio's own. The first read after the radio changes width
may still cover its old width; the next is right.

- **The chart**: each slice's power in dBm, in the latest read (solid) and the strongest
  since you pressed Start or picked the block (dashed), however long ago. On 5 GHz the radio's own 20 MHz channel is shaded.
  A slice holds part of a signal's power, so a network heard at −60 dBm reads lower in
  each slice it covers.
- **The waterfall** under it: the last minute's reads, each one row, newest at the top, more strongly
  coloured where stronger. A signal that comes and goes (a microwave oven, a device that
  sends now and then) shows as a broken column; a steady one as a solid column.
- **The noise floor**: what the radio reports for the whole block.

The radio's measurement is coarse. A quiet band reads near the bottom of its range,
around −115 dBm a slice, and small changes there mean little.

## What it costs the AP

Each read is one run of the AP's `spectraltool`. It writes its measurements to a file in
`/tmp/apctl` (in RAM, not the AP's flash), which apctl reads and deletes. A run that takes longer than
3 s is stopped on the AP itself, with the radio's spectral scan, so neither stays behind
when the AP is slow to answer. Clients stay
connected, including when the radio listens on another 5 GHz block. On a U6-Mesh, reading
100 measurements every second added about 2–3% of the AP's CPU in a test (apctl reads 50),
with no effect on its clients. apctl keeps one SSH session per AP open while it reads and closes it
2 minutes after the last read. Several pages open on one radio share one read.

## If it can't be read

When the page can tell that apctl can't log in to the APs (outside active mode, with a
read-only login, or with SSH off in the site's settings), **Start** is greyed out and
says why. Otherwise the panel says why and tries again every 10 s. Besides the reasons
[link detail](link-detail.md#if-it-cant-be-read) gives, apctl doesn't read a radio
that is off or at 160 MHz, or an AP that is scanning, capturing packets or updating its
firmware, or where an earlier run of `spectraltool` is still going.

The other way round, while the analyser is open on an AP (and for 5 s after), apctl
doesn't start a channel scan, a full scan or a packet capture there: each would get in the
analyser's way. A Channel AI run then doesn't scan that AP and, as with one capturing
packets, leaves it on its channel. Stop the analyser, or close its page, before a scan
or capture you want on it.
