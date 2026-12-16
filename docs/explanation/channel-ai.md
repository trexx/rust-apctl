# About Channel AI

Channel AI started as nightly auto-channel: each AP scans, and APs move to channels where
they hear less. Widths and power are the same problem seen from two other sides. This
page explains how a plan weighs them and why it holds back where it does. To turn them on,
see [How to let Channel AI change widths and power](../how-to/channel-ai.md).

## A plan is judged as a whole

Every night each AP scans its bands, hearing the neighbouring networks and your other
APs. A plan places every AP at once, scoring what each would put up with where it is put:
the networks it hears there, how loudly, and how busy it is. The new plan is applied only
when it is more than 10% better than the APs as they are. A small gain isn't worth
disconnecting clients for, and a plan that moves APs back and forth each night would cost
more than it saves.

Some APs keep their channel whatever the plan: those on a wireless uplink, those you
exclude, those being upgraded, and on 2.4 GHz those with an SSID locked to channel 6. Any
other AP on a channel that is no longer allowed moves, however small the gain.

## Width: wider is faster only when the channel is clear

A 5 GHz AP at 80 MHz moves more data than one at 20 MHz, but it spans four 20 MHz channels,
and shares each with anything else on them. Where neighbours are loud, a narrower channel
clear of them can be faster in practice than a wide one shared with them.

So a plan counts being narrower than the width you set as a cost. Each halving costs
about as much as hearing another of your APs at −80 dBm on the same channel, scaled by
how busy the AP is. A busy AP keeps its width unless narrowing frees it from louder
company. An idle one gives it up more readily, since it has less to lose.

The width you set is a ceiling, never a starting point to widen from. You may have chosen
it for range, or for clients that cope badly with wide channels, and Channel AI can't
tell. With **5 GHz widths** off in Channel AI, it changes no widths at all: a radio it
narrowed earlier stays so until widths are on again, or until you untick "Channel AI may
change the width" on that radio, which puts your width back.

Radar can make an AP on a [DFS channel](dfs.md) run narrower than it is set to. A plan doesn't move such an AP
to another channel at that narrower width unless that width is one you allowed. It may
stay where it is, or move at a width it may have.

## Power: your own APs are the competition

Two of your APs on the same channel take turns: when one hears the other, it waits. Turning
one down so the other no longer hears it lets both talk at once. That is the only reason
Channel AI lowers power. Two conditions must both hold:

- **They hear each other** at −82 dBm or louder on overlapping channels, from the scans.
- **Both are busy**, each transmitting or receiving at least 5% of the time over the past
  week. Two idle APs that hear each other rarely want the air at the same moment, so
  there's nothing to gain.

An AP that only neighbours hear isn't turned down. Neighbours don't defer to your APs any
less for it, and your clients would just hear their AP more weakly.

### Why it holds back

Every dB taken off an AP is a dB less its clients hear, while the clients go on
transmitting as before. Channel AI doesn't know how loud each client transmits, and the
AP's own power doesn't change what it hears from them. So it keeps to limits that need no
guess about the clients:

- **3 dB a night at most.** Small steps, each one seen in the next night's scans.
- **6 dB under the most you set, at most.** Halving the power twice is as far as it goes
  without your say. For more, set a lower most.
- **No further than the weakest regular client allows.** A regular client is one on the
  AP for at least 6 hours this week. The AP must keep hearing the weakest of them at least
  9 dB above the radio's minimum signal (−80 dBm when none is set), so a client at the
  edge isn't pushed off.
- **Not under the least power** set in Channel AI, nor under the radio's own least.

An AP that sends less than it's set to (a firmware or regulatory cap) is counted from
the most you set, so it is lowered less. That errs on the clients' side.

### Turning back up

A plan raises an AP towards the most you set when none of your busy APs would hear it
within 3 dB of the −82 dBm line. That gap stops an AP near the line from being turned down
one night and up the next.

### Wireless uplinks

An AP on a wireless uplink keeps its channel and its power. The AP it links to is never
turned down, since a weaker link would cost every client behind it, though it may be
turned back up. And no AP is turned down because an AP on a wireless uplink hears it.

## What the scans measure

An AP measures each channel at one width per scan. Channel AI's scans, and **Quick
scan**, measure 2.4 GHz at 20 MHz and 5 GHz at 80 MHz, which is what a plan weighs. The
AP keeps listing what it measured at other widths before, so the **Channel scan** panel
shows those rows dimmed, with their own age.

A **Full scan** measures every width on both bands at once, 160 MHz included (a plan
ignores 160 MHz). On a U6-Mesh it takes about a minute and clients stay connected: the
firmware scans on the radios' own networks, as a quick scan does. The official
controller warns that its scan disconnects clients for five minutes and more; that is
older firmware's, which ran the scan on networks of its own. apctl allows a full scan
only on models where this was checked, and not on an AP on a wireless uplink.

While an AP marks a full scan as running, it applies no settings sent to it. apctl keeps
sending them, and the AP takes them once the scan ends. If an AP still marks a scan as
running two minutes after its results came, or ten minutes after it began, apctl says the
scan is stuck: a restart of the AP ends it. Channel AI leaves an AP alone while it scans.

## How this compares with the official controller

The official controller's Radio AI can also set power, if you turn it on. It estimates
the path loss between APs from their scans and searches for the powers that give the most
capacity, setting every AP it covers to a custom power. It doesn't use client data for
power either. Channel AI takes a narrower approach: it lowers power only where two of your
busy APs contend, within the limits above. Its plans are small steps you can read in the
channel plan before letting them apply.
