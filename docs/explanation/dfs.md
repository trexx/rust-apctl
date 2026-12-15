# About DFS channels

Most of the 5 GHz band is shared with radar: weather, military and aviation. Wi-Fi may use
those channels only if it gets out of the way, which is what Dynamic Frequency Selection
(DFS) is. This page explains what that means for your APs, and how apctl and Channel AI
treat these channels. For the radio side, see
[Dynamic frequency selection](https://en.wikipedia.org/wiki/Dynamic_frequency_selection)
on Wikipedia.

## Which channels

apctl counts 5 GHz channels 52 to 144 as DFS channels. Channels 36 to 48 are not, nor in
the US are 149 to 165. A wide channel is a DFS one if any of its 20 MHz parts is.

Outdoors in Europe, the channels below 100 aren't allowed at all, so an AP in outdoor mode
there has only DFS channels on 5 GHz.

## What an AP has to do on them

- **Listen first.** Before transmitting on a DFS channel, the AP listens for radar for 60
  seconds, so it is silent for a minute after it starts or moves there. In Europe, a
  channel that touches 5600 to 5650 MHz (channels 120, 124 and 128, and any wider
  channel holding them) is reserved for weather radar, and the wait there is 10 minutes.
- **Leave when it hears radar.** The AP must stop using the channel within 10 seconds,
  and stay off it for 30 minutes. Its clients go with it to another channel, and
  reconnect.

So DFS channels trade reliability for room. They are usually far quieter, since many
networks avoid them, but an AP near a radar can be pushed off without warning, and each
move costs its clients a reconnect.

## Power on these channels

The limits depend on the band more than on DFS itself:

| Channels | Europe (EIRP) | US (conducted) |
|---|---|---|
| 36 to 48 | 23 dBm | 30 dBm |
| 52 to 64 (DFS) | 23 dBm, or 20 dBm without power control | 24 dBm |
| 100 to 144 (DFS) | 30 dBm, or 27 dBm without power control | 24 dBm |
| 149 to 165 | by national rules (apctl's European channels leave them out) | 30 dBm |

Europe limits the power radiated, antenna included. The US limits the power into the
antenna, and lowers it for antennas over 6 dBi. On the DFS channels, both also ask for
transmit power control, an AP able to turn itself down by at least 6 dB: in Europe one
without it keeps 3 dB under the limit, and in the US it is needed above 500 mW (27 dBm)
EIRP. Some countries set lower limits still.

apctl has no table of these limits. The AP's firmware applies its country's limits, so an
AP set higher than its channel allows sends less than it is set to. Channel AI allows for
that: it counts how far it has turned an AP down from the most you set, not from what the
AP sends, so such an AP is turned down less.

The figures above come from ETSI EN 301 893 V2.2.1 (Table 2 and Table D.1) and 47 CFR
15.407.

## How apctl treats them

- **Radar alerts.** When an AP reports radar, apctl records a "Radar detected" event and
  raises an alert naming the channel the AP had to leave. They are among the changes the
  alert settings group with restarts and firmware changes.
- **Channel AI leaves them out by default.** It plans with DFS channels only when **DFS
  channels** is ticked in its settings. **Consider DFS channels** on the 5 GHz channel plan
  shows what a plan would be with them, without changing the setting.
- **An AP that radar pushed off an allowed channel** is now on whatever channel it fled
  to. If that channel isn't one Channel AI may use, the next plan moves the AP back among
  those that are.
- **An AP that radar narrowed** runs at a narrower width than it is set to. A plan doesn't
  move it to another channel at that narrower width unless that width is one you allowed:
  see [About Channel AI](channel-ai.md).
