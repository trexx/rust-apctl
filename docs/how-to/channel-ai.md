# How to let Channel AI change widths and power

Channel AI moves your APs to better channels every night. It can also narrow 5 GHz
channel widths and turn transmit power down where your APs crowd each other. Both are off
until you turn them on twice: for the site, and then radio by radio. This guide turns
them on, checking the plan first.

Why it changes what it does, and its limits, are in
[About Channel AI](../explanation/channel-ai.md).

## See what it would change

1. On **Radios**, open the **Channels** tab.
2. In **Channel AI**, tick **5 GHz widths** and the widths it may use, then tick
   **Transmit power** and choose the least power it may go to.
3. Press **Quick scan** on a band's channel plan, and wait for the scans to finish (up to two
   minutes a band).

To see every width, not only the one Channel AI scans at, press **Full scan** in the
**Channel scan** panel below the plans. Each AP measures both bands at every width,
160 MHz included, in about a minute, and clients stay connected. While an AP's label says
"scanning all widths…", it takes no settings you change (it takes them once the scan
ends). If it says "full scan stuck: restart the AP", restart that AP from its page.

Each AP's row in the plan now says where a different width or power would be better, for
example "40 MHz would be better" or "14 dBm would be better", with the reason. Nothing
changes on the APs yet: these are hints for radios you haven't handed to Channel AI.

## Let it change a radio's width

Only 5 GHz radios have widths Channel AI changes.

1. Open the AP's page, and edit its **Settings**.
2. On the 5 GHz radio, set the **Channel** width to the widest you want it to have.
3. Tick **Channel AI may change the width, up to the one set**, and save.

From the next plan on, it may narrow the radio where neighbours crowd its channel, and
widen it again, but never past the width you set. The editor keeps showing that width,
with the one the radio runs at now beside it, for example "(now 40 MHz)".

To stop, untick it. The radio goes back to the width you set. If its channel isn't
allowed at that width, the channel becomes **Auto**.

## Let it change a radio's power

1. On the AP's **Settings**, set the radio's **Transmit power** to **Channel AI**.
2. Enter the most power it may have, in dBm, and save.

The radio starts at that power. Channel AI turns it down from there where another of
your APs hears it loudly, and back up when that stops. The editor shows the power it has
now beside the most, for example "(now 14 dBm)".

To stop, choose another power mode. **Custom** without a new power keeps the most you
set.

## Apply a plan now

- **Apply plan** on a band's channel plan applies what it shows.
- **Run now** in **Channel AI** scans the **Bands** ticked, then applies each plan that is
  clearly better than what the APs have.

Otherwise, with **Schedule** ticked, this runs every night at the hour set there, on the
**Bands** ticked.
