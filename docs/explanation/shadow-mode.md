# About shadow mode

Shadow mode lets apctl watch a site that another controller manages, and say what it
would have done, before it is trusted with the APs. This page is about why it exists and
what it can and cannot tell you.

## Why compare first

Switching controllers is a moment with one chance. From the first inform apctl answers,
each AP applies whatever apctl pushes as its whole configuration (see
[About apctl and the APs](apctl-and-the-aps.md#answering-means-configuring)). A config
that differs from the Network Application's in a small way can still restart radios and
drop clients across the site. Shadow mode moves the comparison to before the switch,
while the Network Application still runs the site. And when apctl does take over, an AP
whose config it saw in shadow mode, and would render exactly the same, gets no push at
all.

## How it learns without talking

In shadow mode apctl never sends anything to the APs. It reads a packet capture of the
traffic between the APs and the Network Application: the informs, the Network
Application's replies, and the APs' syslog. With the APs' keys it decrypts both sides,
so it sees the same informs as the controller, and the configs the controller pushed.

From the informs it builds the same views as in active mode: devices, radios, clients,
statistics and events. From the pushes it gets something active mode never has: what
the Network Application decided to send, for comparison.

This is also why the [demo](../tutorials/demo.md) runs in shadow mode: `informdump demo`
writes a capture of a made-up site, and apctl cannot tell it from a real one.

## The dry run

With the settings imported, apctl renders the config it would push to each AP and
compares it with the Network Application's last push. A result is either identical, or
equivalent (it differs only in the order of lists whose order does not matter), or it
differs, with the difference shown. Each push in the capture is compared as it happens,
so making a change in the Network Application shows how apctl would render the same
change.

The comparison is only as good as the settings it renders from. If the Network
Application's settings change after the import, a difference may only mean apctl has
not seen the change yet, which is why the dry run asks for a new import then.

## Limits

Shadow mode cannot show how the APs react to apctl, only whether apctl would tell them
the same as the Network Application. And it says nothing about what the comparison does
not cover, such as features apctl does not support (see
[Compatibility](../reference/compatibility.md#not-supported-yet)).

## The capture's clock

In shadow mode the capture's packet timestamps drive apctl's time. A capture taken on
another machine (a `--shadow-cmd` running tcpdump over SSH, say) needs that machine's
clock on UTC and steady: NTP-synced, not a system clock kept in local time, which steps
at the daylight-saving changes. apctl takes a step of that clock as time passing. A step
ahead makes the APs that haven't informed since look silent until their next inform. A
step back means nothing times out for the length of the step. The capture sidecar runs
on apctl's node, on its clock, so it avoids the question.
