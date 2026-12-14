# About apctl and the APs

apctl replaces the UniFi Network Application without changing anything on the APs. This
page is about how that works, and what follows from it.

## The APs only know an address

A UniFi AP is managed through its inform protocol. Every 10 to 14 seconds the AP sends
an HTTP POST to `http://<controller>:8080/inform`, encrypted with a key of its own that
the controller gave it at adoption. The controller's answer is either nothing to do, or a
complete configuration for the AP. (The details are in
[Protocol observations](../development/protocol-observations.md).)

Nothing in that exchange names the controller's make. Whoever answers at the inform
address, with the AP's key, is the AP's controller. apctl speaks the same protocol, so
the switch from the Network Application to apctl is only a change of who answers: the
APs keep their firmware, their adoption and their inform address. That is why moving a
site is mostly a matter of the address the APs inform to (often the DNS name `unifi`)
reaching apctl instead, and why apctl listens on the Network Application's ports.

It is also why the import matters. Each AP's key is a secret shared only with the
controller that adopted it. apctl takes the keys from the Network Application's backup;
an AP whose key apctl does not have can only be reset and adopted again.

## Answering means configuring

Each configuration the controller pushes is the AP's whole configuration, not a change
to it. So a controller that answers an AP with too little, or with something different,
reconfigures it.

Two of apctl's rules come from this. Until it has settings, imported or made for a new
site, apctl leaves the APs alone: it answers every inform with nothing to do. And if its
stored settings cannot be read, it refuses to start in active mode rather than push
configs made from none; see [About restarts and health checks](restarts.md).

The same is true at the moment you switch. When apctl first answers an AP, it pushes
the config it renders, and the AP applies whatever differs from what it runs. The
smallest differences matter: an AP numbers the sections of its config, and if apctl
numbered an SSID's sections differently, each AP would restart every SSID at cutover,
dropping every client. So apctl keeps each AP's existing numbering, and claims the
Network Application's version in the configs it renders (`--emulate-version`). If apctl
has seen, in [shadow mode](shadow-mode.md), the config an AP runs, and its own is
exactly the same, it pushes nothing at all and keeps the AP's config version.

Shadow mode is where you check this before the switch, and the generator's tests compare
its output with real pushes captured from the Network Application.

What apctl does not render, it turns off. Wireless meshing is the case that matters: apctl
always sends meshing off, which is why a site that meshes must not be switched yet (see
[Compatibility](../reference/compatibility.md#not-supported-yet)).

## Three ways to run

apctl has one engine that turns what it hears from the APs into the views, statistics
and events in the web UI. Where it hears from depends on the mode:

- **Active mode**, the default: apctl is the controller. It receives the informs on its
  own port, answers them and pushes configs.
- **Shadow mode**: apctl reads a packet capture of another controller's traffic and
  sends nothing. See [About shadow mode](shadow-mode.md).
- **Neither** (`--active=false`): apctl serves the web UI over what it has stored and
  hears nothing. This is for repairing it, by restoring a backup or importing settings,
  while nothing reaches the APs.
