# Explanation

These pages are about why apctl works the way it does. None of them has steps to follow;
they give the background that makes the guides and the reference make sense.

- [About apctl and the APs](apctl-and-the-aps.md): how apctl takes the place of the
  official controller, and why the APs don't notice.
- [About shadow mode](shadow-mode.md): learning a site from a capture, and the dry run
  that compares configs before you switch.
- [About Channel AI](channel-ai.md): how its nightly plans weigh channels, widths and
  power, and where they hold back.
- [About DFS channels](dfs.md): the 5 GHz channels shared with radar, what they ask of
  an AP, their power limits, and how apctl treats them.
- [About restarts and health checks](restarts.md): why apctl ends itself to be started
  again, and why that shapes its probes.
- [About secrets in apctl](secrets.md): where the AP keys, Wi-Fi passphrases and the
  account live, and what each file you handle exposes.
