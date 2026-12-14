# How to run apctl behind a reverse proxy

This guide puts apctl's web UI behind a reverse proxy or an ingress, so that its login
throttle, its origin checks and its session cookie see the real client rather than the
proxy.

Only the web UI goes through the proxy (port 8090). The APs' ports (8080/tcp, 5514/udp,
3478/udp) must reach apctl directly.

## Steps

1. Proxy HTTP to apctl's port 8090. The proxy must also pass WebSocket upgrades: the live
   view and the AP terminals use them.
2. Have the proxy set `X-Forwarded-For`, `X-Forwarded-Host` and `X-Forwarded-Proto`.
3. Start apctl with the proxy's addresses in `--trusted-proxies`
   (`APCTL_TRUSTED_PROXIES`), as IPs or CIDR ranges, comma-separated. For an ingress in
   Kubernetes, that is usually the pod network, for example `10.42.0.0/16`.

apctl believes the `X-Forwarded-*` headers only on connections from those addresses, and
ignores them otherwise.

## Verify

Sign in through the proxy, and open an AP's terminal or watch the Overview update: both
need the WebSocket to pass.

## Related

- What each header is used for: the `--trusted-proxies` entry in the
  [command line reference](../reference/command-line.md#apctl-serve).
