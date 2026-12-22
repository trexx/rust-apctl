# How to run apctl on Kubernetes

This guide runs apctl as a StatefulSet, with the APs' ports on the node and the data on
local storage. After it, apctl is running but has no settings yet, so it leaves the APs
alone.

## The StatefulSet

```yaml
apiVersion: apps/v1
kind: StatefulSet
metadata: { name: apctl }
spec:
  serviceName: apctl
  selector: { matchLabels: { app: apctl } }
  template:
    metadata: { labels: { app: apctl } }
    spec:
      securityContext: { fsGroup: 65532 }
      containers:
        - name: apctl
          image: ghcr.io/trexx/rust-apctl:0.29.1
          ports:
            - { name: http, containerPort: 8090 }
            - { name: inform, containerPort: 8080, hostPort: 8080 }
            - { name: syslog, containerPort: 5514, hostPort: 5514, protocol: UDP }
            - { name: stun, containerPort: 3478, hostPort: 3478, protocol: UDP }
          readinessProbe: { httpGet: { path: /healthz, port: http } }
          # Not /healthz: a slow or failing writer (a disk full) must not restart apctl and
          # lose its queue; a dead engine or writer thread already exits with status 70.
          livenessProbe: { tcpSocket: { port: http } }
          # Five minutes to start, also not on /healthz: a restore chosen in the UI is applied at
          # start, and a writer failing then must not restart apctl either.
          startupProbe: { tcpSocket: { port: http }, periodSeconds: 5, failureThreshold: 60 }
          volumeMounts:
            - { name: data, mountPath: /data }
  volumeClaimTemplates:
    - metadata: { name: data }
      spec: { accessModes: [ReadWriteOnce], resources: { requests: { storage: 2Gi } } }
```

The probes are chosen for how apctl restarts: see
[About restarts and health checks](../explanation/restarts.md). The pod's restart policy
starts apctl again when it ends itself.

## Make the account

Expose port 8090 with a Service for the web UI and open it. `kubectl logs apctl-0` shows
the setup code; see [How to run apctl with Docker](run-with-docker.md#make-the-account)
for the rest.

## Behind an ingress

List the ingress's addresses with `--trusted-proxies` (`APCTL_TRUSTED_PROXIES`), so the
login throttle sees each client rather than the ingress. See
[How to run apctl behind a reverse proxy](reverse-proxy.md).

## Keep the account in a Secret

To keep the account in a Secret rather than in the data volume:

1. Make a file `users` of one `username:hash` line (`apctl hash-password` makes the hash;
   see [How to set up the login](login.md#keep-the-account-in-a-file-of-your-own)).
2. Create the Secret: `kubectl create secret generic apctl --from-file=users`.
3. Mount it, at `/secret` say, and add `args: [serve, --users-file, /secret/users]` to the
   container.

## Shadow mode

For [shadow mode](shadow-mode.md), drop the host ports and add the capture sidecar it
describes.

## Next

Give apctl its settings:
[move a site from the UniFi Network Application](move-from-unifi.md) or
[start a new site](start-new-site.md).
