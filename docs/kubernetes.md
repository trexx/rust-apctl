# Kubernetes

apctl in active mode, with the APs' ports on the node and the data on local storage:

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
          image: ghcr.io/trexx/rust-apctl:0.22.2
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

Expose port 8090 with a Service for the web UI. Then follow the
[quick start](../README.md#quick-start) from step 2: `kubectl logs apctl-0` shows the
setup code.

The pod's restart policy starts apctl again when it ends itself, to apply a restore
(exit status 75) or because its engine or database writer stopped (70).

Behind an ingress, list its addresses with `--trusted-proxies` (`APCTL_TRUSTED_PROXIES`),
so the login throttle sees each client rather than the ingress.

To keep the account in a secret rather than in the data volume, make a file of one
`username:hash` line (`apctl hash-password` makes the hash), create the secret
(`kubectl create secret generic apctl --from-file=users`), mount it, and add
`args: [serve, --users-file, /secret/users]` to the container.

For [shadow mode](shadow-mode.md), drop the host ports and add the capture sidecar it
describes.
