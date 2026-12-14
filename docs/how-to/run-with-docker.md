# How to run apctl with Docker

This guide starts apctl in a container and makes its account. After it, apctl is
running but has no settings yet, so it leaves the APs alone.

## Before you begin

apctl uses the same ports as the UniFi Network Application (see
[Ports, files and exit statuses](../reference/ports-and-files.md#ports)). On a host where
the Network Application runs, download its backup and stop it first, or run apctl on
another host.

If you want encrypted backups, make the backup key now (see
[How to back up and restore apctl](backups.md#encrypt-backups)): apctl reads it at the
start.

## Start the container

```sh
docker run -d --name apctl --restart unless-stopped -v apctl-data:/data \
  -p 8090:8090 -p 8080:8080 -p 5514:5514/udp -p 3478:3478/udp ghcr.io/trexx/rust-apctl
```

- Keep `--restart unless-stopped`, or another restart policy: apctl ends itself to apply
  a restore, and when part of it has stopped, and counts on being started again (see
  [About restarts and health checks](../explanation/restarts.md)).
- Keep the volume on `/data`: it holds everything apctl stores.
- To pass options, add them after the image name, starting with the subcommand, for
  example `ghcr.io/trexx/rust-apctl serve --backup-key /data/backup.key`. Each option also
  has an environment variable that `-e` sets; see the
  [command line reference](../reference/command-line.md#apctl-serve).

## Make the account

1. Open `http://<host>:8090`. apctl asks for a setup code.
2. Run `docker logs apctl` and copy the setup code from it. apctl prints one at each
   start until an account exists.
3. Enter the code, a username and a password.

To keep the account in a file of your own instead, or to run without one, see
[How to set up the login](login.md).

## Next

Give apctl its settings, one way or the other:

- [How to move a site from the UniFi Network Application](move-from-unifi.md)
- [How to start a new site](start-new-site.md)
