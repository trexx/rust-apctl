# How to recover when apctl refuses to start

apctl refuses to start when it cannot read its stored settings, rather than push configs
made from none to the APs. Its log then says:

```text
active mode does not start without its settings (it would push configs made from none)
```

A restart policy only repeats the refusal. This guide gets apctl running again.

## Steps

1. Start apctl once with `--active=false` (`APCTL_ACTIVE=false`). It then starts neither
   mode: it serves the web UI over what is stored, and does not answer the APs.

   With Docker, for example:

   ```sh
   docker rm -f apctl
   docker run -d --name apctl --restart unless-stopped -v apctl-data:/data \
     -p 8090:8090 ghcr.io/trexx/rust-apctl serve --active=false
   ```

   Keep the restart policy: a restore ends apctl, and is applied when it starts again.

2. The Overview says that the stored settings are unreadable. From there, do one of:
   - restore a backup (see [How to back up and restore apctl](backups.md#restore-a-backup));
   - import the settings from the UniFi Network Application again (see
     [How to move a site from the UniFi Network Application](move-from-unifi.md));
   - as a last resort, choose **Start over…** and start a new site. That replaces the
     unreadable settings for good, and with them the keys of the APs apctl adopted: those
     APs must be reset to be adopted again.
3. Start apctl again without `--active=false`, the way you normally run it.

## When apctl's SSH key is unreadable

apctl also refuses to start in active mode when it cannot read or make its own SSH key
(`ssh-key` in the data directory, see [About secrets in apctl](../explanation/secrets.md#apctls-ssh-key)),
rather than push configs that take the key off the APs. Its log then says:

```text
active mode does not start without its SSH key (the APs' configs would drop it): delete /data/ssh-key for a new one, which the APs get with their next config
```

followed by the reason. When the file's owner or mode is wrong (after moving the data
directory, for example), give it back to apctl's user, readable by that user only. When
the file is damaged, delete it: apctl makes a new key when it starts, and each AP gets
the new key with its next config, over its informs, with no SSH needed.

## Related

- Why apctl stops rather than carry on: [About restarts and health checks](../explanation/restarts.md).
