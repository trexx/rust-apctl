# How to back up and restore apctl

This guide makes apctl's backups encrypted, takes them by hand and on a schedule, and
restores one. Backups are on the **Settings** page, under **Backups**.

A backup holds the APs' keys and the Wi-Fi passphrases. It does not hold the login
account, so a restore keeps the account you have.

## Encrypt backups

Without a key, apctl writes backups unencrypted. To encrypt them:

1. Make a key: a file holding 64 hex characters.

   ```sh
   openssl rand -hex 32 > backup.key
   ```

2. Keep a copy of the key somewhere other than apctl's host. An encrypted backup cannot
   be restored without it.
3. Give apctl the file with `--backup-key` (`APCTL_BACKUP_KEY`). With Docker, mount it
   read-only and readable by the container's user (uid 65532), for example:

   ```sh
   docker run -d --name apctl --restart unless-stopped -v apctl-data:/data \
     -v "$PWD/backup.key:/run/apctl/backup.key:ro" \
     -p 8090:8090 -p 8080:8080 -p 5514:5514/udp -p 3478:3478/udp \
     ghcr.io/trexx/rust-apctl serve --backup-key /run/apctl/backup.key
   ```

   On Kubernetes, keep the key in a Secret (a SealedSecret, say) and mount it the same
   way.

The Backups panel then shows **encrypted** rather than **not encrypted**. Backups made
before the key stay unencrypted.

Once apctl has a key, it restores only backups sealed with that key.

## Take a backup now

1. Under **Backups**, choose what to include: **Settings only**, the settings with 7, 30,
   90 or 365 days of history, or **Everything**.
2. Choose **Back up now**.
3. To keep a copy off the host, choose **Download** on the backup in the list.

## Back up on a schedule

1. Turn on **Automatic backups**.
2. Choose how often, the day where it applies, and the time. apctl keeps the schedule in
   UTC, so its local time moves by an hour when daylight saving time starts or ends.
3. Choose how many to keep (the newest are kept) and what each contains.
4. Choose **Save**. The panel shows when the next automatic backup runs.

## Restore a backup

1. Under **Backups**, choose **Restore…** on a backup in the list, or **Restore from a
   file…** to upload a `.apb` file.
2. Confirm with **Restore and restart**.

apctl first saves its current state as a backup, then ends itself and applies the
restore as it starts again; it is back within a minute. This needs a restart policy (see
[Ports, files and exit statuses](../reference/ports-and-files.md#exit-statuses)). A
settings-only backup keeps the current statistics, logs, events and client history. Sign
in again afterwards.

## Related

- What a backup holds and who can read it: [About secrets in apctl](../explanation/secrets.md).
- The backup file format and the data directory:
  [Ports, files and exit statuses](../reference/ports-and-files.md#data-directory).
