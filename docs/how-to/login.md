# How to set up the login

apctl has one account. By default it keeps the account in its data directory, and you
make it with the setup code apctl prints at the start (see
[How to run apctl with Docker](run-with-docker.md#make-the-account)). This guide changes
its password, or keeps the account somewhere else, or turns the login off.

## Change the password

On the **Settings** page, enter the current password and a new one of 8 characters or
more. Your other sessions are signed out.

## Keep the account in a file of your own

Use this to keep the account in a secret store, such as a Kubernetes Secret, rather than
in the data volume. The web UI cannot change an account kept this way.

1. Make the password's hash. `apctl hash-password` reads the password from stdin:

   ```sh
   printf '%s' 'the password' | docker run --rm -i ghcr.io/trexx/rust-apctl hash-password
   ```

2. Write a file of one line, `username:hash`.
3. Start apctl with `--users-file <file>` (`APCTL_USERS_FILE`).

To change the password, replace the line and start apctl again. Sessions made under the
old line end at that start.

On Kubernetes, [How to run apctl on Kubernetes](kubernetes.md) shows the Secret and the
mount.

## Run without a login

Start apctl with `--no-login` (`APCTL_NO_LOGIN`). Anyone who can reach the web UI then
sees everything except the Wi-Fi passphrases, the SNMP community and backup downloads,
and can neither change anything nor open an AP terminal.

`--no-login` cannot be combined with `--users-file`.

## Related

- How sessions and the account are stored: [About secrets in apctl](../explanation/secrets.md).
