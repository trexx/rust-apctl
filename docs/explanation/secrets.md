# About secrets in apctl

apctl handles a few secrets that give control of the network, and several files carry
them. This page is about which secrets those are, where they live, and what protects
them.

## What is secret

- **The APs' keys.** Each AP encrypts its informs with a key shared only with its
  controller. Whoever has an AP's key can read its informs, and answer them as its
  controller (see [About apctl and the APs](apctl-and-the-aps.md)).
- **The Wi-Fi passphrases**, and the SNMP community.
- **The site's SSH login** for the APs, which apctl uses to adopt APs by IP and for the
  terminal.
- **apctl's own SSH key**, which the APs accept while the site settings list it (SSH
  access to the APs, apctl's key). apctl then logs in with it before any password, so
  its terminal works with password logins off.
- **apctl's own account.**

## Where they are

The keys and passphrases are in apctl's settings, in `config.db`, and so in every file
that copies the settings:

- apctl's backups;
- the Network Application's `.unf` backup you import;
- a settings snapshot (`.json`) made with an earlier version's `informdump import`.

The Network Application's backups are encrypted with a fixed key built into it, the same
for every installation, so they hide nothing from whoever has the file. apctl's backups are encrypted only with
a key you provide (`--backup-key`), and are written in clear without one. Treat each of
these files as you would the passphrases themselves. Once apctl has a key, it restores
only backups sealed with that key.

## apctl's SSH key

apctl makes an Ed25519 key in its data directory (`ssh-key`, readable by apctl's user
only) the first time it starts in active mode. Like the account, it is kept apart from
the settings: backups do not include it. A data directory without it gets a new key,
and because the APs' config carries the key, the next config apctl sends each AP
replaces the old key with the new one. That needs no SSH: configs travel with the
informs. A key file apctl cannot read stops active mode from starting, rather than
take the key off the APs (see
[How to recover when apctl refuses to start](../how-to/refuses-to-start.md#when-apctls-ssh-key-is-unreadable)).

## The account

The account is kept apart from the settings: a `username:hash` line with an Argon2id
hash, either in the `accounts` file in the data directory, or in a users file you keep
(`--users-file`). Backups do not include it, so a restore does not change who can log
in.

Sessions are random tokens, of which apctl keeps only the SHA-256, so a copy of
`config.db` cannot be used to log in. A session lasts 30 days from its last use, and
ends when the account's line changes, as it does with a new password.

## Without a login

`--no-login` makes the web UI read-only for anyone who reaches it. That still shows the
whole site, so it withholds the secrets: the Wi-Fi passphrases, the SNMP community,
backup downloads, the AP terminals, and packet capture downloads (they hold your
clients' traffic).

## Headers from proxies

The login throttle counts failed logins per client address, and the session cookie is
marked Secure over HTTPS. Behind a proxy, apctl learns those from `X-Forwarded-*`
headers, which any client can send. So apctl believes them only from the addresses in
`--trusted-proxies`; see
[How to run apctl behind a reverse proxy](../how-to/reverse-proxy.md).
