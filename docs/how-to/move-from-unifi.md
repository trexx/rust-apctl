# How to move a site from the UniFi Network Application

This guide moves a site from the UniFi Network Application to apctl: its APs and their
keys, the SSIDs, the networks, the site settings and the names of your clients. The APs
keep running throughout; they switch controller when their inform address reaches apctl.

## Before you begin

- apctl is running and you have made its account ([Docker](run-with-docker.md),
  [Kubernetes](kubernetes.md)).
- Check that the site uses nothing apctl does not support yet, wireless meshing above
  all: see [Compatibility](../reference/compatibility.md#not-supported-yet).
- To see what apctl would push to your APs before it takes over, run it in
  [shadow mode](shadow-mode.md) first.

## Bring the settings over

1. In the Network Application, download a **settings-only backup** (a `.unf` file).
2. In apctl, on the Overview, choose **Choose backup or snapshot…** and pick the file.
   (Later, the same import is on the Settings page.) apctl reports what it imported: the
   number of APs, of those with their keys, of SSIDs and of named clients.

   The file holds the APs' keys and your Wi-Fi passwords: keep it private, and delete it
   once you are done.

   If the backup cannot be read, make a snapshot of the Network Application's database
   with `informdump import` instead, and import that `.json` file the same way (see
   [How to build and test apctl](../development/build-and-test.md#build) for building
   `informdump` with the `mongo` feature).

## Switch the APs over

3. Stop the Network Application (already done if apctl took its place on the same host).
4. Make the name or address the APs inform to reach apctl's port 8080 instead. Often that
   is the DNS name `unifi`: point it at apctl's host. If apctl took over the Network
   Application's host, there is nothing to change.

The APs inform to apctl from their next inform on. apctl reads them with the keys from
the import, answers them and pushes them its configs.

## Verify

On the Overview, each AP shows as connected within a minute or so, and its clients
appear on the Clients page.

## Going back to the Network Application

The Network Application does not list apctl's own SSH key on the APs. If password logins
are off and apctl's key is the only key in **Site settings → SSH access to the APs**,
first turn password logins back on, or add a key of your own, and wait for each AP's next
inform. Otherwise the Network Application's next config leaves the APs with password
logins off and no keys, and no one can log in to them over SSH.

## Related

- What an import brings over and what it replaces:
  [Compatibility](../reference/compatibility.md#settings-import).
- Why the APs need no changes: [About apctl and the APs](../explanation/apctl-and-the-aps.md).
