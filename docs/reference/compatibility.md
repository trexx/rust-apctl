# Compatibility

What apctl is tested with, what it reads from the UniFi Network Application, and what it
does not support yet.

## Tested with

| | |
|---|---|
| APs | U6-Mesh |
| AP firmware | 8.8 (captures from 8.8.11) |
| UniFi Network Application | 10.6 (captures from 10.6.106) |
| Controller version in rendered configs | `10.6.106` by default (`--emulate-version`) |

## Settings import

apctl imports the settings of the UniFi Network Application from one of:

| File | Made by | Notes |
|---|---|---|
| `.unf` | the Network Application's settings-only backup | only the format that Network Application 10.6 writes; a backup too large to import must be replaced with a settings-only one |
| `.json` | `informdump demo-state`, or the `informdump import` of apctl 0.29 and earlier | a settings snapshot |

An import brings over:

- the APs and their keys;
- the SSIDs, the networks and the site settings;
- the clients that have a name, a note or a setting (speed limit, block, AP lock, fixed
  address). The other clients are only MACs the other controller once saw, and are not
  imported.

An import replaces apctl's other settings. Client names you set in apctl are kept; other
clients take the other controller's names.

The file holds the APs' keys and the Wi-Fi passwords.

## Not supported yet

- **Wireless meshing.** apctl always sends the APs meshing off, whatever the imported
  settings say. A site whose APs mesh, or need to, must not be switched to apctl.
- A tagged management VLAN.
- Guest portals.
- Hotspot 2.0.
- 6 GHz and Wi-Fi 7 features.
