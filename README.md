# Tapo Lock (Local)

A Home Assistant custom integration for **TP-Link Tapo Wi-Fi smart locks**. It reads lock
state and sends lock/unlock commands **directly to the lock on your network**, with no
SmartThings or other cloud bridge in between.

| Model | Status |
|---|---|
| DL105 | ✅ Verified: status, lock, unlock (firmware 1.0.12 Build 251107) |
| DL100 | Expected to work (same DLKLAP protocol, per community reports); untested here |
| DL110, DL130, DLW10 | Shown during setup; may or may not use the same protocol. Try `probe_lock.py` first |

If you test another model or firmware, please open an issue with the result.

## How it works

The locks use a TP-Link protocol called **DLKLAP**: an encrypted, authenticated channel
over plain HTTP on port 80.

- **Local:** state, battery, Wi-Fi signal and lock/unlock go straight to the lock,
  encrypted with AES-128-CBC and signed with a SHA-256 MAC. Every reply is
  authenticated before it is used.
- **Cloud, only to open a session:** when a new session is needed (Home Assistant
  starts, or the lock drops the session), the integration logs in to your TP-Link
  account and asks TP-Link's servers for a one-time session key. Local polling and
  commands don't touch the cloud. If your internet is down, an existing session keeps
  working, but a new one can't be opened.
- **Cloud polling (optional, off by default):** each lock reports its state to TP-Link's
  cloud within about a second of any change, including manual ones. With cloud polling
  on, the integration reads that reported state (the lock's cloud "shadow") on a short
  interval, so changes at the door show up in seconds without waking the lock. It's a
  read-only request; commands still go only to the lock.
- **TLS is never disabled.** The login uses normal certificate checking. TP-Link's
  session-key server uses TP-Link's own root certificate, which is bundled
  (`tplink_ca.pem`, SHA-256 `8B:54:F0:36:…:FD:EC:19`) and is the only certificate
  trusted for that server. Other community projects turn verification off here; this
  one doesn't.
- **Regions:** the session-key server for each lock (US `use1`, EU `euw1`,
  Asia-Pacific `aps1`, …) is picked from the device list TP-Link returns.
- After each lock/unlock it re-reads the lock until the bolt reaches the requested
  position, and reports a jam if it doesn't.

### Entities (per lock)

| Entity | Notes |
|---|---|
| `lock.<name>` | locked / unlocked / jammed; locking/unlocking while a command runs |
| `sensor.<name>_battery` | %, with a `low_battery` attribute |
| `sensor.<name>_wi_fi_signal` | dBm (diagnostic) |

## Requirements

- Home Assistant 2024.12 or newer.
- The lock connected over **Wi-Fi** (not Bluetooth-only), on a network Home Assistant
  can reach on TCP port 80.
- Your Tapo account email and password, from the account that **owns** the lock.
  Shared or guest accounts aren't supported.
- **Strongly recommended:** a DHCP reservation for each lock in your router, so its IP
  never changes.

## Install

### HACS (custom repository)

1. HACS → ⋮ → **Custom repositories** → add this repository's URL, category
   **Integration**.
2. Install **Tapo Lock (Local)**, then restart Home Assistant.

### Manual

1. Copy `custom_components/tapo_lock_local/` from this repository to
   `/config/custom_components/tapo_lock_local/` on your Home Assistant machine. The
   Samba share add-on is the easiest way (drag the whole folder in). The File editor
   add-on can only upload files, so create the folders `tapo_lock_local` and
   `tapo_lock_local/translations` first, then upload the files into them.
2. Restart Home Assistant.

## Set up

1. Settings → Devices & services → **Add integration** → **Tapo Lock (Local)**.
2. Enter your Tapo account email and password. Every lock on the account is listed.
3. Enter the local IP address of each lock you want to add. The Tapo app shows it under
   the lock → ⚙ → Device Info. Leave a lock blank to skip it.

Test lock and unlock once while you're at the door.

### Options

Settings → Devices & services → Tapo Lock (Local) → **Configure**:

- **Local polling** (on by default) and **local poll interval** (default 120 s, range
  30–3600). Asks each lock directly. Each poll wakes the lock's Wi-Fi radio, so shorter
  intervals use more battery. Also refreshes the Wi-Fi signal and firmware version.
- **Cloud polling** (off by default) and **cloud poll interval** (default 10 s, range
  5–3600). Reads the state the locks report to TP-Link's cloud: lock state, battery and
  low-battery. It doesn't wake the locks, so it costs no lock battery, but it sends one
  request per interval to TP-Link (a few thousand a day at 10 s). If the cloud fails,
  the interval backs off (doubling, up to 10 minutes) until it recovers.
- Either can be turned off. A common setup is both on: cloud polling for fast updates,
  local polling at a long interval (for example 1800 s) as a check that doesn't depend
  on the cloud. With local polling off, the Wi-Fi signal sensor stays unknown. With
  both off, state only changes after a command or a `homeassistant.update_entity`
  call, which always reads the lock directly.
- **Lock IP addresses:** change an IP, leave one blank to remove that lock, or add
  locks that were added to your Tapo account after setup (they appear here
  automatically).

## Things to know

- **Changes made at the door show up at the next poll.** The lock doesn't announce
  changes locally, so the integration has to ask. A keypad, key, thumb-turn, app or
  auto-lock change appears within one local poll interval, or within a few seconds with
  cloud polling on. Commands sent from Home Assistant update immediately. To refresh on
  demand, call `homeassistant.update_entity` on the lock entity in an automation.
- **Cloud polling uses an undocumented TP-Link endpoint.** TP-Link could change or
  limit it at any time. If it stops working, turn it off and rely on local polling.
- **The locks' radios sleep.** A lock can take up to about 45 seconds to answer after
  a nap. The integration keeps one session open and retries while the lock wakes up,
  so the first poll after a long nap may be slow. If a poll times out, entities show as
  unavailable and recover on the next poll.
- **Credentials are stored in Home Assistant.** Your email and password are saved in
  the config entry (`/config/.storage/core.config_entries`, plain text, like most
  integrations) so new sessions can be opened automatically. Treat backups of `/config`
  accordingly. If the password changes, Home Assistant prompts you to re-enter it.
- **New sign-in emails:** TP-Link may email you about a sign-in from an Android
  device. That's this integration; it identifies itself as the Tapo Android app.
- **Two-factor login:** not supported yet. Setup fails with an error code if your
  account requires it.

## Check a lock before installing: `probe_lock.py`

A standalone, **read-only** script (Python 3.10+, `pip install cryptography`). It
connects to one lock, opens a session and prints its status. It can't send a
lock/unlock command; the only commands it's able to send are status reads.

```
python probe_lock.py 192.168.1.50 --dump result.json
```

It asks for your Tapo credentials at runtime and never saves them. Identifiers such as
MAC, SSID, IP and location are masked in the output unless you pass `--show-all`.

## Check cloud updates: `probe_cloud.py`

Also read-only. It logs in, lists your locks and prints the state each one has reported
to TP-Link's cloud. With `--watch` it re-reads every 5 seconds and prints each change
with a timestamp, so you can lock and unlock by hand and see how quickly the cloud
catches up. It never contacts the locks.

```
python probe_cloud.py --watch
```

## Development

- `custom_components/tapo_lock_local/dlklap.py`: the protocol client. No Home Assistant
  imports; uses only the Python standard library and `cryptography`.
- `tests/test_dlklap.py`: protocol tests against a simulated lock. Run with
  `python -I tests/test_dlklap.py`.
- `tests/test_ha.py`: Home Assistant tests (config flow, setup, entities, options,
  local and cloud polling, re-authentication). Needs `pip install pytest-homeassistant-custom-component`
  (Linux/macOS), then run `python -m pytest tests/test_ha.py`.
- GitHub Actions runs both suites on every push.

## Credits

The protocol is described in
[tedholtz/homebridge-tapo-dl100 — PROTOCOL.md](https://github.com/tedholtz/homebridge-tapo-dl100/blob/main/PROTOCOL.md).
The behaviour was cross-checked against
[gigabytegrove/tapo-local](https://github.com/gigabytegrove/tapo-local) and
[BTechnical/ha-tapo-dl110](https://github.com/BTechnical/ha-tapo-dl110). Those projects
were read for reference; no code was copied from them.

This project is not affiliated with or endorsed by TP-Link. "Tapo" and "TP-Link" are
trademarks of TP-Link.

## License

[MIT](LICENSE). Provided as is, without warranty: this software controls a door lock, so test it and keep a key handy.
