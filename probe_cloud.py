#!/usr/bin/env python3
"""Read-only probe: does TP-Link's cloud "device shadow" track a Tapo lock?

Background: the Tapo app shows a lock's state from anywhere, so the lock must
report its state to TP-Link's cloud. TP-Link's app server keeps a per-device
"shadow" (last reported state), readable at
    GET https://{region}-app-server.iot.i.tplinknbu.com/v1/things/shadows?thingNames=<id>
(the same host family that issues DLKLAP control keys). If the lock updates
its shadow within seconds of a manual unlock, Home Assistant could poll the
cloud cheaply (no lock wake-ups, no battery cost) to notice changes quickly.

This script finds out:
  1. Logs in (credentials prompted, never saved) and lists the account's locks.
  2. Reads each lock's shadow once and prints its structure.
  3. With --watch, re-reads the shadow every few seconds and prints every
     field that changes, with a timestamp. Lock/unlock the door by hand while
     it runs and note how long the change takes to appear.

It only sends: login, getDeviceList and GET shadow reads. It never contacts
the lock, never requests a control key and never writes anything.

The shadow endpoint is undocumented; its path and headers come from a public
reverse-engineered smart-plug script (Aulig/solaredge-tplink-control), used
as reference only. TLS to the app server is verified against TP-Link's
private root only (bundled tplink_ca.pem), as in the integration.

Identifiers (device IDs, MACs, SSIDs, IPs, locations, names) are masked in
output unless --show-all is given.

Requires: Python 3.10+ and `pip install cryptography`.
"""

from __future__ import annotations

import argparse
import getpass
import http.client
import importlib.util
import json
import os
import re
import sys
import time
from typing import Any
from urllib.parse import quote

HERE = os.path.dirname(os.path.abspath(__file__))
PKG = os.path.join(HERE, "custom_components", "tapo_lock_local")
DEFAULT_CA = os.path.join(PKG, "tplink_ca.pem")


def _load_dlklap():
    """Import dlklap.py by path (the package __init__ needs Home Assistant)."""
    spec = importlib.util.spec_from_file_location("dlklap", os.path.join(PKG, "dlklap.py"))
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


dlklap = _load_dlklap()

SENSITIVE = re.compile(
    r"(^|_)(id|mac|ssid|ip|lat|latitude|lon|lng|longitude|location|nickname|alias|"
    r"name|token|key|owner|email|account|user|bssid|thing|serial|sn|oem)($|_)",
    re.IGNORECASE)


def mask(obj: Any, show_all: bool, key: str = "") -> Any:
    if isinstance(obj, dict):
        return {k: mask(v, show_all, k) for k, v in obj.items()}
    if isinstance(obj, list):
        return [mask(v, show_all, key) for v in obj]
    if show_all or not key:
        return obj
    camel = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", key)  # thingName -> thing_Name
    if SENSITIVE.search(camel) and isinstance(obj, (str, int)) and not isinstance(obj, bool):
        return "<masked>"
    return obj


def flatten(obj: Any, prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.update(flatten(v, f"{prefix}.{k}" if prefix else str(k)))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out.update(flatten(v, f"{prefix}[{i}]"))
    else:
        out[prefix] = obj
    return out


class ShadowReader:
    """GET-only access to the app server, reusing TapoCloud's login."""

    def __init__(self, cloud: Any) -> None:
        self.cloud = cloud

    def _headers(self) -> dict[str, str]:
        u = self.cloud.terminal_uuid
        return {
            "Authorization": f"ut|{self.cloud._token}",
            "app-cid": f"app:Tapo_Android:{u}",
            "App-Type": "Tapo_Android",
            "x-app-name": "Tapo_Android",
            "UUID": u, "Terminal-Id": u, "x-term-id": u,
            "Platform": "ANDROID", "X-App-Os": "android",
            "Accept": "application/json",
        }

    def get(self, region: str, path: str) -> tuple[int, Any]:
        if self.cloud._token is None:
            self.cloud.login()
        _, pinned = self.cloud._contexts()
        conn = http.client.HTTPSConnection(dlklap.control_key_host(region),
                                           timeout=20, context=pinned)
        try:
            conn.request("GET", path, headers=self._headers())
            resp = conn.getresponse()
            raw = resp.read()
        finally:
            conn.close()
        try:
            return resp.status, json.loads(raw)
        except json.JSONDecodeError:
            return resp.status, {"_non_json": raw[:200].decode("utf-8", "replace")}

    def shadows(self, region: str, device_ids: list[str]) -> tuple[int, Any]:
        q = quote(",".join(device_ids), safe="")
        return self.get(region, f"/v1/things/shadows?thingNames={q}")


def by_device(payload: Any) -> dict[str, Any]:
    """Map device id -> shadow from a /v1/things/shadows reply (best effort)."""
    items = payload.get("shadows") if isinstance(payload, dict) else None
    out: dict[str, Any] = {}
    for item in items or []:
        if isinstance(item, dict):
            name = item.get("thingName") or item.get("deviceId") or str(len(out))
            out[str(name)] = item
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--email", help="TP-Link account email (prompted if omitted)")
    ap.add_argument("--ca", default=DEFAULT_CA, help="TP-Link root CA (PEM)")
    ap.add_argument("--watch", action="store_true", help="poll and print changes")
    ap.add_argument("--interval", type=float, default=5.0, help="seconds between reads (min 2)")
    ap.add_argument("--duration", type=float, default=600.0, help="watch for this many seconds")
    ap.add_argument("--show-all", action="store_true", help="do not mask identifiers")
    ap.add_argument("--dump", help="write the first (masked unless --show-all) reply to this file")
    args = ap.parse_args()
    interval = max(2.0, args.interval)

    email = args.email or input("TP-Link email: ")
    password = getpass.getpass("TP-Link password (not shown, not saved): ")
    cloud = dlklap.TapoCloud(email, password, args.ca)
    del password
    try:
        cloud.login()
        locks = cloud.list_locks()
    except dlklap.AuthError:
        print("Login rejected: check email/password.")
        return 1
    if not locks:
        print("No Tapo locks on this account.")
        return 1

    print(f"Found {len(locks)} lock(s):")
    labels: dict[str, str] = {}
    for i, lk in enumerate(locks, 1):
        label = lk["name"] if args.show_all else f"lock {i} ({lk['model']}, MAC ..{lk['mac'][-5:]})"
        labels[lk["device_id"]] = label
        print(f"  - {label}  region={lk['region']}")

    reader = ShadowReader(cloud)
    regions: dict[str, list[str]] = {}
    for lk in locks:
        regions.setdefault(lk["region"], []).append(lk["device_id"])

    def read_all() -> dict[str, Any]:
        result: dict[str, Any] = {}
        for region, ids in regions.items():
            status, payload = reader.shadows(region, ids)
            if status == 401:
                cloud.invalidate_token()
                status, payload = reader.shadows(region, ids)
            if status == 200 and by_device(payload):
                result.update(by_device(payload))
                continue
            print(f"  [{region}] /v1/things/shadows -> HTTP {status}: "
                  f"{json.dumps(mask(payload, args.show_all))[:300]}")
        return result

    print("\nReading shadows ...")
    first = read_all()
    if not first:
        print("\nNo shadow data returned. The endpoint may not apply to locks, or needs"
              " different headers. Nothing else was attempted.")
        return 2
    shown = {labels.get(k, "unknown"): mask(v, args.show_all) for k, v in first.items()}
    print(json.dumps(shown, indent=2, sort_keys=True))
    if args.dump:
        with open(args.dump, "w", encoding="utf-8") as fh:
            json.dump(shown, fh, indent=2, sort_keys=True)
        print(f"(written to {args.dump})")

    if not args.watch:
        print("\nRe-run with --watch, then lock/unlock a door by hand to see if and how"
              " fast the shadow changes.")
        return 0

    print(f"\nWatching every {interval:g}s for {args.duration:g}s. Lock/unlock a door by"
          " hand now; note the time you do it. Ctrl+C to stop.\n")
    prev = {k: flatten(mask(v, args.show_all)) for k, v in first.items()}
    end = time.monotonic() + args.duration
    try:
        while time.monotonic() < end:
            time.sleep(interval)
            try:
                cur_raw = read_all()
            except (OSError, http.client.HTTPException, dlklap.DLKLAPError) as exc:
                print(f"{time.strftime('%H:%M:%S')}  read failed ({type(exc).__name__})")
                continue
            for dev, shadow in cur_raw.items():
                cur = flatten(mask(shadow, args.show_all))
                old = prev.get(dev, {})
                changes = [(k, old.get(k), cur.get(k)) for k in sorted(set(old) | set(cur))
                           if old.get(k) != cur.get(k)]
                for k, a, b in changes:
                    print(f"{time.strftime('%H:%M:%S')}  {labels.get(dev, 'unknown')}: "
                          f"{k}: {a!r} -> {b!r}")
                prev[dev] = cur
    except KeyboardInterrupt:
        pass
    print("\nDone.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
