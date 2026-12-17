#!/usr/bin/env python3
"""Read-only probe for a TP-Link Tapo Wi-Fi lock (DL100 series) over DLKLAP.

Verified on the DL105. Use it to check whether your lock model and firmware
speak this protocol before installing the integration.

What it does (one run = one session):
  1. Checks which TCP ports (80/443) the lock answers on.
  2. Logs in to the TP-Link cloud with your account (prompted, never saved)
     and lists the locks on the account so you can pick one.
  3. Local handshake0 with the lock -> cloud control-key request -> local
     handshake1/2. After that every request is local and encrypted.
  4. Sends ONLY read commands and prints the decrypted replies.

It never sends setLockStatus or any other write. The allowlist below is
enforced in send_read(); there is no code path that moves the bolt.

Written from the protocol description in tedholtz/homebridge-tapo-dl100
(PROTOCOL.md) and cross-checked against gigabytegrove/tapo-local. No code
from either project is imported or executed.

Requires: Python 3.10+ and `pip install cryptography`.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import http.client
import json
import os
import re
import socket
import ssl
import sys
import time
import uuid
from typing import Any
from urllib.parse import quote

from cryptography import x509
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

CLOUD_HOST = "wap.tplinkcloud.com"
CONTROL_KEY_HOST = "use1-app-server.iot.i.tplinknbu.com"  # TLS pre-check host


def region_host(url: str) -> str:
    """Regional control-key host from a device's appServerUrl (default use1)."""
    m = re.match(r"^https://([a-z]{2,4}[0-9]{1,2})-[a-z0-9.-]+$", (url or "").strip().lower())
    return f"{m.group(1) if m else 'use1'}-app-server.iot.i.tplinknbu.com"
# TP-Link's private root for the control-key host ("CN=tp-link-CA", SHA-256
# 8B:54:F0:36:4E:84:0F:B0:10:D5:17:32:47:25:F0:D3:02:45:D3:5B:45:F9:BE:4B:6E:50:B8:4F:03:FD:EC:19).
DEFAULT_CA = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "custom_components", "tapo_lock_local", "tplink_ca.pem")
LOCK_MODELS = ("DL100", "DL105", "DL110", "DL130", "DLW10")

# The only methods this script will ever send to the lock.
READ_ONLY_METHODS = (
    "getDeviceInfo",
    "get_device_info",
    "getLockStatus",
    "getDeviceRunningInfo",
)

LOCK_STATUS = {
    0: "LOCKED",
    1: "UNLOCKED",
    2: "UNINITIALIZED",
    3: "JAMMED (while unlocking)",
    4: "JAMMED (while locking)",
}

# Fields that identify your network or account; masked in printed output.
REDACT_KEYS = {"ssid", "mac", "ip", "bssid", "device_id", "hw_id", "fw_id",
               "oem_id", "longitude", "latitude", "owner", "account_id"}


class ProbeError(Exception):
    pass


def sha(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


# --------------------------------------------------------------------------
# HTTP helpers
# --------------------------------------------------------------------------

def http_post(scheme: str, host: str, path: str, body: bytes,
              headers: dict[str, str], timeout: float,
              ssl_context: ssl.SSLContext | None = None
              ) -> tuple[int, dict[str, str], bytes]:
    if scheme == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            host, timeout=timeout, context=ssl_context or ssl.create_default_context())
    else:
        conn = http.client.HTTPConnection(host, 80, timeout=timeout)
    hdrs = dict(headers)
    hdrs["Content-Length"] = str(len(body))
    try:
        conn.request("POST", path, body=body, headers=hdrs)
        resp = conn.getresponse()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
    finally:
        conn.close()


def port_open(host: str, port: int, wait: float = 90.0, timeout: float = 1.5) -> bool:
    # The lock's Wi-Fi radio sleeps and can take up to a minute or so to
    # reappear on the network; keep knocking until it does or we give up.
    deadline = time.monotonic() + wait
    last_note = time.monotonic()
    while True:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except OSError:
            pass
        now = time.monotonic()
        if now >= deadline:
            return False
        if now - last_note >= 15:
            print(f"  still waiting for {host}:{port} to wake "
                  f"({int(deadline - now)}s left) ...", flush=True)
            last_note = now
        time.sleep(0.5)


# --------------------------------------------------------------------------
# Cloud
# --------------------------------------------------------------------------

def cloud_login(email: str, password: str, term_uuid: str) -> tuple[str, str]:
    body = json.dumps({
        "method": "login",
        "params": {
            "appType": "Tapo_Android",
            "cloudUserName": email,
            "cloudPassword": password,
            "terminalUUID": term_uuid,
            "refreshTokenNeeded": False,
        },
    }).encode()
    # Normal, fully verified TLS.
    status, _, raw = http_post("https", CLOUD_HOST, "/", body,
                               {"Content-Type": "application/json"}, 15)
    if status != 200:
        raise ProbeError(f"cloud login: HTTP {status}")
    data = json.loads(raw)
    if data.get("error_code") != 0:
        msg = data.get("msg", "")
        raise ProbeError(f"cloud login failed: error_code={data.get('error_code')} {msg}")
    res = data.get("result") or {}
    if not res.get("token") or res.get("accountId") is None:
        raise ProbeError("cloud login: no token/accountId in response")
    return str(res["token"]), str(res["accountId"])


def decode_b64_name(value: str) -> str:
    try:
        out = base64.b64decode(value, validate=True).decode("utf-8")
        return out if out.isprintable() else value
    except Exception:
        return value


def list_locks(token: str) -> list[dict[str, str]]:
    body = json.dumps({"method": "getDeviceList"}).encode()
    status, _, raw = http_post("https", CLOUD_HOST, f"/?token={quote(token)}", body,
                               {"Content-Type": "application/json"}, 15)
    if status != 200:
        raise ProbeError(f"getDeviceList: HTTP {status}")
    data = json.loads(raw)
    if data.get("error_code") != 0:
        raise ProbeError(f"getDeviceList failed: error_code={data.get('error_code')}")
    locks = []
    for d in (data.get("result") or {}).get("deviceList") or []:
        model = str(d.get("deviceModel") or "")
        if not any(m in model.upper() for m in LOCK_MODELS) and "LOCK" not in str(d.get("deviceType", "")).upper():
            continue
        locks.append({
            "device_id": str(d.get("deviceId") or ""),
            "model": model,
            "name": decode_b64_name(str(d.get("alias") or "")),
            "mac": str(d.get("deviceMac") or ""),
            "type": str(d.get("deviceType") or ""),
            "fw": str(d.get("fwVer") or ""),
            "ck_host": region_host(str(d.get("appServerUrl") or "")),
        })
    return locks


def describe_cert(der: bytes) -> str:
    cert = x509.load_der_x509_certificate(der)
    fp = cert.fingerprint(hashes.SHA256()).hex(":").upper()
    return (f"    subject: {cert.subject.rfc4514_string()}\n"
            f"    issuer:  {cert.issuer.rfc4514_string()}\n"
            f"    sha256:  {fp}")


def control_key_ssl_context(insecure: bool, ca_file: str | None) -> ssl.SSLContext:
    if ca_file:
        # Trust ONLY the pinned CA for this host (not the system roots).
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cafile=ca_file)
        return ctx
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def check_control_key_tls(ca_file: str | None) -> bool:
    """Try a verified TLS handshake to the control-key host before sending anything."""
    ctx = control_key_ssl_context(False, ca_file)
    try:
        with socket.create_connection((CONTROL_KEY_HOST, 443), timeout=10) as s:
            with ctx.wrap_socket(s, server_hostname=CONTROL_KEY_HOST):
                return True
    except ssl.SSLCertVerificationError as exc:
        print(f"  ! Verified TLS to {CONTROL_KEY_HOST} failed: {exc.verify_message}")
        # Show what certificate it presents (nothing is sent over this connection).
        raw_ctx = ssl.create_default_context()
        raw_ctx.check_hostname = False
        raw_ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((CONTROL_KEY_HOST, 443), timeout=10) as s:
            with raw_ctx.wrap_socket(s, server_hostname=CONTROL_KEY_HOST) as t:
                der = t.getpeercert(binary_form=True)
        if der:
            print("  Server's leaf certificate:")
            print(describe_cert(der))
        return False


def get_control_key(token: str, term_uuid: str, device_id: str, secret: str,
                    rand_hex_upper: str, ctx: ssl.SSLContext,
                    ck_host: str = CONTROL_KEY_HOST) -> str:
    body = json.dumps({"secret": secret, "random": rand_hex_upper}).encode()
    headers = {
        "Authorization": f"ut|{token}",
        "app-cid": f"app:Tapo_Android:{term_uuid}",
        "App-Type": "Tapo_Android",
        "x-app-name": "Tapo_Android",
        "UUID": term_uuid,
        "Terminal-Id": term_uuid,
        "x-term-id": term_uuid,
        "Platform": "ANDROID",
        "X-App-Os": "android",
        "Content-Type": "application/json",
    }
    status, _, raw = http_post("https", ck_host,
                               f"/v1/things/{quote(device_id, safe='')}/control-key",
                               body, headers, 15, ssl_context=ctx)
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ProbeError(f"control-key: HTTP {status}, non-JSON reply") from exc
    item = data.get("result") or data.get("data") or data
    key = item.get("controlKey") if isinstance(item, dict) else None
    if isinstance(key, str) and len(key) == 64:
        return key
    code = data.get("error_code", data.get("code"))
    hint = {15051: "secret rejected (handshake0 body wrong?)",
            15033: "account/challenge mismatch (wrong lock or a second handshake0)"}.get(
        int(code) if str(code).lstrip("-").isdigit() else -1, "")
    raise ProbeError(f"control-key: HTTP {status}, error {code} {hint}".strip())


# --------------------------------------------------------------------------
# Local DLKLAP session
# --------------------------------------------------------------------------

class Session:
    def __init__(self, host: str, local_seed: bytes, remote_seed: bytes,
                 lmk: bytes, cookie: str) -> None:
        self.host = host
        self.cookie = cookie

        def kdf(tag: bytes) -> bytes:
            return sha(tag, local_seed, remote_seed, lmk)

        self.lsk = kdf(b"lsk")[:16]
        self.ldk = kdf(b"ldk")[:28]
        iv = kdf(b"iv")
        self.ivb = iv[:12]
        self.seq = int.from_bytes(iv[28:32], "big") & 0x7FFFFFFF

    def _cipher(self, seq: int) -> Cipher:
        return Cipher(algorithms.AES(self.lsk), modes.CBC(self.ivb + seq.to_bytes(4, "big")))

    def send_read(self, method: str, params: dict | None = None) -> dict[str, Any]:
        if method not in READ_ONLY_METHODS:
            raise ProbeError(f"refusing to send non-allowlisted method {method!r}")
        req: dict[str, Any] = {"method": method}
        if params is not None:
            req["params"] = params
        plaintext = json.dumps({"method": "multipleRequest",
                                "params": {"requests": [req]}},
                               separators=(",", ":")).encode()

        self.seq += 1
        seq = self.seq
        seq_b = seq.to_bytes(4, "big")
        padder = padding.PKCS7(128).padder()
        enc = self._cipher(seq).encryptor()
        ct = enc.update(padder.update(plaintext) + padder.finalize()) + enc.finalize()
        body = sha(self.ldk, seq_b, ct) + ct

        status, _, raw = http_post("http", self.host, f"/app/request?seq={seq}", body, {
            "Content-Type": "text/plain",
            "Referer": f"http://{self.host}:80/",
            "Accept": "application/json",
            "requestByApp": "true",
            "Cookie": self.cookie,
        }, 10)
        if status != 200:
            raise ProbeError(f"{method}: HTTP {status}")
        if len(raw) < 48:
            raise ProbeError(f"{method}: reply too short ({len(raw)} bytes)")

        # Authenticate the reply before decrypting it.
        mac_ok = hmac.compare_digest(raw[:32], sha(self.ldk, seq_b, raw[32:]))
        if not mac_ok:
            raise ProbeError(f"{method}: reply MAC did NOT verify; not trusting it")

        dec = self._cipher(seq).decryptor()
        unpad = padding.PKCS7(128).unpadder()
        pt = unpad.update(dec.update(raw[32:]) + dec.finalize()) + unpad.finalize()
        start = pt.find(b"{")
        if start < 0:
            raise ProbeError(f"{method}: no JSON in decrypted reply")
        return json.loads(pt[start:])


def establish(host: str, token: str, account_id: str, term_uuid: str,
              device_id: str, ck_ctx: ssl.SSLContext,
              ck_host: str = CONTROL_KEY_HOST) -> Session:
    local_headers = {"Content-Type": "text/plain", "Referer": f"http://{host}:80/"}

    # Handshake 0. Sent exactly once: a second one invalidates the key.
    rand4 = os.urandom(4)
    hs0 = sha((rand4.hex() + account_id).upper().encode("ascii"))[:32] + b"\x00"
    status, _, raw = http_post("http", host, "/app/handshake0", hs0, local_headers, 10)
    if status != 200:
        raise ProbeError(f"handshake0: HTTP {status} (lock may not use DLKLAP on port 80)")
    secret = raw.decode("ascii", errors="replace").strip()
    print(f"  handshake0 OK (secret: {len(secret)} chars)")

    key = get_control_key(token, term_uuid, device_id, secret, rand4.hex().upper(), ck_ctx, ck_host)
    print("  control key received from cloud")

    ck = key.upper().encode("ascii")
    lmk = sha(ck)
    local_seed = os.urandom(16)
    status, hdrs, raw = http_post("http", host, "/app/handshake1",
                                  local_seed + sha(local_seed, ck), local_headers, 10)
    if status != 200 or len(raw) < 48:
        raise ProbeError(f"handshake1: HTTP {status}, {len(raw)} bytes")
    remote_seed, proof = raw[:16], raw[16:48]
    if not hmac.compare_digest(proof, sha(local_seed, remote_seed, lmk)):
        raise ProbeError("handshake1: lock's proof did not verify (wrong key or not the lock)")
    cookie = next((p.strip() for p in hdrs.get("set-cookie", "").split(";")
                   if p.strip().startswith("TP_SESSIONID=")), None)
    if not cookie:
        raise ProbeError("handshake1: no TP_SESSIONID cookie")
    print("  handshake1 OK (lock proved it knows the key)")

    status, _, _ = http_post("http", host, "/app/handshake2",
                             sha(remote_seed, local_seed, lmk),
                             {**local_headers, "Cookie": cookie}, 10)
    if status != 200:
        raise ProbeError(f"handshake2: HTTP {status}")
    print("  handshake2 OK, local encrypted session established")
    return Session(host, local_seed, remote_seed, lmk, cookie)


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------

def redact(value: Any, show_all: bool) -> Any:
    if show_all:
        return value
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if k.lower() in REDACT_KEYS and isinstance(v, (str, int)) and v != "":
                out[k] = "<redacted>"
            elif k.lower() == "nickname" and isinstance(v, str):
                out[k] = decode_b64_name(v)
            else:
                out[k] = redact(v, show_all)
        return out
    if isinstance(value, list):
        return [redact(v, show_all) for v in value]
    return value


def find_key(obj: Any, key: str) -> Any:
    if isinstance(obj, dict):
        if key in obj:
            return obj[key]
        for v in obj.values():
            r = find_key(v, key)
            if r is not None:
                return r
    elif isinstance(obj, list):
        for v in obj:
            r = find_key(v, key)
            if r is not None:
                return r
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description="Read-only Tapo lock DLKLAP probe")
    ap.add_argument("host", help="lock's local IP address, e.g. 192.168.1.50")
    ap.add_argument("--device-id", help="cloud deviceId (skips the pick-a-lock prompt)")
    ap.add_argument("--ca-file", help="PEM CA to verify the control-key host with "
                                      "(default: the copy bundled with the integration)")
    ap.add_argument("--insecure-control-key", action="store_true",
                    help="skip TLS verification for the control-key request only "
                         "(that request carries your session token, not your password)")
    ap.add_argument("--wake-wait", type=float, default=120,
                    help="seconds to keep trying to reach a sleeping lock (default 120)")
    ap.add_argument("--show-all", action="store_true",
                    help="don't redact MAC/SSID/IDs in printed output")
    ap.add_argument("--dump", help="also write decrypted replies (redacted unless "
                                   "--show-all) to this JSON file")
    args = ap.parse_args()
    if not args.ca_file and os.path.exists(DEFAULT_CA):
        args.ca_file = DEFAULT_CA

    print(f"[1] Checking ports on {args.host} ...")
    p80 = port_open(args.host, 80, wait=args.wake_wait)
    p443 = port_open(args.host, 443, wait=3)
    print(f"  port 80: {'open' if p80 else 'no answer'}   port 443: {'open' if p443 else 'no answer'}")
    if not p80:
        print("  Port 80 isn't answering. DLKLAP uses port 80, so either the IP is wrong,")
        print("  the lock is asleep/offline, or this lock model uses a different transport.")
        if not p443:
            return 2
        print("  Port 443 is open: this lock may use an HTTPS transport instead (not supported).")
        print("  Stopping here; report this result back.")
        return 2

    print("[2] Checking TLS on the control-key server ...")
    ck_verified = check_control_key_tls(args.ca_file)
    if ck_verified:
        print("  verified OK")
    elif not args.insecure_control_key:
        print("  Stopping before logging in. Re-run with --insecure-control-key to accept")
        print("  this one unverified connection, or --ca-file to pin a CA.")
        return 3
    else:
        print("  continuing unverified for this one request (--insecure-control-key)")
    ck_ctx = control_key_ssl_context(args.insecure_control_key and not ck_verified, args.ca_file)

    print("[3] TP-Link cloud login (credentials are not saved or printed)")
    email = input("  TP-Link email: ").strip()
    password = getpass.getpass("  TP-Link password: ")
    term_uuid = str(uuid.uuid4()).upper()
    token, account_id = cloud_login(email, password, term_uuid)
    del password
    print("  logged in")

    device_id = args.device_id
    ck_host = CONTROL_KEY_HOST
    if not device_id:
        locks = list_locks(token)
        if not locks:
            print("  No locks found on this account.")
            return 4
        for i, l in enumerate(locks, 1):
            mac = l["mac"]
            mac_tail = mac[-5:] if mac else "?"
            print(f"  {i}. {l['name'] or '(no name)'}  model={l['model']}  "
                  f"fw={l['fw'] or '?'}  mac=..{mac_tail}")
        choice = input(f"  Which lock is at {args.host}? [1-{len(locks)}]: ").strip()
        device_id = locks[int(choice) - 1]["device_id"]
        ck_host = locks[int(choice) - 1]["ck_host"]

    print("[4] Establishing local DLKLAP session ...")
    session = establish(args.host, token, account_id, term_uuid, device_id, ck_ctx, ck_host)

    print("[5] Read-only queries (every reply's MAC is verified)")
    results: dict[str, Any] = {}
    for method in ("getLockStatus", "getDeviceRunningInfo", "getDeviceInfo", "get_device_info"):
        try:
            reply = session.send_read(method)
        except ProbeError as exc:
            print(f"  {method}: FAILED - {exc}")
            results[method] = {"probe_error": str(exc)}
            continue
        inner = find_key(reply, "responses")
        inner_err = inner[0].get("error_code") if isinstance(inner, list) and inner else None
        print(f"  {method}: outer error_code={reply.get('error_code')} inner error_code={inner_err}")
        results[method] = reply
        print("    " + json.dumps(redact(reply, args.show_all), indent=2).replace("\n", "\n    "))

    print("\n=== Summary ===")
    status = None
    for m in ("getLockStatus", "getDeviceInfo", "get_device_info", "getDeviceRunningInfo"):
        status = find_key(results.get(m), "lock_status")
        if status is not None:
            break
    battery = None
    for m in results:
        battery = find_key(results[m], "battery_percentage")
        if battery is not None:
            break
    model = None
    for m in results:
        model = find_key(results[m], "model")
        if model:
            break
    print(f"  model:       {model or 'unknown'}")
    print(f"  lock_status: {status} ({LOCK_STATUS.get(status, '?') if status is not None else 'not reported'})")
    print(f"  battery:     {battery if battery is not None else 'not reported'}%")
    print(f"  control-key TLS verified: {ck_verified}")
    print("  Compare lock_status with the lock's physical state to confirm the mapping.")

    if args.dump:
        with open(args.dump, "w", encoding="utf-8") as f:
            json.dump(redact(results, args.show_all), f, indent=2)
        print(f"  wrote {args.dump}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ProbeError as exc:
        print(f"\nERROR: {exc}")
        sys.exit(1)
    except KeyboardInterrupt:
        sys.exit(130)
