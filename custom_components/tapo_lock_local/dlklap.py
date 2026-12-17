"""DLKLAP client for TP-Link Tapo Wi-Fi locks (DL105, verified; DL100 family).

Blocking (stdlib + cryptography); Home Assistant calls it from executor
threads. The cloud is used to log in, to mint a control key when a new
local session is needed and, only if cloud polling is enabled, to read the
state each lock reports to TP-Link (shadows()). Commands are always local,
over the lock's encrypted DLKLAP channel on port 80.

Security properties:
  * Cloud login uses normal, fully verified TLS.
  * The control-key host is verified against TP-Link's private root CA only
    (bundled tplink_ca.pem), never with verification disabled.
  * Every lock reply's MAC is checked before it is decrypted or trusted.
  * Only an explicit allowlist of methods can be sent; the one write
    (setLockStatus) accepts exactly {lock_status: 0|1, sa_user_id: "local_1"}.
  * Tokens, keys and passwords are never logged.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import json
import logging
import os
import re
import socket
import ssl
import threading
import time
import uuid
from typing import Any
from urllib.parse import quote

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

_LOGGER = logging.getLogger(__name__)

CLOUD_HOST = "wap.tplinkcloud.com"
DEFAULT_REGION = "use1"
# Region labels look like use1, euw1, aps1. Constrained so a cloud response can
# never steer the control-key request to an arbitrary host.
_REGION_RE = re.compile(r"^[a-z]{2,4}[0-9]{1,2}$")


def control_key_host(region: str | None) -> str:
    region = region if region and _REGION_RE.match(region) else DEFAULT_REGION
    return f"{region}-app-server.iot.i.tplinknbu.com"


def region_from_url(url: str | None) -> str:
    """'https://euw1-wap.tplinkcloud.com' -> 'euw1' (default use1)."""
    m = re.match(r"^https://([a-z0-9]+)-[a-z0-9.-]+$", str(url or "").strip().lower())
    return m.group(1) if m and _REGION_RE.match(m.group(1)) else DEFAULT_REGION
LOCK_MODEL_PREFIXES = ("DL1", "DLW")

STATUS_LOCKED = 0
STATUS_UNLOCKED = 1
STATUS_UNINITIALIZED = 2
STATUS_JAM_UNLOCKING = 3
STATUS_JAM_LOCKING = 4

READ_METHODS = frozenset({"getLockStatus", "getDeviceInfo", "getDeviceRunningInfo"})
WRITE_METHOD = "setLockStatus"

# Login error codes that mean the credentials themselves are wrong.
BAD_CREDENTIAL_CODES = frozenset({-20601, -20600, -20615})


class DLKLAPError(Exception):
    """Generic failure."""


class AuthError(DLKLAPError):
    """TP-Link account credentials were rejected."""


class LockUnreachable(DLKLAPError):
    """The lock did not answer on the LAN (asleep, offline, wrong IP)."""


class SessionError(DLKLAPError):
    """The local session is no longer valid and must be re-established."""


def _sha(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def _post(scheme: str, host: str, path: str, body: bytes, headers: dict[str, str],
          timeout: float, ctx: ssl.SSLContext | None = None
          ) -> tuple[int, dict[str, str], bytes]:
    if scheme == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            host, timeout=timeout, context=ctx)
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


def decode_name(value: str) -> str:
    """Tapo nicknames/aliases are base64; decode when it looks like it."""
    try:
        out = base64.b64decode(value, validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return value
    return out if out and out.isprintable() else value


# ---------------------------------------------------------------------------
# Cloud
# ---------------------------------------------------------------------------

class TapoCloud:
    """TP-Link account: login token + control-key minting. Thread-safe."""

    def __init__(self, email: str, password: str, ca_file: str) -> None:
        self._email = email.strip()
        self._password = password
        self._ca_file = ca_file
        self._lock = threading.Lock()
        self._token: str | None = None
        self._account_id: str | None = None
        self.terminal_uuid = str(uuid.uuid4()).upper()
        self._public_ctx: ssl.SSLContext | None = None
        self._pinned_ctx: ssl.SSLContext | None = None

    def _contexts(self) -> tuple[ssl.SSLContext, ssl.SSLContext]:
        if self._public_ctx is None:
            self._public_ctx = ssl.create_default_context()
        if self._pinned_ctx is None:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # verifies + checks hostname
            ctx.load_verify_locations(cafile=self._ca_file)  # trust ONLY TP-Link's root
            self._pinned_ctx = ctx
        return self._public_ctx, self._pinned_ctx

    def _login_locked(self) -> None:
        public, _ = self._contexts()
        body = json.dumps({
            "method": "login",
            "params": {
                "appType": "Tapo_Android",
                "cloudUserName": self._email,
                "cloudPassword": self._password,
                "terminalUUID": self.terminal_uuid,
                "refreshTokenNeeded": False,
            },
        }).encode()
        try:
            status, _, raw = _post("https", CLOUD_HOST, "/", body,
                                   {"Content-Type": "application/json"}, 20, public)
        except (OSError, http.client.HTTPException) as exc:
            raise DLKLAPError(f"cloud login connection failed ({type(exc).__name__})") from exc
        if status != 200:
            raise DLKLAPError(f"cloud login HTTP {status}")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise DLKLAPError("cloud login returned invalid JSON") from exc
        code = data.get("error_code")
        if code != 0:
            if code in BAD_CREDENTIAL_CODES:
                raise AuthError(f"TP-Link rejected the credentials (error {code})")
            raise DLKLAPError(f"cloud login failed (error {code}: {data.get('msg', '')})")
        res = data.get("result") or {}
        if not res.get("token") or res.get("accountId") is None:
            raise DLKLAPError("cloud login returned no token")
        self._token = str(res["token"])
        self._account_id = str(res["accountId"])
        _LOGGER.debug("TP-Link cloud login OK")

    def login(self) -> None:
        with self._lock:
            self._login_locked()

    def account_id(self) -> str:
        with self._lock:
            if self._account_id is None:
                self._login_locked()
            assert self._account_id is not None
            return self._account_id

    def invalidate_token(self) -> None:
        with self._lock:
            self._token = None

    def list_locks(self) -> list[dict[str, str]]:
        with self._lock:
            if self._token is None:
                self._login_locked()
            public, _ = self._contexts()
            body = json.dumps({"method": "getDeviceList"}).encode()
            status, _, raw = _post("https", CLOUD_HOST, f"/?token={quote(self._token or '')}",
                                   body, {"Content-Type": "application/json"}, 20, public)
        if status != 200:
            raise DLKLAPError(f"getDeviceList HTTP {status}")
        data = json.loads(raw)
        if data.get("error_code") != 0:
            raise DLKLAPError(f"getDeviceList failed (error {data.get('error_code')})")
        locks = []
        for d in (data.get("result") or {}).get("deviceList") or []:
            model = str(d.get("deviceModel") or "")
            if not model.upper().startswith(LOCK_MODEL_PREFIXES):
                continue
            device_id = str(d.get("deviceId") or "")
            if not device_id:
                continue
            locks.append({
                "device_id": device_id,
                "model": model.split("(")[0],
                "name": decode_name(str(d.get("alias") or "")) or model,
                "mac": str(d.get("deviceMac") or "").upper(),
                "region": region_from_url(d.get("appServerUrl")),
            })
        return locks

    def _app_headers(self) -> dict[str, str]:
        u = self.terminal_uuid
        return {
            "Authorization": f"ut|{self._token}",
            "app-cid": f"app:Tapo_Android:{u}",
            "App-Type": "Tapo_Android",
            "x-app-name": "Tapo_Android",
            "UUID": u, "Terminal-Id": u, "x-term-id": u,
            "Platform": "ANDROID", "X-App-Os": "android",
        }

    def control_key(self, device_id: str, secret: str, rand_hex_upper: str,
                    region: str | None = None) -> str:
        with self._lock:
            if self._token is None:
                self._login_locked()
            _, pinned = self._contexts()
            headers = self._app_headers()
            headers["Content-Type"] = "application/json"
            body = json.dumps({"secret": secret, "random": rand_hex_upper}).encode()
            try:
                status, _, raw = _post(
                    "https", control_key_host(region),
                    f"/v1/things/{quote(device_id, safe='')}/control-key",
                    body, headers, 20, pinned)
            except (OSError, http.client.HTTPException) as exc:
                raise DLKLAPError(f"control-key connection failed ({type(exc).__name__})") from exc
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise DLKLAPError(f"control-key HTTP {status}, non-JSON reply") from exc
        item = data.get("result") or data.get("data") or data
        key = item.get("controlKey") if isinstance(item, dict) else None
        if isinstance(key, str) and len(key) == 64:
            return key
        code = data.get("error_code", data.get("code"))
        if code not in (15033, 15051):
            # Most likely an expired token; log in again on the next attempt.
            self.invalidate_token()
        raise SessionError(f"control key not issued (HTTP {status}, error {code})")


    def shadows(self, region: str | None, device_ids: list[str]) -> dict[str, dict[str, Any]]:
        """Last state each lock reported to TP-Link's cloud (read-only GET).

        Returns {device_id: state.reported} for the requested IDs only. The
        lock updates its shadow within about a second of any change, so this
        gives fast updates without waking the lock. Undocumented endpoint.
        """
        if not device_ids:
            return {}
        wanted = set(device_ids)
        path = "/v1/things/shadows?thingNames=" + quote(",".join(device_ids), safe="")
        for attempt in (1, 2):
            with self._lock:  # held only to read the token, not during I/O
                if self._token is None:
                    self._login_locked()
                _, pinned = self._contexts()
                headers = self._app_headers()
            headers["Accept"] = "application/json"
            conn = http.client.HTTPSConnection(control_key_host(region),
                                               timeout=20, context=pinned)
            try:
                conn.request("GET", path, headers=headers)
                resp = conn.getresponse()
                status, raw = resp.status, resp.read()
            except (OSError, http.client.HTTPException) as exc:
                raise DLKLAPError(f"shadow read failed ({type(exc).__name__})") from exc
            finally:
                conn.close()
            if status in (401, 403) and attempt == 1:
                self.invalidate_token()  # expired token: log in again, retry once
                continue
            break
        if status != 200:
            raise DLKLAPError(f"shadow read HTTP {status}")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise DLKLAPError("shadow read returned invalid JSON") from exc
        out: dict[str, dict[str, Any]] = {}
        for item in (data.get("shadows") if isinstance(data, dict) else None) or []:
            if not isinstance(item, dict):
                continue
            name = item.get("thingName")
            state = item.get("state")
            reported = state.get("reported") if isinstance(state, dict) else None
            if name in wanted and isinstance(reported, dict):
                out[name] = reported
        return out


# ---------------------------------------------------------------------------
# Local session
# ---------------------------------------------------------------------------

class _Session:
    def __init__(self, host: str, local_seed: bytes, remote_seed: bytes,
                 lmk: bytes, cookie: str) -> None:
        self.host = host
        self.cookie = cookie

        def kdf(tag: bytes) -> bytes:
            return _sha(tag, local_seed, remote_seed, lmk)

        self.lsk = kdf(b"lsk")[:16]
        self.ldk = kdf(b"ldk")[:28]
        iv = kdf(b"iv")
        self.ivb = iv[:12]
        self.seq = int.from_bytes(iv[28:32], "big") & 0x7FFFFFFF

    def _cipher(self, seq: int) -> Cipher:
        return Cipher(algorithms.AES(self.lsk), modes.CBC(self.ivb + seq.to_bytes(4, "big")))

    def call(self, method: str, params: dict[str, Any] | None, timeout: float) -> dict[str, Any]:
        req: dict[str, Any] = {"method": method}
        if params is not None:
            req["params"] = params
        plaintext = json.dumps({"method": "multipleRequest", "params": {"requests": [req]}},
                               separators=(",", ":")).encode()
        self.seq = (self.seq + 1) & 0xFFFFFFFF
        seq = self.seq
        seq_b = seq.to_bytes(4, "big")
        padder = padding.PKCS7(128).padder()
        enc = self._cipher(seq).encryptor()
        ct = enc.update(padder.update(plaintext) + padder.finalize()) + enc.finalize()

        status, _, raw = _post("http", self.host, f"/app/request?seq={seq}",
                               _sha(self.ldk, seq_b, ct) + ct, {
                                   "Content-Type": "text/plain",
                                   "Referer": f"http://{self.host}:80/",
                                   "Accept": "application/json",
                                   "requestByApp": "true",
                                   "Cookie": self.cookie,
                               }, timeout)
        if status == 403:
            raise SessionError(f"{method}: lock rejected the session (HTTP 403)")
        if status != 200:
            raise DLKLAPError(f"{method}: HTTP {status}")
        if len(raw) < 48 or not hmac.compare_digest(raw[:32], _sha(self.ldk, seq_b, raw[32:])):
            raise SessionError(f"{method}: reply failed authentication")
        try:
            dec = self._cipher(seq).decryptor()
            unpad = padding.PKCS7(128).unpadder()
            pt = unpad.update(dec.update(raw[32:]) + dec.finalize()) + unpad.finalize()
            data = json.loads(pt[pt.index(b"{"):])
        except ValueError as exc:
            raise SessionError(f"{method}: reply could not be decoded") from exc

        if data.get("error_code") != 0:
            raise DLKLAPError(f"{method}: error {data.get('error_code')}")
        responses = (data.get("result") or {}).get("responses")
        if not isinstance(responses, list) or not responses:
            raise DLKLAPError(f"{method}: no response in reply")
        inner = responses[0]
        if inner.get("error_code") != 0:
            raise DLKLAPError(f"{method}: device error {inner.get('error_code')}")
        result = inner.get("result")
        return result if isinstance(result, dict) else {}


class LockClient:
    """One physical lock. Thread-safe; keeps one local session alive."""

    def __init__(self, cloud: TapoCloud, host: str, device_id: str,
                 region: str | None = None, wake_wait: float = 45.0, timeout: float = 10.0) -> None:
        self._cloud = cloud
        self.host = host
        self.device_id = device_id
        self.region = region or DEFAULT_REGION
        self._wake_wait = wake_wait
        self._timeout = timeout
        self._lock = threading.Lock()
        self._session: _Session | None = None

    # -- connectivity ------------------------------------------------------

    def _wake(self) -> None:
        """Knock on port 80 until the lock's sleeping radio answers."""
        deadline = time.monotonic() + self._wake_wait
        while True:
            try:
                with socket.create_connection((self.host, 80), timeout=1.5):
                    return
            except OSError:
                pass
            if time.monotonic() >= deadline:
                raise LockUnreachable(f"lock at {self.host} did not answer on port 80")
            time.sleep(0.5)

    def _establish(self) -> None:
        account_id = self._cloud.account_id()
        hdrs = {"Content-Type": "text/plain", "Referer": f"http://{self.host}:80/"}
        self._wake()
        # Handshake 0: sent once per attempt; a second one voids the key.
        rand4 = os.urandom(4)
        hs0 = _sha((rand4.hex() + account_id).upper().encode("ascii"))[:32] + b"\x00"
        status, _, raw = _post("http", self.host, "/app/handshake0", hs0, hdrs, self._timeout)
        if status != 200:
            raise DLKLAPError(f"handshake0 HTTP {status}")
        secret = raw.decode("ascii", errors="replace").strip()

        key = self._cloud.control_key(self.device_id, secret, rand4.hex().upper(),
                                      self.region)
        ck = key.upper().encode("ascii")
        lmk = _sha(ck)
        local_seed = os.urandom(16)
        status, rh, raw = _post("http", self.host, "/app/handshake1",
                                local_seed + _sha(local_seed, ck), hdrs, self._timeout)
        if status != 200 or len(raw) < 48:
            raise SessionError(f"handshake1 HTTP {status}")
        remote_seed, proof = raw[:16], raw[16:48]
        if not hmac.compare_digest(proof, _sha(local_seed, remote_seed, lmk)):
            raise SessionError("handshake1: lock failed to prove it holds the key")
        cookie = next((p.strip() for p in rh.get("set-cookie", "").split(";")
                       if p.strip().startswith("TP_SESSIONID=")), None)
        if not cookie:
            raise SessionError("handshake1: no session cookie")
        status, _, _ = _post("http", self.host, "/app/handshake2",
                             _sha(remote_seed, local_seed, lmk),
                             {**hdrs, "Cookie": cookie}, self._timeout)
        if status != 200:
            raise SessionError(f"handshake2 HTTP {status}")
        self._session = _Session(self.host, local_seed, remote_seed, lmk, cookie)
        _LOGGER.debug("DLKLAP session established with %s", self.host)

    def _call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        if method == WRITE_METHOD:
            if (not isinstance(params, dict) or set(params) != {"lock_status", "sa_user_id"}
                    or params["lock_status"] not in (STATUS_LOCKED, STATUS_UNLOCKED)
                    or type(params["lock_status"]) is not int
                    or params["sa_user_id"] != "local_1"):
                raise DLKLAPError("refusing malformed setLockStatus")
        elif method not in READ_METHODS:
            raise DLKLAPError(f"refusing non-allowlisted method {method!r}")

        with self._lock:
            for attempt in range(2):
                try:
                    if self._session is None:
                        self._establish()
                    assert self._session is not None
                    try:
                        return self._session.call(method, params, self._timeout)
                    except (OSError, http.client.HTTPException):
                        # Radio probably napped mid-request: wake it, retry once
                        # on the same session (seq keeps increasing).
                        self._wake()
                        return self._session.call(method, params, self._timeout)
                except SessionError as exc:
                    self._session = None
                    if attempt == 1:
                        raise
                    _LOGGER.debug("%s: re-establishing session (%s)", self.host, exc)
                except (OSError, http.client.HTTPException) as exc:
                    self._session = None
                    raise LockUnreachable(
                        f"lock at {self.host}: {type(exc).__name__}") from exc
            raise DLKLAPError("unreachable")  # pragma: no cover

    # -- public API ----------------------------------------------------------

    def get_status(self) -> dict[str, Any]:
        return self._call("getLockStatus")

    def get_info(self) -> dict[str, Any]:
        info = self._call("getDeviceInfo")
        if isinstance(info.get("nickname"), str):
            info["nickname"] = decode_name(info["nickname"])
        return info

    def set_locked(self, locked: bool, verify_timeout: float = 20.0) -> dict[str, Any]:
        """Send lock/unlock, then re-read status until the bolt gets there."""
        target = STATUS_LOCKED if locked else STATUS_UNLOCKED
        self._call(WRITE_METHOD, {"lock_status": target, "sa_user_id": "local_1"})
        deadline = time.monotonic() + verify_timeout
        status: dict[str, Any] = {}
        while time.monotonic() < deadline:
            time.sleep(1.0)
            status = self.get_status()
            ls = status.get("lock_status")
            if ls == target or ls in (STATUS_JAM_LOCKING, STATUS_JAM_UNLOCKING):
                return status
        raise DLKLAPError(
            f"command acknowledged but lock reports status {status.get('lock_status')} "
            f"after {verify_timeout:.0f}s")
