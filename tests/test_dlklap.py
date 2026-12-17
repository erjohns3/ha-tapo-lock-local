"""Offline tests for dlklap.py against a simulated DL105 (no network).

Run:  python -I tests/test_dlklap.py
"""

import importlib.util
import json
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import padding

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "dlklap", ROOT / "custom_components" / "tapo_lock_local" / "dlklap.py")
d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)


class FakeLock:
    """Implements the lock side of DLKLAP as observed on the DL105."""

    def __init__(self):
        self.ck = os.urandom(32).hex().upper()
        self.lock_status = 1
        self.pending = None        # (target, polls_left) bolt movement
        self.hs0_count = 0
        self.force_403 = False
        self.tamper_next = False
        self.asleep_calls = 0
        self.writes = []
        self.session = None
        self.L = self.R = None

    def control_key(self, device_id, secret, rand):
        assert len(secret) == 236 and len(rand) == 8 and rand == rand.upper()
        return self.ck

    def post(self, scheme, host, path, body, headers, timeout, ctx=None):
        if self.asleep_calls:
            self.asleep_calls -= 1
            raise TimeoutError("radio asleep")
        lmk = d._sha(self.ck.encode())
        if path == "/app/handshake0":
            assert len(body) == 33 and body[-1] == 0
            self.hs0_count += 1
            return 200, {}, b"Q" * 236
        if path == "/app/handshake1":
            self.L = body[:16]
            assert body[16:] == d._sha(self.L, self.ck.encode())
            self.R = os.urandom(16)
            return 200, {"set-cookie": "TP_SESSIONID=s1; Path=/"}, self.R + d._sha(self.L, self.R, lmk)
        if path == "/app/handshake2":
            assert body == d._sha(self.R, self.L, lmk)
            self.session = d._Session(host, self.L, self.R, lmk, "TP_SESSIONID=s1")
            return 200, {}, b""
        if path.startswith("/app/request"):
            if self.force_403:
                self.force_403 = False
                return 403, {}, b""
            s = self.session
            seq = int(path.split("=")[1])
            sb = seq.to_bytes(4, "big")
            assert body[:32] == d._sha(s.ldk, sb, body[32:]), "bad client MAC"
            dec = s._cipher(seq).decryptor()
            un = padding.PKCS7(128).unpadder()
            req = json.loads(un.update(dec.update(body[32:]) + dec.finalize()) + un.finalize())
            inner = req["params"]["requests"][0]
            result = self.handle(inner["method"], inner.get("params"))
            reply = json.dumps({"error_code": 0, "result": {"responses": [
                {"method": inner["method"], "result": result, "error_code": 0}]}}).encode()
            pad = padding.PKCS7(128).padder()
            enc = s._cipher(seq).encryptor()
            ct = enc.update(pad.update(b"\x00\x00\x00\x01" + reply) + pad.finalize()) + enc.finalize()
            mac = d._sha(s.ldk, sb, ct)
            if self.tamper_next:
                self.tamper_next = False
                mac = bytes(32)
            return 200, {}, mac + ct
        raise AssertionError(path)

    def handle(self, method, params):
        if method == "getLockStatus":
            if self.pending:
                target, left = self.pending
                if left <= 0:
                    self.lock_status, self.pending = target, None
                else:
                    self.pending = (target, left - 1)
            return {"lock_status": self.lock_status, "battery_percentage": 100,
                    "at_low_battery": False}
        if method == "getDeviceInfo":
            return {"model": "DL105", "rssi": -62, "nickname": "TXkgTG9jaw=="}
        if method == "setLockStatus":
            self.writes.append(params)
            self.pending = (params["lock_status"], 1)
            return {"status": 0}
        raise AssertionError(method)


class FakeCloud:
    def __init__(self, lock):
        self.lock = lock
        self.regions = []

    def account_id(self):
        return "12345678"

    def control_key(self, device_id, secret, rand, region=None):
        self.regions.append(region)
        return self.lock.control_key(device_id, secret, rand)


def make():
    lock = FakeLock()
    d._post = lock.post
    d.socket.create_connection = lambda *a, **k: _Dummy()
    d.time.sleep = lambda s: None
    client = d.LockClient(FakeCloud(lock), "10.0.0.5", "dev1", wake_wait=1)
    return lock, client


class _Dummy:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond:
        check.failed = True


check.failed = False

lock, c = make()
st = c.get_status()
check("status read", st["lock_status"] == 1 and st["battery_percentage"] == 100)
check("one handshake for first call", lock.hs0_count == 1)
check("default region use1 passed to cloud", c._cloud.regions == ["use1"])
c.get_status()
check("session reused", lock.hs0_count == 1)
check("nickname decoded", c.get_info()["nickname"] == "My Lock")

st = c.set_locked(True)
check("lock command verified", st["lock_status"] == 0 and lock.writes[-1] ==
      {"lock_status": 0, "sa_user_id": "local_1"})
st = c.set_locked(False)
check("unlock command verified", st["lock_status"] == 1 and lock.writes[-1]["lock_status"] == 1)

lock.force_403 = True
c.get_status()
check("403 -> new session", lock.hs0_count == 2)

lock.tamper_next = True
st = c.get_status()
check("bad reply MAC -> rejected, new session", lock.hs0_count == 3 and st["lock_status"] == 1)

lock.asleep_calls = 1
c.get_status()
check("nap mid-request -> wake and retry on same session", lock.hs0_count == 3)

for bad in [("setLockStatus", {"lock_status": 2, "sa_user_id": "local_1"}),
            ("setLockStatus", {"lock_status": True, "sa_user_id": "local_1"}),
            ("setLockStatus", {"lock_status": 1, "sa_user_id": "local_1", "x": 1}),
            ("factoryReset", None)]:
    try:
        c._call(*bad)
        check(f"refuse {bad}", False)
    except d.DLKLAPError:
        check(f"refuse {bad[0]} {bad[1]}", True)

lock2, c2 = make()
d.socket.create_connection = lambda *a, **k: (_ for _ in ()).throw(OSError("no route"))
try:
    c2.get_status()
    check("unreachable raises", False)
except d.LockUnreachable:
    check("unreachable raises LockUnreachable", True)

lock3, c3 = make()
lock3.handle_orig = lock3.handle
lock3.handle = lambda m, p: ({"status": 0} if m == "setLockStatus" else
                             {"lock_status": 4} if m == "getLockStatus" else {})
st = c3.set_locked(True)
check("jam reported", st["lock_status"] == 4)

check("region from EU url", d.region_from_url("https://euw1-wap.tplinkcloud.com") == "euw1")
check("region from APAC url", d.region_from_url("https://aps1-wap.tplinkcloud.com") == "aps1")
check("missing url -> use1", d.region_from_url(None) == "use1")
check("hostile url -> use1", d.region_from_url("https://evil.example.com/x-y") == "use1")
check("control host built", d.control_key_host("euw1") == "euw1-app-server.iot.i.tplinknbu.com")
check("hostile region rejected",
      d.control_key_host("evil.com/") == "use1-app-server.iot.i.tplinknbu.com")


# --- cloud shadow read (TapoCloud.shadows) with HTTPS mocked ---------------
class FakeHTTPS:
    replies: list = []
    seen: list = []

    def __init__(self, host, timeout=None, context=None):
        self.host, self.context = host, context

    def request(self, method, path, headers=None, body=None):
        FakeHTTPS.seen.append((method, self.host, path, headers["Authorization"]))

    def getresponse(self):
        status, payload = FakeHTTPS.replies.pop(0)

        class R:
            def read(_self):
                return json.dumps(payload).encode()
        r = R()
        r.status = status
        return r

    def close(self):
        pass


cloud = d.TapoCloud("user@example.com", "pw", str(Path(d.__file__).parent / "tplink_ca.pem"))
logins = []


def fake_login():
    logins.append(1)
    cloud._token = f"tok{len(logins)}"


cloud._login_locked = fake_login
d.http.client.HTTPSConnection = FakeHTTPS
shadow = {"thingName": "DEV_A", "version": 0,
          "state": {"desired": {}, "reported": {"lock_status": 1, "last_onoff_time": 5}}}
FakeHTTPS.replies = [(200, {"shadows": [shadow,
                                        {"thingName": "OTHER", "state": {"reported": {"lock_status": 0}}}]})]
got = cloud.shadows("euw1", ["DEV_A"])
check("shadow read returns requested lock only", got == {"DEV_A": {"lock_status": 1, "last_onoff_time": 5}})
check("shadow read is a GET to the regional host with the user token",
      FakeHTTPS.seen[-1][:2] == ("GET", "euw1-app-server.iot.i.tplinknbu.com")
      and FakeHTTPS.seen[-1][2] == "/v1/things/shadows?thingNames=DEV_A"
      and FakeHTTPS.seen[-1][3] == "ut|tok1")
FakeHTTPS.replies = [(401, {"code": 401}), (200, {"shadows": [shadow]})]
got = cloud.shadows("use1", ["DEV_A"])
check("expired token -> relogin and retry once", len(logins) == 2 and got and FakeHTTPS.seen[-1][3] == "ut|tok2")
FakeHTTPS.replies = [(401, {}), (401, {})]
try:
    cloud.shadows("use1", ["DEV_A"])
    check("repeated 401 raises", False)
except d.DLKLAPError:
    check("repeated 401 raises", True)
FakeHTTPS.replies = [(200, {"shadows": [{"thingName": "DEV_A", "state": "junk"}]})]
try:
    got = cloud.shadows("use1", ["DEV_A"])
    check("malformed shadow ignored", got == {})
except Exception as exc:  # noqa: BLE001
    check(f"malformed shadow ignored ({exc!r})", False)

sys.exit(1 if check.failed else 0)
