"""Home Assistant tests (config flow, setup, entities) with the lock mocked.

Needs pytest-homeassistant-custom-component (Linux/macOS). From the repo root:
    python -m pytest tests/test_ha.py -q

All names, MACs (00:00:5E documentation range) and IPs (192.0.2.0/24, TEST-NET-1)
are placeholders.
"""

from datetime import timedelta
from unittest.mock import patch

import pytest
from homeassistant import config_entries
from homeassistant.const import CONF_EMAIL, CONF_PASSWORD
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.setup import async_setup_component
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import MockConfigEntry, async_fire_time_changed

from custom_components.tapo_lock_local.const import (
    CONF_CLOUD_POLLING,
    CONF_CLOUD_SCAN_INTERVAL,
    CONF_HOSTS,
    CONF_LOCAL_POLLING,
    CONF_LOCKS,
    CONF_SCAN_INTERVAL,
    DOMAIN,
)
from custom_components.tapo_lock_local.dlklap import AuthError, DLKLAPError

POLLING = [CONF_LOCAL_POLLING, CONF_SCAN_INTERVAL, CONF_CLOUD_POLLING, CONF_CLOUD_SCAN_INTERVAL]

LIST_LOCKS = "custom_components.tapo_lock_local.dlklap.TapoCloud.list_locks"
SHADOWS = "custom_components.tapo_lock_local.dlklap.TapoCloud.shadows"

LOCK_A = {"device_id": "DEV_A", "model": "DL105", "name": "Lock A",
          "mac": "00:00:5E:00:53:0A", "region": "use1"}
LOCK_B = {"device_id": "DEV_B", "model": "DL100", "name": "Lock B",
          "mac": "00:00:5E:00:53:0B", "region": "euw1"}
LOCK_C = {"device_id": "DEV_C", "model": "DL110", "name": "Lock C",
          "mac": "00:00:5E:00:53:0C", "region": "use1"}
LABEL_A, LABEL_B, LABEL_C = "Lock A (530A)", "Lock B (530B)", "Lock C (530C)"
IP_A, IP_B, IP_C = "192.0.2.10", "192.0.2.11", "192.0.2.12"


@pytest.fixture(autouse=True)
def auto_enable_custom_integrations(enable_custom_integrations):
    yield


class FakeClient:
    instances: dict = {}

    def __init__(self, cloud, host, device_id, region=None, **kw):
        self.host, self.device_id, self.region = host, device_id, region
        self.state = 1 if device_id == "DEV_A" else 0
        self.commands = []
        self.reads = 0
        FakeClient.instances[device_id] = self

    def get_status(self):
        self.reads += 1
        return {"lock_status": self.state, "battery_percentage": 87, "at_low_battery": False}

    def get_info(self):
        return {"model": "DL105", "rssi": -62, "fw_ver": "1.0.0", "hw_ver": "1.0"}

    def set_locked(self, locked):
        self.commands.append(locked)
        self.state = 0 if locked else 1
        return self.get_status()


def _meta(lock):
    return {k: lock[k] for k in ("name", "model", "mac", "region")}


async def test_config_flow(hass: HomeAssistant) -> None:
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": config_entries.SOURCE_USER})
    assert result["type"] is FlowResultType.FORM and result["step_id"] == "user"

    with patch(LIST_LOCKS, side_effect=AuthError("bad")):
        result = await hass.config_entries.flow.async_configure(
            result["flow_id"], {CONF_EMAIL: "user@example.com", CONF_PASSWORD: "wrong"})
    assert result["errors"] == {"base": "invalid_auth"}

    with patch(LIST_LOCKS, return_value=[LOCK_A, LOCK_B]):
        result = await hass.config_entries.flow.async_configure(
            result["flow_id"], {CONF_EMAIL: "user@example.com", CONF_PASSWORD: "pw"})
    assert result["step_id"] == "hosts"
    assert [str(k) for k in result["data_schema"].schema] == [LABEL_A, LABEL_B]

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {LABEL_A: "not-an-ip", LABEL_B: ""})
    assert result["errors"] == {"base": "invalid_host"}

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {LABEL_A: "", LABEL_B: ""})
    assert result["errors"] == {"base": "no_hosts"}

    with patch("custom_components.tapo_lock_local.async_setup_entry", return_value=True):
        result = await hass.config_entries.flow.async_configure(
            result["flow_id"], {LABEL_A: IP_A, LABEL_B: IP_B})
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["options"][CONF_HOSTS] == {"DEV_A": IP_A, "DEV_B": IP_B}
    assert result["data"][CONF_LOCKS]["DEV_B"] == _meta(LOCK_B)


async def test_no_locks_aborts(hass: HomeAssistant) -> None:
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": config_entries.SOURCE_USER})
    with patch(LIST_LOCKS, return_value=[]):
        result = await hass.config_entries.flow.async_configure(
            result["flow_id"], {CONF_EMAIL: "user@example.com", CONF_PASSWORD: "pw"})
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "no_locks"


def _entry(hass, locks=(LOCK_A, LOCK_B), hosts=None, **opts):
    entry = MockConfigEntry(
        domain=DOMAIN, unique_id="user@example.com", title="user@example.com",
        data={CONF_EMAIL: "user@example.com", CONF_PASSWORD: "pw",
              CONF_LOCKS: {lk["device_id"]: _meta(lk) for lk in locks}},
        options={CONF_HOSTS: hosts or {"DEV_A": IP_A, "DEV_B": IP_B}, CONF_SCAN_INTERVAL: 120,
                 **opts})
    entry.add_to_hass(hass)
    return entry


async def test_setup_entities_and_commands(hass: HomeAssistant) -> None:
    entry = _entry(hass)
    with patch("custom_components.tapo_lock_local.TapoCloud.login"), \
         patch("custom_components.tapo_lock_local.LockClient", FakeClient):
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()

        assert FakeClient.instances["DEV_B"].region == "euw1"
        assert hass.states.get("lock.lock_a").state == "unlocked"
        assert hass.states.get("lock.lock_b").state == "locked"
        assert hass.states.get("sensor.lock_a_battery").state == "87"
        assert hass.states.get("sensor.lock_a_wi_fi_signal").state == "-62"

        await hass.services.async_call("lock", "lock", {"entity_id": "lock.lock_a"}, blocking=True)
        assert FakeClient.instances["DEV_A"].commands == [True]
        assert hass.states.get("lock.lock_a").state == "locked"

        await hass.services.async_call("lock", "unlock", {"entity_id": "lock.lock_b"}, blocking=True)
        assert hass.states.get("lock.lock_b").state == "unlocked"

        assert await hass.config_entries.async_unload(entry.entry_id)


async def test_single_lock_account(hass: HomeAssistant) -> None:
    entry = _entry(hass, locks=(LOCK_A,), hosts={"DEV_A": IP_A})
    with patch("custom_components.tapo_lock_local.TapoCloud.login"), \
         patch("custom_components.tapo_lock_local.LockClient", FakeClient):
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()
    assert hass.states.get("lock.lock_a") is not None
    assert len(hass.states.async_entity_ids("lock")) == 1


async def test_options_adds_new_lock_and_removes_one(hass: HomeAssistant) -> None:
    entry = _entry(hass)
    with patch("custom_components.tapo_lock_local.TapoCloud.login"), \
         patch("custom_components.tapo_lock_local.LockClient", FakeClient):
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()

        # A third lock was added to the account after setup.
        with patch(LIST_LOCKS, return_value=[LOCK_A, LOCK_B, LOCK_C]):
            result = await hass.config_entries.options.async_init(entry.entry_id)
        keys = [str(k) for k in result["data_schema"].schema]
        assert keys == [*POLLING, LABEL_A, LABEL_B, LABEL_C]

        result = await hass.config_entries.options.async_configure(
            result["flow_id"], {CONF_LOCAL_POLLING: True, CONF_SCAN_INTERVAL: 300,
                                CONF_CLOUD_POLLING: False, CONF_CLOUD_SCAN_INTERVAL: 10,
                                LABEL_A: IP_A, LABEL_B: "", LABEL_C: IP_C})
        assert result["type"] is FlowResultType.CREATE_ENTRY
        await hass.async_block_till_done()

        assert entry.options[CONF_HOSTS] == {"DEV_A": IP_A, "DEV_C": IP_C}
        assert entry.options[CONF_SCAN_INTERVAL] == 300
        assert entry.data[CONF_LOCKS]["DEV_C"] == _meta(LOCK_C)
        assert hass.states.get("lock.lock_c").state == "locked"
        b = hass.states.get("lock.lock_b")
        assert b is None or b.state == "unavailable"

        assert await hass.config_entries.async_unload(entry.entry_id)


async def test_options_cloud_offline_shows_saved_locks(hass: HomeAssistant) -> None:
    entry = _entry(hass)
    with patch("custom_components.tapo_lock_local.TapoCloud.login"), \
         patch("custom_components.tapo_lock_local.LockClient", FakeClient):
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()
        with patch(LIST_LOCKS, side_effect=OSError("offline")):
            result = await hass.config_entries.options.async_init(entry.entry_id)
        assert [str(k) for k in result["data_schema"].schema] == [*POLLING, LABEL_A, LABEL_B]
        assert await hass.config_entries.async_unload(entry.entry_id)


async def test_bad_password_starts_reauth(hass: HomeAssistant) -> None:
    entry = _entry(hass)
    with patch("custom_components.tapo_lock_local.TapoCloud.login", side_effect=AuthError("bad")):
        await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()
    assert entry.state is config_entries.ConfigEntryState.SETUP_ERROR
    flow = next(f for f in hass.config_entries.flow.async_progress()
                if f["context"]["source"] == "reauth")
    with patch(LIST_LOCKS, return_value=[LOCK_A]), \
         patch("custom_components.tapo_lock_local.async_setup_entry", return_value=True):
        result = await hass.config_entries.flow.async_configure(flow["flow_id"], {CONF_PASSWORD: "new"})
    assert result["reason"] == "reauth_successful"
    assert entry.data[CONF_PASSWORD] == "new"


class FakeShadows:
    """Stands in for TapoCloud.shadows; tests edit .state between polls."""

    def __init__(self):
        self.state = {"DEV_A": {"lock_status": 0, "last_onoff_time": 100,
                                "batteryRemainingPercent": 55, "at_low_battery": False},
                      "DEV_B": {"lock_status": 0, "last_onoff_time": 100,
                                "batteryRemainingPercent": 90, "at_low_battery": False}}
        self.fail = False
        self.calls = []

    def __call__(self, region, ids):
        self.calls.append((region, sorted(ids)))
        if self.fail:
            raise DLKLAPError("cloud down")
        return {i: dict(self.state[i]) for i in ids if i in self.state}


async def _tick(hass, seconds):
    async_fire_time_changed(hass, dt_util.utcnow() + timedelta(seconds=seconds))
    # Coordinator refreshes run as background tasks.
    await hass.async_block_till_done(wait_background_tasks=True)


async def test_cloud_only_polling(hass: HomeAssistant, freezer) -> None:
    entry = _entry(hass, **{CONF_LOCAL_POLLING: False, CONF_CLOUD_POLLING: True,
                           CONF_CLOUD_SCAN_INTERVAL: 10})
    cloud = FakeShadows()
    with patch("custom_components.tapo_lock_local.TapoCloud.login"), \
         patch("custom_components.tapo_lock_local.LockClient", FakeClient), \
         patch(SHADOWS, cloud):
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()

        # One request per region; state and battery come from the cloud.
        assert sorted(cloud.calls) == [("euw1", ["DEV_B"]), ("use1", ["DEV_A"])]
        assert hass.states.get("lock.lock_a").state == "locked"
        assert hass.states.get("sensor.lock_a_battery").state == "55"

        # Manual unlock: new event time -> picked up on the next cloud poll.
        cloud.state["DEV_A"].update(lock_status=1, last_onoff_time=200)
        freezer.tick(timedelta(seconds=11))
        await _tick(hass, 0)
        assert hass.states.get("lock.lock_a").state == "unlocked"

        # Local polling is off: the lock was never asked for its state.
        assert FakeClient.instances["DEV_A"].reads == 0
        assert FakeClient.instances["DEV_B"].reads == 0

        # Commands still go to the lock directly.
        await hass.services.async_call("lock", "lock", {"entity_id": "lock.lock_a"}, blocking=True)
        assert FakeClient.instances["DEV_A"].commands == [True]
        assert hass.states.get("lock.lock_a").state == "locked"

        # Cloud fails: with no local polling the lock becomes unavailable, and
        # the cloud poll backs off.
        cloud.fail = True
        freezer.tick(timedelta(seconds=11))
        await _tick(hass, 0)
        assert hass.states.get("lock.lock_a").state == "unavailable"
        assert entry.runtime_data.cloud_coordinator.update_interval == timedelta(seconds=20)

        cloud.fail = False
        freezer.tick(timedelta(seconds=21))
        await _tick(hass, 0)
        assert hass.states.get("lock.lock_a").state != "unavailable"
        assert entry.runtime_data.cloud_coordinator.update_interval == timedelta(seconds=10)

        assert await hass.config_entries.async_unload(entry.entry_id)


async def test_cloud_and_local_polling_together(hass: HomeAssistant, freezer) -> None:
    entry = _entry(hass, **{CONF_LOCAL_POLLING: True, CONF_SCAN_INTERVAL: 60,
                           CONF_CLOUD_POLLING: True, CONF_CLOUD_SCAN_INTERVAL: 10})
    cloud = FakeShadows()
    with patch("custom_components.tapo_lock_local.TapoCloud.login"), \
         patch("custom_components.tapo_lock_local.LockClient", FakeClient), \
         patch(SHADOWS, cloud):
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()

        # The local read (unlocked) came after the cloud read; an unchanged
        # shadow (same event time) must not flip it back to locked.
        assert hass.states.get("lock.lock_a").state == "unlocked"
        reads = FakeClient.instances["DEV_A"].reads
        for _ in range(7):  # 70 s of 10 s cloud polls
            freezer.tick(timedelta(seconds=10))
            await _tick(hass, 0)
        assert hass.states.get("lock.lock_a").state == "unlocked"
        # Frequent cloud updates don't starve the 60 s local poll.
        assert FakeClient.instances["DEV_A"].reads > reads
        assert len(cloud.calls) >= 2 * 7

        assert await hass.config_entries.async_unload(entry.entry_id)


async def test_both_polling_off(hass: HomeAssistant) -> None:
    entry = _entry(hass, **{CONF_LOCAL_POLLING: False, CONF_CLOUD_POLLING: False})
    with patch("custom_components.tapo_lock_local.TapoCloud.login"), \
         patch("custom_components.tapo_lock_local.LockClient", FakeClient), \
         patch(SHADOWS, side_effect=AssertionError("cloud must not be polled")):
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()
        assert FakeClient.instances["DEV_A"].reads == 0
        assert entry.runtime_data.cloud_coordinator is None

        # homeassistant.update_entity still reads the lock on demand.
        assert await async_setup_component(hass, "homeassistant", {})
        await hass.services.async_call("homeassistant", "update_entity",
                                       {"entity_id": "lock.lock_a"}, blocking=True)
        await hass.async_block_till_done()
        assert FakeClient.instances["DEV_A"].reads == 1
        assert hass.states.get("lock.lock_a").state == "unlocked"
        assert await hass.config_entries.async_unload(entry.entry_id)
