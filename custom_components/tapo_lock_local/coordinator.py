"""Coordinators: one per lock (local reads), one per account (cloud reads)."""

from __future__ import annotations

from datetime import timedelta
import logging
import time
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .const import CLOUD_MAX_BACKOFF, DOMAIN, INFO_REFRESH_SECONDS
from .dlklap import AuthError, DLKLAPError, LockClient, TapoCloud

_LOGGER = logging.getLogger(__name__)


class LockCoordinator(DataUpdateCoordinator[dict[str, Any]]):
    """One lock. data = {"status": {...}, "info": {...}}.

    With local polling off (scan_interval None) nothing is read on a timer,
    but homeassistant.update_entity still triggers a local read, and the
    cloud coordinator (if on) feeds state in through apply_cloud().
    """

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry, client: LockClient,
                 meta: dict[str, str], scan_interval: int | None) -> None:
        super().__init__(
            hass, _LOGGER, config_entry=entry,
            name=f"{DOMAIN} {meta.get('name', client.device_id)}",
            update_interval=timedelta(seconds=scan_interval) if scan_interval else None,
        )
        self.client = client
        self.meta = meta
        self.local_polling = bool(scan_interval)
        self._info: dict[str, Any] = {}
        self._info_at = 0.0
        self._cloud_event: Any = None
        self._cloud_seen = False
        self.cloud_ok = False  # True while cloud reads for this lock succeed

    async def _async_update_data(self) -> dict[str, Any]:
        try:
            status = await self.hass.async_add_executor_job(self.client.get_status)
            if not self._info or time.monotonic() - self._info_at > INFO_REFRESH_SECONDS:
                try:
                    self._info = await self.hass.async_add_executor_job(self.client.get_info)
                    self._info_at = time.monotonic()
                except DLKLAPError as exc:
                    _LOGGER.debug("device info refresh failed: %s", exc)
        except AuthError as exc:
            raise ConfigEntryAuthFailed(str(exc)) from exc
        except DLKLAPError as exc:
            if self.cloud_ok and self.data:
                # A napping lock isn't "unavailable" while the cloud keeps its
                # state current; keep showing that state.
                _LOGGER.debug("local read failed, cloud state still current: %s", exc)
                return self.data
            raise UpdateFailed(str(exc)) from exc
        return {"status": {**self._status(), **status}, "info": self._info}

    def _status(self) -> dict[str, Any]:
        return dict((self.data or {}).get("status") or {})

    def apply_status(self, status: dict[str, Any]) -> None:
        """Push a status we already read (after a command) without polling."""
        self.async_set_updated_data({"status": {**self._status(), **status}, "info": self._info})

    def apply_cloud(self, reported: dict[str, Any]) -> None:
        """Merge the lock's cloud shadow without resetting the local poll timer.

        The bolt state is taken from the cloud only when the shadow records a
        new event (last_onoff_time changed) or on the first read, so a shadow
        that hasn't caught up yet can't undo a fresher local read.
        """
        status = self._status()
        event = reported.get("last_onoff_time")
        if (not self._cloud_seen or event != self._cloud_event) and \
                isinstance(reported.get("lock_status"), int):
            status["lock_status"] = reported["lock_status"]
        self._cloud_seen, self._cloud_event = True, event
        battery = reported.get("batteryRemainingPercent")
        if isinstance(battery, int) and not isinstance(battery, bool):
            status["battery_percentage"] = battery
        if isinstance(reported.get("at_low_battery"), bool):
            status["at_low_battery"] = reported["at_low_battery"]
        # Set data directly: async_set_updated_data would reschedule (and so
        # starve) the local poll every time the cloud answers.
        self.data = {"status": status, "info": self._info}
        self.cloud_ok = True
        self.last_update_success = True
        self.async_update_listeners()

    def cloud_failed(self) -> None:
        """Cloud read failed; if it's the only source of state, go unavailable."""
        self.cloud_ok = False
        if not self.local_polling and self.last_update_success:
            self.last_update_success = False
            self.async_update_listeners()


class CloudCoordinator(DataUpdateCoordinator[dict[str, dict[str, Any]]]):
    """Reads every lock's cloud shadow (one request per region) and fans it out."""

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry, cloud: TapoCloud,
                 locks: dict[str, LockCoordinator], scan_interval: int) -> None:
        super().__init__(hass, _LOGGER, config_entry=entry, name=f"{DOMAIN} cloud",
                         update_interval=timedelta(seconds=scan_interval))
        self.cloud = cloud
        self.locks = locks
        self._base = scan_interval
        self._failures = 0

    async def _async_update_data(self) -> dict[str, dict[str, Any]]:
        regions: dict[str | None, list[str]] = {}
        for device_id, coord in self.locks.items():
            regions.setdefault(coord.meta.get("region"), []).append(device_id)
        shadows: dict[str, dict[str, Any]] = {}
        try:
            for region, ids in regions.items():
                shadows.update(await self.hass.async_add_executor_job(
                    self.cloud.shadows, region, ids))
        except AuthError as exc:
            raise ConfigEntryAuthFailed(str(exc)) from exc
        except DLKLAPError as exc:
            self._failed()
            raise UpdateFailed(str(exc)) from exc
        if self._failures:
            self._failures = 0
            self.update_interval = timedelta(seconds=self._base)
        for device_id, reported in shadows.items():
            self.locks[device_id].apply_cloud(reported)
        for device_id in self.locks.keys() - shadows.keys():
            self.locks[device_id].cloud_failed()
        return shadows

    def _failed(self) -> None:
        """Back off (doubling, capped) so a failing cloud isn't hammered."""
        self._failures += 1
        delay = min(self._base * 2 ** self._failures, max(self._base, CLOUD_MAX_BACKOFF))
        self.update_interval = timedelta(seconds=delay)
        for coord in self.locks.values():
            coord.cloud_failed()
