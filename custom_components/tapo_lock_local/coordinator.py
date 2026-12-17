"""Per-lock polling coordinator."""

from __future__ import annotations

from datetime import timedelta
import logging
import time
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .const import DOMAIN, INFO_REFRESH_SECONDS
from .dlklap import AuthError, DLKLAPError, LockClient

_LOGGER = logging.getLogger(__name__)


class LockCoordinator(DataUpdateCoordinator[dict[str, Any]]):
    """Polls one lock. data = {"status": {...}, "info": {...}}."""

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry, client: LockClient,
                 meta: dict[str, str], scan_interval: int) -> None:
        super().__init__(
            hass, _LOGGER, config_entry=entry,
            name=f"{DOMAIN} {meta.get('name', client.device_id)}",
            update_interval=timedelta(seconds=scan_interval),
        )
        self.client = client
        self.meta = meta
        self._info: dict[str, Any] = {}
        self._info_at = 0.0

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
            raise UpdateFailed(str(exc)) from exc
        return {"status": status, "info": self._info}

    def apply_status(self, status: dict[str, Any]) -> None:
        """Push a status we already read (after a command) without polling."""
        self.async_set_updated_data({"status": status, "info": self._info})
