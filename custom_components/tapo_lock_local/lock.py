"""Lock entity."""

from __future__ import annotations

from typing import Any

from homeassistant.components.lock import LockEntity
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from . import TapoLockConfigEntry
from .dlklap import (
    STATUS_JAM_LOCKING,
    STATUS_JAM_UNLOCKING,
    STATUS_LOCKED,
    STATUS_UNLOCKED,
    DLKLAPError,
)
from .entity import TapoLockEntity


async def async_setup_entry(hass: HomeAssistant, entry: TapoLockConfigEntry,
                            async_add_entities: AddEntitiesCallback) -> None:
    async_add_entities(TapoLock(c) for c in entry.runtime_data.coordinators.values())


class TapoLock(TapoLockEntity, LockEntity):
    _attr_name = None  # the device name is the entity name

    def __init__(self, coordinator) -> None:
        super().__init__(coordinator, "lock")
        self._busy: bool | None = None  # True=locking, False=unlocking

    @property
    def is_locked(self) -> bool | None:
        ls = self._status.get("lock_status")
        if ls == STATUS_LOCKED:
            return True
        if ls == STATUS_UNLOCKED:
            return False
        return None

    @property
    def is_jammed(self) -> bool:
        return self._status.get("lock_status") in (STATUS_JAM_LOCKING, STATUS_JAM_UNLOCKING)

    @property
    def is_locking(self) -> bool:
        return self._busy is True

    @property
    def is_unlocking(self) -> bool:
        return self._busy is False

    async def async_lock(self, **kwargs: Any) -> None:
        await self._command(True)

    async def async_unlock(self, **kwargs: Any) -> None:
        await self._command(False)

    async def _command(self, locked: bool) -> None:
        self._busy = locked
        self.async_write_ha_state()
        try:
            status = await self.hass.async_add_executor_job(
                self.coordinator.client.set_locked, locked)
        except DLKLAPError as exc:
            raise HomeAssistantError(
                f"{'Lock' if locked else 'Unlock'} failed: {exc}") from exc
        finally:
            self._busy = None
            self.async_write_ha_state()
        self.coordinator.apply_status(status)
        if status.get("lock_status") in (STATUS_JAM_LOCKING, STATUS_JAM_UNLOCKING):
            raise HomeAssistantError("Lock reports the bolt is jammed")
