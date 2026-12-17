"""Shared entity base."""

from __future__ import annotations

from homeassistant.helpers.device_registry import CONNECTION_NETWORK_MAC, DeviceInfo, format_mac
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN
from .coordinator import LockCoordinator


class TapoLockEntity(CoordinatorEntity[LockCoordinator]):
    _attr_has_entity_name = True

    def __init__(self, coordinator: LockCoordinator, key: str) -> None:
        super().__init__(coordinator)
        meta = coordinator.meta
        device_id = coordinator.client.device_id
        self._attr_unique_id = f"{device_id}_{key}"
        info = (coordinator.data or {}).get("info") or {}
        mac = meta.get("mac") or ""
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, device_id)},
            connections={(CONNECTION_NETWORK_MAC, format_mac(mac))} if mac else set(),
            manufacturer="TP-Link",
            model=meta.get("model") or info.get("model"),
            name=meta.get("name") or info.get("nickname") or "Tapo lock",
            sw_version=info.get("fw_ver"),
            hw_version=info.get("hw_ver"),
        )

    @property
    def _status(self) -> dict:
        return (self.coordinator.data or {}).get("status") or {}

    @property
    def _info(self) -> dict:
        return (self.coordinator.data or {}).get("info") or {}
