"""Battery and Wi-Fi signal sensors."""

from __future__ import annotations

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorStateClass,
)
from homeassistant.const import PERCENTAGE, SIGNAL_STRENGTH_DECIBELS_MILLIWATT, EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from . import TapoLockConfigEntry
from .entity import TapoLockEntity


async def async_setup_entry(hass: HomeAssistant, entry: TapoLockConfigEntry,
                            async_add_entities: AddEntitiesCallback) -> None:
    entities: list[SensorEntity] = []
    for c in entry.runtime_data.coordinators.values():
        entities += [BatterySensor(c), SignalSensor(c)]
    async_add_entities(entities)


class BatterySensor(TapoLockEntity, SensorEntity):
    _attr_device_class = SensorDeviceClass.BATTERY
    _attr_native_unit_of_measurement = PERCENTAGE
    _attr_state_class = SensorStateClass.MEASUREMENT

    def __init__(self, coordinator) -> None:
        super().__init__(coordinator, "battery")

    @property
    def native_value(self):
        return self._status.get("battery_percentage")

    @property
    def extra_state_attributes(self):
        low = self._status.get("at_low_battery")
        return {"low_battery": low} if low is not None else None


class SignalSensor(TapoLockEntity, SensorEntity):
    _attr_device_class = SensorDeviceClass.SIGNAL_STRENGTH
    _attr_native_unit_of_measurement = SIGNAL_STRENGTH_DECIBELS_MILLIWATT
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_entity_category = EntityCategory.DIAGNOSTIC
    _attr_translation_key = "rssi"

    def __init__(self, coordinator) -> None:
        super().__init__(coordinator, "rssi")

    @property
    def native_value(self):
        return self._info.get("rssi")
