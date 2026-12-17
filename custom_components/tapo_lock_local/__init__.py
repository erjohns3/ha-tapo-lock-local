"""Tapo Lock (Local): TP-Link Tapo Wi-Fi locks over the local DLKLAP protocol."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_EMAIL, CONF_PASSWORD, Platform
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed, ConfigEntryNotReady
from homeassistant.helpers import device_registry as dr

from .const import (
    CA_FILENAME,
    CONF_CLOUD_POLLING,
    CONF_CLOUD_SCAN_INTERVAL,
    CONF_HOSTS,
    CONF_LOCAL_POLLING,
    CONF_LOCKS,
    CONF_SCAN_INTERVAL,
    DEFAULT_CLOUD_POLLING,
    DEFAULT_CLOUD_SCAN_INTERVAL,
    DEFAULT_LOCAL_POLLING,
    DEFAULT_SCAN_INTERVAL,
    DOMAIN,
)
from .coordinator import CloudCoordinator, LockCoordinator
from .dlklap import AuthError, DLKLAPError, LockClient, TapoCloud

PLATFORMS = [Platform.LOCK, Platform.SENSOR]


@dataclass
class TapoLockData:
    cloud: TapoCloud
    coordinators: dict[str, LockCoordinator]
    cloud_coordinator: CloudCoordinator | None = None


type TapoLockConfigEntry = ConfigEntry[TapoLockData]


async def async_setup_entry(hass: HomeAssistant, entry: TapoLockConfigEntry) -> bool:
    ca_file = str(Path(__file__).parent / CA_FILENAME)
    cloud = TapoCloud(entry.data[CONF_EMAIL], entry.data[CONF_PASSWORD], ca_file)
    try:
        await hass.async_add_executor_job(cloud.login)
    except AuthError as exc:
        raise ConfigEntryAuthFailed(str(exc)) from exc
    except DLKLAPError as exc:
        raise ConfigEntryNotReady(str(exc)) from exc

    hosts: dict[str, str] = entry.options.get(CONF_HOSTS, {})
    opts = entry.options
    local_on = bool(opts.get(CONF_LOCAL_POLLING, DEFAULT_LOCAL_POLLING))
    cloud_on = bool(opts.get(CONF_CLOUD_POLLING, DEFAULT_CLOUD_POLLING))
    interval = int(opts.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL)) if local_on else None
    coordinators: dict[str, LockCoordinator] = {}
    for device_id, meta in entry.data[CONF_LOCKS].items():
        host = hosts.get(device_id)
        if not host:
            continue
        client = LockClient(cloud, host, device_id, region=meta.get("region"))
        coordinators[device_id] = LockCoordinator(hass, entry, client, meta, interval)

    cloud_coord = None
    if cloud_on and coordinators:
        cloud_coord = CloudCoordinator(
            hass, entry, cloud, coordinators,
            int(opts.get(CONF_CLOUD_SCAN_INTERVAL, DEFAULT_CLOUD_SCAN_INTERVAL)))
        await cloud_coord.async_refresh()
        # No entity listens to this coordinator directly (it feeds the lock
        # coordinators), and a coordinator only keeps polling while it has a
        # listener.
        entry.async_on_unload(cloud_coord.async_add_listener(lambda: None))

    # A sleepy lock shouldn't block setup; its entities start unavailable and
    # recover on the next poll. With local polling off, no local read is made.
    if local_on:
        for coord in coordinators.values():
            await coord.async_refresh()

    entry.runtime_data = TapoLockData(cloud, coordinators, cloud_coord)
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    entry.async_on_unload(entry.add_update_listener(_async_reload))
    return True


async def _async_reload(hass: HomeAssistant, entry: TapoLockConfigEntry) -> None:
    await hass.config_entries.async_reload(entry.entry_id)


async def async_unload_entry(hass: HomeAssistant, entry: TapoLockConfigEntry) -> bool:
    return await hass.config_entries.async_unload_platforms(entry, PLATFORMS)


async def async_remove_config_entry_device(
    hass: HomeAssistant, entry: TapoLockConfigEntry, device: dr.DeviceEntry
) -> bool:
    """Allow deleting a lock's device once it is no longer configured."""
    active = entry.runtime_data.coordinators
    return not any(ident[0] == DOMAIN and ident[1] in active for ident in device.identifiers)
