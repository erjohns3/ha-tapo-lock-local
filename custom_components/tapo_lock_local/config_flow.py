"""Config flow: TP-Link login -> pick IP for each lock."""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Any

import voluptuous as vol

from homeassistant.config_entries import ConfigEntry, ConfigFlow, ConfigFlowResult, OptionsFlow
from homeassistant.const import CONF_EMAIL, CONF_PASSWORD
from homeassistant.core import callback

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
    MAX_CLOUD_SCAN_INTERVAL,
    MAX_SCAN_INTERVAL,
    MIN_CLOUD_SCAN_INTERVAL,
    MIN_SCAN_INTERVAL,
)

POLLING_KEYS = (CONF_LOCAL_POLLING, CONF_SCAN_INTERVAL, CONF_CLOUD_POLLING, CONF_CLOUD_SCAN_INTERVAL)
from .dlklap import AuthError, DLKLAPError, TapoCloud

CA_FILE = str(Path(__file__).parent / CA_FILENAME)


def _label(meta: dict[str, str]) -> str:
    mac = meta.get("mac", "").replace(":", "").replace("-", "")
    return f"{meta.get('name', 'Lock')} ({mac[-4:]})" if mac else meta.get("name", "Lock")


def _hosts_schema(locks: dict[str, dict[str, str]], current: dict[str, str]) -> vol.Schema:
    return vol.Schema({
        vol.Optional(_label(meta), default=current.get(device_id, "")): str
        for device_id, meta in locks.items()
    })


def _parse_hosts(locks: dict[str, dict[str, str]], user_input: dict[str, Any]
                 ) -> tuple[dict[str, str], str | None]:
    hosts: dict[str, str] = {}
    for device_id, meta in locks.items():
        value = str(user_input.get(_label(meta), "")).strip()
        if not value:
            continue
        try:
            ipaddress.ip_address(value)
        except ValueError:
            return {}, "invalid_host"
        hosts[device_id] = value
    if not hosts:
        return {}, "no_hosts"
    return hosts, None


async def _login_and_list(hass, email: str, password: str) -> list[dict[str, str]]:
    cloud = TapoCloud(email, password, CA_FILE)
    return await hass.async_add_executor_job(cloud.list_locks)


class TapoLockConfigFlow(ConfigFlow, domain=DOMAIN):
    VERSION = 1

    def __init__(self) -> None:
        self._email = ""
        self._password = ""
        self._locks: dict[str, dict[str, str]] = {}

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            email = user_input[CONF_EMAIL].strip()
            await self.async_set_unique_id(email.lower())
            self._abort_if_unique_id_configured()
            try:
                locks = await _login_and_list(self.hass, email, user_input[CONF_PASSWORD])
            except AuthError:
                errors["base"] = "invalid_auth"
            except (DLKLAPError, OSError):
                errors["base"] = "cannot_connect"
            else:
                if not locks:
                    return self.async_abort(reason="no_locks")
                self._email, self._password = email, user_input[CONF_PASSWORD]
                self._locks = {lk["device_id"]: {"name": lk["name"], "model": lk["model"],
                                                 "mac": lk["mac"], "region": lk["region"]}
                               for lk in locks}
                return await self.async_step_hosts()
        return self.async_show_form(
            step_id="user",
            data_schema=vol.Schema({vol.Required(CONF_EMAIL): str,
                                    vol.Required(CONF_PASSWORD): str}),
            errors=errors,
        )

    async def async_step_hosts(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            hosts, error = _parse_hosts(self._locks, user_input)
            if error:
                errors["base"] = error
            else:
                return self.async_create_entry(
                    title=self._email,
                    data={CONF_EMAIL: self._email, CONF_PASSWORD: self._password,
                          CONF_LOCKS: self._locks},
                    options={CONF_HOSTS: hosts, CONF_SCAN_INTERVAL: DEFAULT_SCAN_INTERVAL},
                )
        return self.async_show_form(step_id="hosts",
                                    data_schema=_hosts_schema(self._locks, {}),
                                    errors=errors)

    async def async_step_reauth(self, entry_data: dict[str, Any]) -> ConfigFlowResult:
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(self, user_input: dict[str, Any] | None = None
                                        ) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        entry = self._get_reauth_entry()
        if user_input is not None:
            try:
                await _login_and_list(self.hass, entry.data[CONF_EMAIL],
                                      user_input[CONF_PASSWORD])
            except AuthError:
                errors["base"] = "invalid_auth"
            except (DLKLAPError, OSError):
                errors["base"] = "cannot_connect"
            else:
                return self.async_update_reload_and_abort(
                    entry, data={**entry.data, CONF_PASSWORD: user_input[CONF_PASSWORD]})
        return self.async_show_form(
            step_id="reauth_confirm",
            data_schema=vol.Schema({vol.Required(CONF_PASSWORD): str}),
            description_placeholders={"email": entry.data[CONF_EMAIL]},
            errors=errors,
        )

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> OptionsFlow:
        return TapoLockOptionsFlow()


class TapoLockOptionsFlow(OptionsFlow):
    def __init__(self) -> None:
        self._locks: dict[str, dict[str, str]] | None = None

    async def _current_locks(self) -> dict[str, dict[str, str]]:
        """Saved locks plus any added to the TP-Link account since setup."""
        if self._locks is not None:
            return self._locks
        locks = dict(self.config_entry.data[CONF_LOCKS])
        runtime = getattr(self.config_entry, "runtime_data", None)
        if runtime is not None:
            try:
                found = await self.hass.async_add_executor_job(runtime.cloud.list_locks)
            except (DLKLAPError, OSError):
                found = []  # offline: just show the saved locks
            for lk in found:
                locks.setdefault(lk["device_id"], {
                    "name": lk["name"], "model": lk["model"],
                    "mac": lk["mac"], "region": lk["region"]})
        self._locks = locks
        return locks

    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        locks = await self._current_locks()
        errors: dict[str, str] = {}
        if user_input is not None:
            polling = {k: user_input.pop(k) for k in POLLING_KEYS}
            hosts, error = _parse_hosts(locks, user_input)
            if error:
                errors["base"] = error
            else:
                options = {CONF_HOSTS: hosts, **polling}
                if locks != self.config_entry.data[CONF_LOCKS]:
                    # Save new locks and their IPs in ONE update, so the single
                    # reload this triggers sees both (two updates would reload
                    # once with the new lock list but the old IPs).
                    self.hass.config_entries.async_update_entry(
                        self.config_entry,
                        data={**self.config_entry.data, CONF_LOCKS: locks},
                        options=options)
                return self.async_create_entry(data=options)
        current = self.config_entry.options
        schema = vol.Schema({
            vol.Required(CONF_LOCAL_POLLING,
                         default=current.get(CONF_LOCAL_POLLING, DEFAULT_LOCAL_POLLING)): bool,
            vol.Required(CONF_SCAN_INTERVAL,
                         default=current.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL)):
                vol.All(vol.Coerce(int), vol.Range(min=MIN_SCAN_INTERVAL, max=MAX_SCAN_INTERVAL)),
            vol.Required(CONF_CLOUD_POLLING,
                         default=current.get(CONF_CLOUD_POLLING, DEFAULT_CLOUD_POLLING)): bool,
            vol.Required(CONF_CLOUD_SCAN_INTERVAL,
                         default=current.get(CONF_CLOUD_SCAN_INTERVAL, DEFAULT_CLOUD_SCAN_INTERVAL)):
                vol.All(vol.Coerce(int),
                        vol.Range(min=MIN_CLOUD_SCAN_INTERVAL, max=MAX_CLOUD_SCAN_INTERVAL)),
        }).extend(_hosts_schema(locks, current.get(CONF_HOSTS, {})).schema)
        return self.async_show_form(step_id="init", data_schema=schema, errors=errors)
