"""Constants for Tapo Lock (Local)."""

DOMAIN = "tapo_lock_local"

CONF_LOCKS = "locks"          # data: {device_id: {"name", "model", "mac"}}
CONF_HOSTS = "hosts"          # options: {device_id: "192.168.x.x"}
CONF_SCAN_INTERVAL = "scan_interval"

DEFAULT_SCAN_INTERVAL = 120   # seconds; each poll wakes the lock's radio
MIN_SCAN_INTERVAL = 30
MAX_SCAN_INTERVAL = 3600
INFO_REFRESH_SECONDS = 1800   # how often to re-read device info (RSSI, firmware)

CA_FILENAME = "tplink_ca.pem"
