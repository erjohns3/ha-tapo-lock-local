"""Constants for Tapo Lock (Local)."""

DOMAIN = "tapo_lock_local"

CONF_LOCKS = "locks"          # data: {device_id: {"name", "model", "mac"}}
CONF_HOSTS = "hosts"          # options: {device_id: "192.168.x.x"}
CONF_LOCAL_POLLING = "local_polling"
CONF_SCAN_INTERVAL = "scan_interval"          # local poll interval
CONF_CLOUD_POLLING = "cloud_polling"
CONF_CLOUD_SCAN_INTERVAL = "cloud_scan_interval"

DEFAULT_SCAN_INTERVAL = 120   # seconds; each poll wakes the lock's radio
MIN_SCAN_INTERVAL = 30
MAX_SCAN_INTERVAL = 3600

# Cloud polling reads the state each lock reports to TP-Link's cloud. It doesn't
# wake the lock, so it can run often. Off by default (local-only).
DEFAULT_LOCAL_POLLING = True
DEFAULT_CLOUD_POLLING = False
DEFAULT_CLOUD_SCAN_INTERVAL = 10
MIN_CLOUD_SCAN_INTERVAL = 5
MAX_CLOUD_SCAN_INTERVAL = 3600
CLOUD_MAX_BACKOFF = 600       # seconds; ceiling when cloud reads keep failing
INFO_REFRESH_SECONDS = 1800   # how often to re-read device info (RSSI, firmware)

CA_FILENAME = "tplink_ca.pem"
