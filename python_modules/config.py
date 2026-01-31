"""
Configuration file - VIGIL: Visual Intent-Guided Inconsistency Locator for HarmonyOS apps
"""
import os
from pathlib import Path

# ============= Path Configuration =============
PROJECT_ROOT = Path(__file__).parent.parent
OUTPUT_DIR = PROJECT_ROOT / "output"

# Traffic directories
TRAFFIC_OUTPUT_DIR = OUTPUT_DIR / "traffic"
TRAFFIC_FILTERED_DIR = OUTPUT_DIR / "traffic_filtered"
# TRAFFIC_KEYWORDS_DIR = OUTPUT_DIR / "traffic_keywords"

# Correlation and analysis directories
CORRELATION_DIR = OUTPUT_DIR / "correlation"
PRIVACY_ANALYSIS_DIR = OUTPUT_DIR / "privacy_analysis"

# Log directory
LOG_DIR = PROJECT_ROOT / "logs"

# Config directory
CONFIG_DIR = PROJECT_ROOT / "config"

# Create all necessary directories
for directory in [
    OUTPUT_DIR, 
    TRAFFIC_OUTPUT_DIR, 
    TRAFFIC_FILTERED_DIR,
    CORRELATION_DIR, 
    PRIVACY_ANALYSIS_DIR, 
    LOG_DIR,
    CONFIG_DIR
]:
    directory.mkdir(parents=True, exist_ok=True)

# ============= Traffic Configuration =============
# System traffic blacklist file
SYSTEM_TRAFFIC_BLACKLIST = CONFIG_DIR / "system_traffic_blacklist.txt"

# Wait time for data transmission (seconds)
WAIT_FOR_DATA_TRANSMISSION = 60

# mitmproxy configuration
MITM_PROXY_PORT = 8080
MITM_PROXY_HOST = "0.0.0.0"

# ============= HarmonyOS Device Configuration =============
# HDC command (ensure HDC is in system PATH)
HDC_COMMAND = "hdc"

def get_hdc_devices():
    """Get list of connected HarmonyOS devices"""
    import subprocess
    try:
        result = subprocess.run(
            [HDC_COMMAND, "list", "targets"],
            capture_output=True,
            text=True,
            timeout=5
        )
        devices = [line.strip() for line in result.stdout.strip().split('\n') if line.strip()]
        return devices
    except Exception as e:
        print(f"[Warning] Failed to get HDC devices: {e}")
        return []

# ============= LLM Configuration =============
LLM_CONFIG_FILE = CONFIG_DIR / "llm_config.json"

DEFAULT_LLM_CONFIG = {
    "provider": "openrouter",
    "api_key": "sk-or-v1-your-api-key-here",
    "model": "anthropic/claude-3.5-sonnet",
    "vision_model": "qwen/qwen-2.5-vl-72b-instruct",
    "base_url": "https://openrouter.ai/api/v1",
    "max_tokens": 4000,
    "temperature": 0.3,
    "timeout": 60
}

if not LLM_CONFIG_FILE.exists():
    import json
    with open(LLM_CONFIG_FILE, 'w', encoding='utf-8') as f:
        json.dump(DEFAULT_LLM_CONFIG, f, indent=2, ensure_ascii=False)
    print(f"[Config] Created default LLM config: {LLM_CONFIG_FILE}")
    print("[Config] Please update the api_key in the config file!")

# ============= Privacy Data Types =============
PRIVACY_CATEGORIES = [
    "IMEI",
    "IMSI",
    "UDID",
    "DeviceID",
    "Brand/OemName",
    "Device Model",
    "Device Resolution",
    "SIM Serial",
    "SD Card Serial",
    "OperatingSystem Version",
    "CPU Model",
    "Storage Info",
    "Operator",
    "Network Type",
    "MAC Address",
    "IP Address",
    "SSID",
    "BSSID",
    "Bluetooth Info",
    "Position/Location",
    "Longitude/Latitude",
    "Misc.sensors",
    "List of all apps on the device",
    "AndroidID",
    "AdvertisingID(adid)",
    "OAID",
    "UUID",
    "Phone Number",
    "SMS",
    "Account Info",
    "Clipboard Data",

    "app usage",
    "running processes"
]

# ============= Default System Traffic Blacklist =============
DEFAULT_BLACKLIST = """# HarmonyOS System Domain Blacklist
# Huawei system services
huawei.com
hicloud.com
vmall.com
hwcloudtest.com
dbankcloud.com
dbankcloud.cn
hihonor.com
hispace.hicloud.com

# Common system services
googleapis.com
google.com
gstatic.com
googleusercontent.com

# CDN and infrastructure
cloudflare.com
akamai.com
fastly.com

# Add more system domains...
"""

if not SYSTEM_TRAFFIC_BLACKLIST.exists():
    with open(SYSTEM_TRAFFIC_BLACKLIST, 'w', encoding='utf-8') as f:
        f.write(DEFAULT_BLACKLIST)
    print(f"[Config] Created default blacklist: {SYSTEM_TRAFFIC_BLACKLIST}")

# ============= Utility Functions =============
def get_config_value(key: str, default=None):
    """Get configuration value"""
    return globals().get(key, default)

def print_config_summary():
    """Print configuration summary"""
    print("=" * 60)
    print("VIGIL - Visual Intent-Guided Inconsistency Locator for HarmonyOS apps - Config Summary")
    print("=" * 60)
    print(f"Project root: {PROJECT_ROOT}")
    print(f"Output dir: {OUTPUT_DIR}")
    print(f"Log dir: {LOG_DIR}")
    print(f"mitmproxy port: {MITM_PROXY_PORT}")
    print(f"HDC command: {HDC_COMMAND}")
    
    devices = get_hdc_devices()
    if devices:
        print(f"Connected devices: {', '.join(devices)}")
    else:
        print("Connected devices: None")
    
    print(f"Privacy types count: {len(PRIVACY_CATEGORIES)}")
    print("=" * 60)

if __name__ == "__main__":
    print_config_summary()
