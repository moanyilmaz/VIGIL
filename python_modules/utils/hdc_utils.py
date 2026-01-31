"""
Utility functions for HarmonyOS device operations
"""
import subprocess
import sys
from pathlib import Path
from typing import List, Optional

sys.path.insert(0, str(Path(__file__).parent.parent))

from config import HDC_COMMAND


def get_local_ip() -> Optional[str]:
    """
    Get local IP address for proxy settings
    
    Returns:
        IP address string, or None
    """
    import socket
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return None


def check_hdc_available() -> bool:
    """
    Check if HDC is available
    
    Returns:
        True if HDC is available
    """
    try:
        result = subprocess.run(
            [HDC_COMMAND, "-v"],
            capture_output=True,
            timeout=5
        )
        return result.returncode == 0
    except:
        return False


def get_connected_devices() -> List[str]:
    """
    Get list of connected HarmonyOS devices
    
    Returns:
        List of device IDs
    """
    try:
        result = subprocess.run(
            [HDC_COMMAND, "list", "targets"],
            capture_output=True,
            text=True,
            timeout=5
        )
        devices = [line.strip() for line in result.stdout.strip().split('\n') if line.strip()]
        return devices
    except:
        return []


def check_mitmproxy_available() -> bool:
    """
    Check if mitmproxy is installed
    
    Returns:
        True if mitmproxy is available
    """
    try:
        result = subprocess.run(
            ["mitmdump", "--version"],
            capture_output=True,
            timeout=5
        )
        return result.returncode == 0
    except:
        return False


def get_installed_packages(device_id: str = None) -> List[str]:
    """
    Get list of installed packages on device
    
    Args:
        device_id: Device ID (optional)
        
    Returns:
        List of package names
    """
    try:
        cmd = [HDC_COMMAND]
        if device_id:
            cmd.extend(["-t", device_id])
        cmd.extend(["shell", "bm", "dump", "-a"])
        
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=10
        )
        
        packages = []
        for line in result.stdout.split('\n'):
            line = line.strip()
            if line and not line.startswith('['):
                packages.append(line)
                
        return packages
        
    except Exception as e:
        print(f"Failed to get package list: {e}")
        return []


def check_app_installed(package_name: str, device_id: str = None) -> bool:
    """
    Check if an app is installed
    
    Args:
        package_name: App package name
        device_id: Device ID (optional)
        
    Returns:
        True if app is installed
    """
    packages = get_installed_packages(device_id)
    return package_name in packages


def print_system_check():
    """
    Print system environment check results
    """
    print("=" * 60)
    print("System Environment Check")
    print("=" * 60)
    
    hdc_ok = check_hdc_available()
    print(f"HDC Available: {'[OK]' if hdc_ok else '[ERROR]'}")
    
    if hdc_ok:
        devices = get_connected_devices()
        print(f"Connected devices: {len(devices)}")
        for device in devices:
            print(f"  - {device}")
    
    mitm_ok = check_mitmproxy_available()
    print(f"mitmproxy Available: {'[OK]' if mitm_ok else '[ERROR]'}")
    
    local_ip = get_local_ip()
    print(f"Local IP: {local_ip or 'Not detected'}")
    
    print("=" * 60)
    
    if not hdc_ok:
        print("[WARN] HDC not available, ensure HDC is in system PATH")
    if not mitm_ok:
        print("[WARN] mitmproxy not available, run: pip install mitmproxy")
    if not devices:
        print("[WARN] No device detected, please connect a HarmonyOS device")
    if not local_ip:
        print("[WARN] Cannot get local IP, please specify manually")
        
    return hdc_ok and mitm_ok and len(devices) > 0 and local_ip is not None


if __name__ == "__main__":
    print_system_check()
