"""
Device Info Extractor - Extract privacy-related info from HarmonyOS device via hdc shell commands

Extract static info before opening target app, for quick matching during traffic analysis.
If traffic values match these static values, can directly determine privacy type without LLM analysis.
"""
import subprocess
import re
import json
from pathlib import Path
from typing import Dict, Optional, List
from loguru import logger
from dataclasses import dataclass, asdict


@dataclass
class DeviceInfo:
    """Device info data class"""
    # Device identifiers
    udid: Optional[str] = None  # Device unique identifier
    device_id: Optional[str] = None  # Device ID
    serial_number: Optional[str] = None  # Serial number
    
    # System info
    os_version: Optional[str] = None  # OS version (e.g. "OpenHarmony 6.0")
    os_full_name: Optional[str] = None  # Full system name
    build_type: Optional[str] = None  # Build type
    sdk_api_version: Optional[str] = None  # SDK API version
    
    # Device hardware
    device_type: Optional[str] = None  # Device type (phone/tablet/etc)
    brand: Optional[str] = None  # Brand
    manufacturer: Optional[str] = None  # Manufacturer
    model: Optional[str] = None  # Model
    product_name: Optional[str] = None  # Product name
    hardware: Optional[str] = None  # Hardware info
    
    # Screen info
    screen_width: Optional[int] = None
    screen_height: Optional[int] = None
    screen_density: Optional[float] = None
    
    # Network info
    wifi_mac: Optional[str] = None  # WiFi MAC address
    bluetooth_mac: Optional[str] = None  # Bluetooth MAC address
    
    # Storage info
    storage_total: Optional[str] = None
    storage_available: Optional[str] = None
    
    def to_dict(self) -> Dict:
        """Convert to dictionary"""
        return {k: v for k, v in asdict(self).items() if v is not None}
    
    def to_match_patterns(self) -> Dict[str, Dict]:
        """
        Generate pattern dictionary for traffic matching
        
        Returns:
            {
                "value": {"privacy_type": "...", "field_name": "...", "confidence": "high"},
                ...
            }
        """
        patterns = {}
        
        # UDID / Device ID
        if self.udid:
            patterns[self.udid] = {
                "privacy_type": "UDID",
                "field_name": "udid",
                "confidence": "high"
            }
        if self.device_id:
            patterns[self.device_id] = {
                "privacy_type": "DeviceID",
                "field_name": "device_id",
                "confidence": "high"
            }
        if self.serial_number:
            patterns[self.serial_number] = {
                "privacy_type": "DeviceID",
                "field_name": "serial_number",
                "confidence": "high"
            }
        
        # OS version - match key parts
        if self.os_version:
            patterns[self.os_version] = {
                "privacy_type": "OperatingSystem Version",
                "field_name": "os_version",
                "confidence": "high"
            }
            # match version number part (e.g. "6.0")
            version_match = re.search(r'\d+\.\d+(\.\d+)?', self.os_version)
            if version_match:
                patterns[version_match.group()] = {
                    "privacy_type": "OperatingSystem Version",
                    "field_name": "os_version_number",
                    "confidence": "medium"
                }
        
        if self.os_full_name:
            patterns[self.os_full_name] = {
                "privacy_type": "OperatingSystem Version",
                "field_name": "os_full_name",
                "confidence": "high"
            }
            # Also add version without hyphen (e.g. "OpenHarmony 6.0.1.115")
            os_full_name_space = self.os_full_name.replace("-", " ")
            if os_full_name_space != self.os_full_name:
                patterns[os_full_name_space] = {
                    "privacy_type": "OperatingSystem Version",
                    "field_name": "os_full_name_space",
                    "confidence": "high"
                }
        
        # Device brand and model
        if self.brand:
            patterns[self.brand] = {
                "privacy_type": "Brand/OemName",
                "field_name": "brand",
                "confidence": "high"
            }
        if self.manufacturer:
            patterns[self.manufacturer] = {
                "privacy_type": "Brand/OemName",
                "field_name": "manufacturer",
                "confidence": "high"
            }
        if self.model:
            patterns[self.model] = {
                "privacy_type": "Device Model",
                "field_name": "model",
                "confidence": "high"
            }
        if self.product_name:
            patterns[self.product_name] = {
                "privacy_type": "Device Model",
                "field_name": "product_name",
                "confidence": "medium"
            }
        
        # Screen resolution
        if self.screen_width and self.screen_height:
            resolution = f"{self.screen_width}x{self.screen_height}"
            patterns[resolution] = {
                "privacy_type": "Device Resolution",
                "field_name": "screen_resolution",
                "confidence": "high"
            }
            # Also match reverse format
            resolution_alt = f"{self.screen_height}x{self.screen_width}"
            patterns[resolution_alt] = {
                "privacy_type": "Device Resolution",
                "field_name": "screen_resolution",
                "confidence": "high"
            }
        
        # MAC address
        if self.wifi_mac:
            patterns[self.wifi_mac] = {
                "privacy_type": "MAC Address",
                "field_name": "wifi_mac",
                "confidence": "high"
            }
            # Also match format without colons
            mac_no_colon = self.wifi_mac.replace(":", "").replace("-", "")
            if mac_no_colon != self.wifi_mac:
                patterns[mac_no_colon] = {
                    "privacy_type": "MAC Address",
                    "field_name": "wifi_mac_no_separator",
                    "confidence": "high"
                }
        
        if self.bluetooth_mac:
            patterns[self.bluetooth_mac] = {
                "privacy_type": "Bluetooth Info",
                "field_name": "bluetooth_mac",
                "confidence": "high"
            }
        
        return patterns


class DeviceInfoExtractor:
    """Device Info Extractor"""
    
    def __init__(self, connect_key: Optional[str] = None):
        """
        Initialize extractor
        
        Args:
            connect_key: Device connection identifier (IP:port or USB serial)
        """
        self.connect_key = connect_key
        self.device_info: Optional[DeviceInfo] = None
        self.match_patterns: Dict[str, Dict] = {}
        
    def _run_hdc_command(self, *args: str) -> str:
        """
                Execute hdc command
        
        Args:
            args: hdc command arguments
            
        Returns:
            Command output
        """
        cmd = ["hdc"]
        if self.connect_key:
            cmd.extend(["-t", self.connect_key])
        cmd.extend(args)
        
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=30,
                encoding='utf-8',
                errors='replace'
            )
            return result.stdout.strip()
        except subprocess.TimeoutExpired:
            logger.warning(f"hdc command timeout: {' '.join(cmd)}")
            return ""
        except Exception as e:
            logger.warning(f"hdc command failed: {e}")
            return ""
    
    def _run_shell_command(self, *args: str) -> str:
        """Execute hdc shell command"""
        return self._run_hdc_command("shell", *args)
    
    def _get_param(self, param_name: str) -> Optional[str]:
        """
        Get system parameter
        
        Args:
            param_name: Parameter name (e.g. "const.product.model")
            
        Returns:
            Parameter value
        """
        output = self._run_shell_command("param", "get", param_name)
        if output and not output.startswith("Get"):
            return output.strip()
        return None
    
    def extract(self) -> DeviceInfo:
        """
        Extract device information
        
        Returns:
            DeviceInfo object   
        """
        logger.info("[Device] Extracting device information...")
        
        info = DeviceInfo()
        
        # === Device identifier ===
        # UDID
        udid_output = self._run_shell_command("bm", "get", "-u")
        if udid_output:
            lines = udid_output.strip().split('\n')
            if len(lines) > 1:
                info.udid = lines[1].strip()
                logger.debug(f"  UDID: {info.udid}")
        
        # Device serial number
        info.serial_number = self._get_param("const.product.serialnumber")
        if info.serial_number:
            logger.debug(f"  Serial: {info.serial_number}")
        
        # === System information ===
        # OS full name (priority, more reliable)
        info.os_full_name = self._get_param("const.ohos.fullname")
        if info.os_full_name:
            logger.debug(f"  OS Full Name: {info.os_full_name}")
            # Extract version from fullname, e.g. "OpenHarmony-6.0.1.115" -> "OpenHarmony 6.0"
            version_match = re.search(r'(\d+\.\d+)', info.os_full_name)
            if version_match:
                info.os_version = f"OpenHarmony {version_match.group(1)}"
                logger.debug(f"  OS Version (from fullname): {info.os_version}")
        
        if not info.os_version:
            os_version = self._get_param("const.ohos.version.major")
            os_version_minor = self._get_param("const.ohos.version.minor")
            if os_version:
                if os_version_minor:
                    info.os_version = f"OpenHarmony {os_version}.{os_version_minor}"
                else:
                    info.os_version = f"OpenHarmony {os_version}"
                logger.debug(f"  OS Version: {info.os_version}")
        
        # SDK API version
        info.sdk_api_version = self._get_param("const.ohos.apiversion")
        
        # Build type
        info.build_type = self._get_param("const.product.build.type")
        
        # === Device hardware ===
        # Device type
        info.device_type = self._get_param("const.product.devicetype")
        if info.device_type:
            logger.debug(f"  Device Type: {info.device_type}")
        
        # Brand
        info.brand = self._get_param("const.product.brand")
        if info.brand:
            logger.debug(f"  Brand: {info.brand}")
        
        # Manufacturer
        info.manufacturer = self._get_param("const.product.manufacturer")
        if info.manufacturer:
            logger.debug(f"  Manufacturer: {info.manufacturer}")
        
        # Model
        info.model = self._get_param("const.product.model")
        if info.model:
            logger.debug(f"  Model: {info.model}")
        
        # Product name
        info.product_name = self._get_param("const.product.name")
        
        # Hardware version
        info.hardware = self._get_param("const.product.hardwareversion")
        
        # === Screen information ===
        screen_output = self._run_shell_command("hidumper", "-s", "DisplayManagerService", "-a", "-screen")
        if screen_output:
            width_match = re.search(r'width:\s*(\d+)', screen_output)
            height_match = re.search(r'height:\s*(\d+)', screen_output)
            if width_match:
                info.screen_width = int(width_match.group(1))
            if height_match:
                info.screen_height = int(height_match.group(1))
            
            density_match = re.search(r'density:\s*([\d.]+)', screen_output)
            if density_match:
                info.screen_density = float(density_match.group(1))
            
            if info.screen_width and info.screen_height:
                logger.debug(f"  Screen: {info.screen_width}x{info.screen_height}")
        
        # === Network information ===
        wifi_mac = self._get_param("const.wifi.macaddress")
        if not wifi_mac:
            ifconfig_output = self._run_shell_command("ifconfig", "wlan0")
            if ifconfig_output:
                mac_match = re.search(r'HWaddr\s+([0-9A-Fa-f:]{17})', ifconfig_output)
                if mac_match:
                    wifi_mac = mac_match.group(1)
        if wifi_mac:
            info.wifi_mac = wifi_mac.upper()
            logger.debug(f"  WiFi MAC: {info.wifi_mac}")
        
        # Bluetooth MAC
        bt_mac = self._get_param("const.bluetooth.macaddress")
        if bt_mac:
            info.bluetooth_mac = bt_mac.upper()
            logger.debug(f"  Bluetooth MAC: {info.bluetooth_mac}")
        
        self.device_info = info
        self.match_patterns = info.to_match_patterns()
        
        logger.info(f"[OK] Device info extracted: {len(self.match_patterns)} matchable patterns")
        
        return info
    
    def save_to_file(self, output_path: Path) -> None:
        """
                Save device info to file
        
        Args:
            output_path: Output file path
        """
        if not self.device_info:
            logger.warning("No device info to save. Call extract() first.")
            return
        
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        data = {
            "device_info": self.device_info.to_dict(),
            "match_patterns": self.match_patterns
        }
        
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        
        logger.info(f"[File] Device info saved to: {output_path}")
    
    def load_from_file(self, input_path: Path) -> bool:
        """
                Load device info from file
        
        Args:
            input_path: Input file path
            
        Returns:
            Whether loading succeeded
        """
        if not input_path.exists():
            return False
        
        try:
            with open(input_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            self.match_patterns = data.get('match_patterns', {})
            logger.info(f"[File] Loaded {len(self.match_patterns)} match patterns from: {input_path}")
            return True
            
        except Exception as e:
            logger.warning(f"Failed to load device info: {e}")
            return False
    
    def match_value(self, value: str) -> Optional[Dict]:
        """
                Try to match a value with device info
        
        Args:
            value: Value to match
            
        Returns:
            Match result (containing privacy_type, etc.) or None
        """
        if not value or not self.match_patterns:
            return None
        
        # Exact match
        if value in self.match_patterns:
            return self.match_patterns[value]
        
        # Case-insensitive match
        value_lower = value.lower()
        for pattern, info in self.match_patterns.items():
            if pattern.lower() == value_lower:
                return info
        
        return None
    
    def match_in_text(self, text: str) -> List[Dict]:
        """
        Search for all matching device info in text
        
        Args:
            text: Text to search
            
        Returns:
            List of match results
        """
        matches = []
        
        if not text or not self.match_patterns:
            return matches
        
        for pattern, info in self.match_patterns.items():
            # Skip patterns that are too short (avoid false matches)
            if len(pattern) < 4:
                continue
            
            if pattern in text or pattern.lower() in text.lower():
                matches.append({
                    "matched_value": pattern,
                    **info
                })
        
        return matches


# Convenience function
def extract_device_info(connect_key: Optional[str] = None) -> DeviceInfo:
    """
        Convenience function: Extract device info
    
    Args:
        connect_key: Device connection identifier
        
    Returns:
        DeviceInfo object
    """
    extractor = DeviceInfoExtractor(connect_key)
    return extractor.extract()


if __name__ == "__main__":
    # Test
    import sys
    
    connect_key = sys.argv[1] if len(sys.argv) > 1 else None
    
    extractor = DeviceInfoExtractor(connect_key)
    info = extractor.extract()
    
    print("\n=== Device Info ===")
    print(json.dumps(info.to_dict(), indent=2, ensure_ascii=False))
    
    print("\n=== Match Patterns ===")
    print(json.dumps(extractor.match_patterns, indent=2, ensure_ascii=False))
