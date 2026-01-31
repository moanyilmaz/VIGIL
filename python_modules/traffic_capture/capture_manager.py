"""
Traffic Capture Manager - Coordinates mitmproxy and application running
"""
import os
import sys
import time
import subprocess
import json
from pathlib import Path
from typing import Optional
from loguru import logger

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from config import (
    TRAFFIC_OUTPUT_DIR,
    WAIT_FOR_DATA_TRANSMISSION,
    MITM_PROXY_PORT,
    HDC_COMMAND
)


class TrafficCaptureManager:
    """
    Traffic Capture Manager
    
    Features:
    1. Start and stop mitmproxy
    2. Manage application lifecycle
    3. Coordinate traffic capture process
    """
    
    def __init__(self, package_name: str, app_name: str = None):
        """
        Initialize traffic capture manager
        
        Args:
            package_name: App package name
            app_name: App name (optional, for file naming)
        """
        self.package_name = package_name
        self.app_name = app_name or package_name.split('.')[-1]
        self.mitm_process: Optional[subprocess.Popen] = None
        self.device_id: Optional[str] = None
        self.output_dir = TRAFFIC_OUTPUT_DIR
        
    def check_device(self) -> bool:
        """
        Check HarmonyOS device connection
        
        Returns:
            True if device is connected
        """
        try:
            result = subprocess.run(
                [HDC_COMMAND, "list", "targets"],
                capture_output=True,
                text=True,
                timeout=5
            )
            
            devices = [line.strip() for line in result.stdout.strip().split('\n') if line.strip()]
            
            if not devices:
                logger.error("No HarmonyOS device detected, please connect device and try again")
                return False
                
            self.device_id = devices[0]
            logger.info(f"Device detected: {self.device_id}")
            return True
            
        except Exception as e:
            logger.error(f"Check device failed: {e}")
            return False
            
    def setup_proxy(self, computer_ip: str) -> bool:
        """
        Set device proxy via HDC
        
        Args:
            computer_ip: Computer IP address
            
        Returns:
            True if setup successful
        """
        try:
            proxy_config = f"{computer_ip}:{MITM_PROXY_PORT}"
            
            logger.info(f"Setting proxy: {proxy_config}")
            
            result = subprocess.run(
                [HDC_COMMAND, "shell", "settings", "put", "global", "http_proxy", proxy_config],
                capture_output=True,
                text=True,
                timeout=10
            )
            
            if result.returncode == 0:
                logger.info("Proxy setup successful")
                
                # Verify proxy setup
                verify_result = subprocess.run(
                    [HDC_COMMAND, "shell", "settings", "get", "global", "http_proxy"],
                    capture_output=True,
                    text=True,
                    timeout=5
                )
                
                logger.info(f"Current proxy: {verify_result.stdout.strip()}")
                return True
            else:
                logger.error(f"Proxy setup failed: {result.stderr}")
                return False
                
        except Exception as e:
            logger.error(f"Proxy setup exception: {e}")
            return False
            
    def clear_proxy(self) -> bool:
        """
        Clear device proxy settings
        
        Returns:
            True if clear successful
        """
        try:
            logger.info("Clearing proxy settings")
            
            result = subprocess.run(
                [HDC_COMMAND, "shell", "settings", "put", "global", "http_proxy", ":0"],
                capture_output=True,
                text=True,
                timeout=10
            )
            
            if result.returncode == 0:
                logger.info("Proxy cleared")
                return True
            else:
                logger.error(f"Clear proxy failed: {result.stderr}")
                return False
                
        except Exception as e:
            logger.error(f"Clear proxy exception: {e}")
            return False
            
    def start_mitmproxy(self) -> bool:
        """
        Start mitmproxy process
        
        Returns:
            True if start successful
        """
        try:
            # httpdump.py path
            addon_script = Path(__file__).parent / "httpdump.py"
            
            if not addon_script.exists():
                logger.error(f"mitmproxy addon not found: {addon_script}")
                return False
                
            logger.info("Starting mitmproxy...")
            
            # Build mitmdump command
            cmd = [
                "mitmdump",
                "-s", str(addon_script),
                "--set", f"pkg_name={self.package_name}",
                "--set", f"app_name={self.app_name}",
                "--listen-host", "0.0.0.0",  # Listen on all network interfaces
                "--listen-port", str(MITM_PROXY_PORT),
                "--ssl-insecure"  # Allow insecure SSL connections
            ]
            
            logger.info(f"Command: {' '.join(cmd)}")
            
            # Create log file for mitmdump output
            mitm_log_file = self.output_dir / f"{self.package_name}-{self.app_name}-mitmdump.log"
            
            # Start process - redirect output to file to avoid pipe blocking
            with open(mitm_log_file, "w", encoding="utf-8") as log_file:
                self.mitm_process = subprocess.Popen(
                    cmd,
                    stdout=log_file,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8"
                )
            
            # Wait for startup
            time.sleep(2)
            
            # Check if process is running normally
            if self.mitm_process.poll() is not None:
                logger.error("mitmproxy start failed")
                try:
                    with open(mitm_log_file, "r", encoding="utf-8") as f:
                        output = f.read()
                    logger.error(f"Output info: {output}")
                except:
                    pass
                return False
                
            logger.info(f"mitmproxy started (PID: {self.mitm_process.pid})")
            logger.info(f"Log file: {mitm_log_file}")
            return True
            
        except Exception as e:
            logger.error(f"Start mitmproxy failed: {e}")
            return False
            
    def stop_mitmproxy(self):
        """
        Stop mitmproxy process
        """
        if self.mitm_process:
            logger.info("Stopping mitmproxy...")
            
            try:
                self.mitm_process.terminate()
                self.mitm_process.wait(timeout=5)
                logger.info("mitmproxy stopped")
            except subprocess.TimeoutExpired:
                logger.warning("mitmproxy did not respond, forcing termination")
                self.mitm_process.kill()
                self.mitm_process.wait()
            except Exception as e:
                logger.error(f"Failed to stop mitmproxy: {e}")
                
            self.mitm_process = None
            
            # Format JSON file (fix trailing comma issue)
            self._fix_json_format()
            
    def _fix_json_format(self):
        """
        Fix JSON format issues caused by mitmproxy appending data
        """
        traffic_file = TRAFFIC_OUTPUT_DIR / f"{self.package_name}-{self.app_name}-simple.json"
        
        if not traffic_file.exists():
            return
            
        try:
            # Read file content
            with open(traffic_file, "r", encoding="utf-8") as f:
                content = f.read()
            
            # Remove trailing comma and whitespace
            content = content.rstrip(',\n ')
            
            # Parse as an array
            import json
            traffic_list = json.loads(f"[{content}]")
            
            # Reorganize into standard format
            result = {
                "package_name": self.package_name,
                "app_name": self.app_name,
                "total_requests": len(traffic_list),
                "traffic": traffic_list
            }
            
            # Write back to file
            with open(traffic_file, "w", encoding="utf-8") as f:
                json.dump(result, f, indent=4, ensure_ascii=False)
                
            logger.info(f"Traffic file formatted: {traffic_file}")
            
        except Exception as e:
            logger.error(f"Failed to format traffic file: {e}")
            
    def launch_app(self) -> bool:
        """
        Launch HarmonyOS application
        
        Returns:
            True if launch successful
        """
        try:
            logger.info(f"Launching app: {self.package_name}")
            
            # Use hdc shell aa start command to launch the app
            result = subprocess.run(
                [HDC_COMMAND, "shell", "aa", "start", "-a", self.package_name],
                capture_output=True,
                text=True,
                timeout=10
            )
            
            if result.returncode == 0:
                logger.info("App launched successfully")
                return True
            else:
                logger.warning(f"App launch command returned non-zero: {result.stderr}")
                # In some cases, it can still launch successfully even if non-zero, so still return True
                return True
                
        except Exception as e:
            logger.error(f"Failed to launch app: {e}")
            return False
            
    def stop_app(self) -> bool:
        """
        Stop HarmonyOS application
        
        Returns:
            True if stop successful
        """
        try:
            logger.info(f"Stopping app: {self.package_name}")
            
            result = subprocess.run(
                [HDC_COMMAND, "shell", "aa", "force-stop", self.package_name],
                capture_output=True,
                text=True,
                timeout=10
            )
            
            if result.returncode == 0:
                logger.info("App stopped")
                return True
            else:
                logger.warning(f"Failed to stop app: {result.stderr}")
                return False
                
        except Exception as e:
            logger.error(f"Stop app exception: {e}")
            return False
            
    def capture_traffic(
        self,
        computer_ip: str,
        wait_time: int = WAIT_FOR_DATA_TRANSMISSION,
        auto_launch: bool = True
    ) -> bool:
        """
        Execute the complete traffic capture process
        
        Args:
            computer_ip: Computer IP address
            wait_time: Time to wait for traffic transmission (seconds)
            auto_launch: Whether to automatically launch the app
            
        Returns:
            True if capture successful
        """
        logger.info("=" * 60)
        logger.info("Starting traffic capture")
        logger.info("=" * 60)
        logger.info(f"App package name: {self.package_name}")
        logger.info(f"App name: {self.app_name}")
        logger.info(f"Computer IP: {computer_ip}")
        logger.info(f"Proxy port: {MITM_PROXY_PORT}")
        logger.info(f"Wait time: {wait_time} seconds")
        logger.info("=" * 60)
        
        try:
            # 1. Check device
            if not self.check_device():
                return False
                
            # 2. Set up proxy
            if not self.setup_proxy(computer_ip):
                return False
                
            # 3. Start mitmproxy
            if not self.start_mitmproxy():
                self.clear_proxy()
                return False
                
            # 4. Launch app (if needed)
            if auto_launch:
                if not self.launch_app():
                    logger.warning("App launch failed, but continuing traffic capture")
                    
            # 5. Wait for traffic transmission
            logger.info(f"Waiting for {wait_time} seconds to capture traffic...")
            logger.info("Please operate in the app...")
            
            for i in range(wait_time):
                time.sleep(1)
                if (i + 1) % 10 == 0:
                    logger.info(f"Waited {i + 1}/{wait_time} seconds")
                    
            # 6. Stop app
            if auto_launch:
                self.stop_app()
                
            # 7. Stop mitmproxy
            self.stop_mitmproxy()
            time.sleep(2)  # Wait for file to finish writing
            
            # 8. Clear proxy
            self.clear_proxy()
            
            # 9. Verify output file
            output_file = TRAFFIC_OUTPUT_DIR / f"{self.package_name}-{self.app_name}-simple.json"
            if output_file.exists():
                file_size = output_file.stat().st_size
                logger.info("=" * 60)
                logger.info("Traffic capture completed!")
                logger.info("=" * 60)
                logger.info(f"Output file: {output_file}")
                logger.info(f"File size: {file_size / 1024:.2f} KB")
                
                # Display number of captured requests
                try:
                    with open(output_file, 'r', encoding='utf-8') as f:
                        data = json.load(f)
                        request_count = data.get('total_requests', 0)
                        logger.info(f"Captured requests: {request_count}")
                except:
                    pass
                    
                logger.info("=" * 60)
                return True
            else:
                logger.error("Output file not generated, may not have captured any traffic")
                return False
                
        except Exception as e:
            logger.error(f"Traffic capture failed: {e}")
            return False
            
        finally:
            # Ensure resources are cleaned up
            self.stop_mitmproxy()
            self.clear_proxy()


def capture_app_traffic(
    package_name: str,
    computer_ip: str,
    app_name: str = None,
    wait_time: int = WAIT_FOR_DATA_TRANSMISSION
):
    """
        Convenience function: Capture traffic for a single app
    
    Args:
        package_name: App package name
        computer_ip: Computer IP address
        app_name: App name (optional)
        wait_time: Wait time (seconds)
    """
    manager = TrafficCaptureManager(package_name, app_name)
    return manager.capture_traffic(computer_ip, wait_time)


if __name__ == "__main__":
    # Configure logging
    logger.add(
        sys.stdout,
        format="<green>{time:YYYY-MM-DD HH:mm:ss}</green> | <level>{level: <8}</level> | <level>{message}</level>",
        level="INFO"
    )
    
    # Command line arguments
    if len(sys.argv) < 3:
        print("Usage: python capture_manager.py <package_name> <computer_ip> [app_name] [wait_time]")
        print("Example: python capture_manager.py com.example.app 192.168.1.100 myapp 60")
        sys.exit(1)
        
    package_name = sys.argv[1]
    computer_ip = sys.argv[2]
    app_name = sys.argv[3] if len(sys.argv) > 3 else None
    wait_time = int(sys.argv[4]) if len(sys.argv) > 4 else WAIT_FOR_DATA_TRANSMISSION
    
    # Execute capture
    success = capture_app_traffic(package_name, computer_ip, app_name, wait_time)
    
    sys.exit(0 if success else 1)
