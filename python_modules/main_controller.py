"""
Main Controller - Coordinate the complete VIGIL pipeline
HapTest (UI traversal) -> mitmproxy (traffic capture) -> Data correlation -> LLM analysis
"""
import subprocess
import time
import sys
from pathlib import Path
from loguru import logger
from typing import Optional
from datetime import datetime
import json

sys.path.insert(0, str(Path(__file__).parent))
from config import (
    MITM_PROXY_PORT, 
    OUTPUT_DIR,
    PROJECT_ROOT,
    TRAFFIC_OUTPUT_DIR
)


class MainController:
    """Main Controller - Coordinate the lifecycle of all components"""
    
    def __init__(
        self,
        package_name: str,
        computer_ip: str,
        test_duration: int = 60,
        max_events: Optional[int] = None,
        output_dir: Optional[Path] = None,
        use_haptest: bool = True,
        haptest_policy: str = "random",
        use_llm: bool = False,
        # HapTest event balancing (passed through to node bin/haptest)
        balance_events: bool = True,
        max_consecutive_same_event_type: int = 3,
        max_input_per_component: int = 1,
        max_input_per_page: int = 1,
    ):
        """
        Initialize controller
        
        Args:
            package_name: App package name
            computer_ip: Computer IP address (for proxy)
            test_duration: Test duration in seconds (used if max_events not set)
            max_events: Maximum number of events before stopping (alternative to test_duration)
            output_dir: Output directory (optional)
            use_haptest: Whether to use HapTest for UI automation (default True)
            haptest_policy: HapTest policy (random/greedy/dfs/naive)
            use_llm: Whether to enable LLM-guided traffic triggering
        """
        self.package_name = package_name
        self.computer_ip = computer_ip
        self.test_duration = test_duration
        self.max_events = max_events
        self.output_dir = output_dir or (OUTPUT_DIR / f"test_{package_name}_{int(time.time())}")
        self.use_haptest = use_haptest
        self.haptest_policy = haptest_policy
        self.use_llm = use_llm

        # Event balancing options (for HapTest CLI)
        self.balance_events = balance_events
        self.max_consecutive_same_event_type = max_consecutive_same_event_type
        self.max_input_per_component = max_input_per_component
        self.max_input_per_page = max_input_per_page
        self.mitm_process = None
        self.haptest_process = None
        
        # Device static info (for static matching optimization)
        self.device_info = None
        
        # Generate session timestamp for all output file naming
        self.session_timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        
        # Create output directory
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
        logger.info(f"Controller initialized for {package_name}")
        logger.info(f"Output directory: {self.output_dir}")
        logger.info(f"Mode: {'HapTest Automation' if use_haptest else 'Manual Testing'}")
        if self.use_llm:
            logger.info(f"LLM-guided exploration: ENABLED (traffic-triggering mode)")
        if self.max_events:
            logger.info(f"Stop condition: {self.max_events} events")
        else:
            logger.info(f"Stop condition: {self.test_duration} seconds")
    
    def extract_device_info(self) -> bool:
        """
        Extract HarmonyOS device static privacy information
        
        Called before launching the app, used for static matching optimization.
        If these static values can be matched in traffic, no need to send to LLM.
        
        Returns:
            True if successful, False if failed (does not affect main flow)
        """
        logger.info("=" * 60)
        logger.info("Step 0: Extracting Device Static Information")
        logger.info("=" * 60)
        
        try:
            from device.device_info_extractor import DeviceInfoExtractor
            
            extractor = DeviceInfoExtractor()
            device_info = extractor.extract()
            
            if device_info:
                # Save the entire extractor (including match_patterns and match_value methods)
                self.device_info = extractor
                
                logger.success("[OK] Device info extracted successfully:")
                logger.info(f"   [Device] Brand: {device_info.brand}")
                logger.info(f"   [Device] Model: {device_info.model}")
                logger.info(f"   [Device] OS Version: {device_info.os_version}")
                if device_info.udid:
                    logger.info(f"   [Device] UDID: {device_info.udid[:8]}...")
                else:
                    logger.info(f"   [Device] UDID: N/A")
                logger.info(f"   [Device] Match patterns: {len(extractor.match_patterns)} patterns available")
                return True
            else:
                logger.warning("[WARN] Failed to extract device info (will skip static matching)")
                return False
                
        except Exception as e:
            logger.warning(f"[WARN] Device info extraction failed: {e} (will skip static matching)")
            return False
        
    def start_mitmproxy(self) -> bool:
        """
        Start mitmproxy traffic capture
        
        Returns:
            True if started successfully
        """
        logger.info("=" * 60)
        logger.info("Step 1/6: Starting mitmproxy")
        logger.info("=" * 60)
        
        try:
            addon_script = PROJECT_ROOT / "python_modules" / "traffic_capture" / "httpdump.py"
            
            if not addon_script.exists():
                logger.error(f"mitmproxy addon not found: {addon_script}")
                return False
            
            # Log file (with timestamp)
            mitm_log = TRAFFIC_OUTPUT_DIR / f"{self.package_name}-{self.session_timestamp}-mitmdump.log"
            
            cmd = [
                "mitmdump",
                "-s", str(addon_script),
                "--set", f"pkg_name={self.package_name}",
                "--set", f"app_name={self.package_name.split('.')[-1]}",
                "--set", f"session_timestamp={self.session_timestamp}",
                "--listen-host", "0.0.0.0",
                "--listen-port", str(MITM_PROXY_PORT),
                "--ssl-insecure"
            ]
            
            logger.info(f"Command: {' '.join(cmd)}")
            
            # Start mitmdump, output to log file
            with open(mitm_log, "w", encoding="utf-8") as log_file:
                self.mitm_process = subprocess.Popen(
                    cmd,
                    stdout=log_file,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8"
                )
            
            # Wait for startup
            time.sleep(3)
            
            # Check process status
            if self.mitm_process.poll() is not None:
                logger.error("[ERROR] mitmproxy failed to start")
                try:
                    with open(mitm_log, "r", encoding="utf-8", errors="ignore") as f:
                        logger.error(f.read())
                except Exception as e:
                    logger.error(f"Failed to read log file: {e}")
                return False
            
            logger.success(f"[OK] mitmproxy started (PID: {self.mitm_process.pid})")
            logger.info(f"   Log file: {mitm_log}")
            logger.info(f"   Listening on: 0.0.0.0:{MITM_PROXY_PORT}")
            
            return True
            
        except Exception as e:
            logger.error(f"Failed to start mitmproxy: {e}")
            return False
    
    def capture_traffic(self) -> bool:
        """
        Execute traffic capture - using HapTest automation or manual operation
        
        Returns:
            True if capture successful
        """
        logger.info("\n" + "=" * 60)
        logger.info("Step 2/6: Running App and Capturing Traffic")
        logger.info("=" * 60)
        if self.max_events:
            logger.info(f"[Time] Stop condition: {self.max_events} events")
        else:
            logger.info(f"[Time] Test duration: {self.test_duration} seconds")
        
        if self.use_haptest:
            return self._run_haptest()
        else:
            return self._manual_capture()
    
    def _run_haptest(self) -> bool:
        """Use HapTest for automated UI traversal"""
        logger.info("\n[Bot] Starting HapTest UI Automation")
        logger.info(f"   Policy: {self.haptest_policy}")
        logger.info(f"   Event balancing: {'ENABLED' if self.balance_events else 'DISABLED'}")
        if self.balance_events:
            logger.info(f"   Max consecutive same event type: {self.max_consecutive_same_event_type}")
            logger.info(f"   Max input per component: {self.max_input_per_component}")
            logger.info(f"   Max input per page: {self.max_input_per_page}")
        if self.use_llm:
            logger.info(f"   LLM-guided: ENABLED (traffic-triggering mode)")
        if self.max_events:
            logger.info(f"   Max events: {self.max_events}")
        
        try:
            # HapTest executable path
            haptest_bin = PROJECT_ROOT / "bin" / "haptest"
            
            if not haptest_bin.exists():
                logger.error(f"[ERROR] HapTest binary not found: {haptest_bin}")
                logger.warning("[WARN] Falling back to manual mode")
                return self._manual_capture()
            
            # On Windows, run through node
            import platform
            if platform.system() == "Windows":
                cmd = [
                    "node",
                    str(haptest_bin),
                    "-i", self.package_name,
                    "--policy", self.haptest_policy,
                    "-o", str(self.output_dir)
                ]
            else:
                cmd = [
                    str(haptest_bin),
                    "-i", self.package_name,
                    "--policy", self.haptest_policy,
                    "-o", str(self.output_dir)
                ]
            
            # If max events is set, add parameter
            if self.max_events:
                cmd.extend(["--max-events", str(self.max_events)])
            
            # If LLM guidance enabled, add --llm parameter
            if self.use_llm:
                cmd.append("--llm")

            # Event balancing (default enabled with mild settings)
            if self.balance_events:
                cmd.append("--balance-events")
            else:
                # commander supports --no-balance-events
                cmd.append("--no-balance-events")

            if self.max_consecutive_same_event_type is not None:
                cmd.extend(["--max-consecutive-same-event-type", str(self.max_consecutive_same_event_type)])

            if self.max_input_per_component is not None:
                cmd.extend(["--max-input-per-component", str(self.max_input_per_component)])

            if self.max_input_per_page is not None:
                cmd.extend(["--max-input-per-page", str(self.max_input_per_page)])
            
            logger.info(f"   Command: {' '.join(cmd)}")
            logger.info("\n[Start] HapTest is exploring the app...")
            logger.info("   (Watch the device screen for UI automation)")
            if self.max_events:
                logger.info(f"   Stop after: {self.max_events} events\n")
            else:
                logger.info(f"   Duration: {self.test_duration} seconds\n")
            
            # Run HapTest, display output in realtime
            self.haptest_process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,  # Merge stderr to stdout
                text=True,
                encoding="utf-8",
                bufsize=1,  # Line buffered, realtime output
                universal_newlines=True
            )
            
            # Read output in realtime
            import threading
            output_lines = []
            
            def read_output(process, output_list):
                """Background thread to read process output"""
                try:
                    for line in process.stdout:
                        output_list.append(line)
                        # Only show key info (avoid flooding)
                        if any(keyword in line for keyword in ["EventAction", "ERROR", "completed", "failed", "Testing", "Events executed", "Max events"]):
                            print(f"   {line.rstrip()}")
                except:
                    pass
            
            # Start output reading thread
            output_thread = threading.Thread(target=read_output, args=(self.haptest_process, output_lines))
            output_thread.daemon = True
            output_thread.start()
            
            # Calculate timeout: if using max_events, allow longer default timeout (~5s per event)
            if self.max_events:
                # Estimate 5 seconds per event, plus 60 seconds buffer
                timeout = self.max_events * 5 + 60
            else:
                timeout = self.test_duration + 30
            
            # Wait for completion or timeout
            try:
                self.haptest_process.wait(timeout=timeout)
                
                if self.haptest_process.returncode == 0:
                    logger.success(f"\n[OK] HapTest completed successfully")
                    return True
                else:
                    logger.error(f"\n[ERROR] HapTest failed with code {self.haptest_process.returncode}")
                    # Show last few lines of output
                    if output_lines:
                        logger.error("   Last output:")
                        for line in output_lines[-10:]:
                            logger.error(f"   {line.rstrip()}")
                    # HapTest failure doesn't interrupt flow, fallback to manual mode
                    logger.warning("[WARN] Falling back to manual mode")
                    return self._manual_capture()
                    
            except subprocess.TimeoutExpired:
                logger.warning("[WARN] HapTest timeout, terminating...")
                self.haptest_process.terminate()
                try:
                    self.haptest_process.wait(timeout=5)
                except:
                    self.haptest_process.kill()
                logger.success("[OK] HapTest terminated after timeout")
                return True
                
        except FileNotFoundError as e:
            logger.error(f"[ERROR] Command not found: {e}")
            if "node" in str(e).lower():
                logger.error("   Please install Node.js: https://nodejs.org/")
            else:
                logger.error(f"   HapTest not found, please build the project first: npm run build")
            logger.warning("[WARN] Falling back to manual mode")
            return self._manual_capture()
        except Exception as e:
            logger.error(f"[ERROR] HapTest execution failed: {e}")
            logger.warning("[WARN] Falling back to manual mode")
            return self._manual_capture()
    
    def _manual_capture(self) -> bool:
        """Manual operation mode"""
        logger.info("\n[Device] Manual Testing Mode")
        logger.info("   Please ensure:")
        logger.info(f"   1. Device proxy is set to: {self.computer_ip}:{MITM_PROXY_PORT}")
        logger.info(f"   2. App {self.package_name} is running")
        logger.info("   3. You are actively using the app")
        logger.info("\n[Clock] Starting capture...")
        
        try:
            # Wait for user to operate the app
            for i in range(self.test_duration):
                time.sleep(1)
                if (i + 1) % 10 == 0:
                    logger.info(f"   Elapsed: {i + 1}/{self.test_duration} seconds")
                    
            logger.success(f"[OK] Capture completed ({self.test_duration} seconds)")
            return True
            
        except KeyboardInterrupt:
            logger.warning("\n[WARN] Capture interrupted by user")
            return False
        
    def stop_mitmproxy(self):
        """Stop mitmproxy"""
        if self.mitm_process:
            logger.info("\n" + "=" * 60)
            logger.info("Step 3/6: Stopping mitmproxy")
            logger.info("=" * 60)
            
            try:
                self.mitm_process.terminate()
                self.mitm_process.wait(timeout=5)
                logger.success("[OK] mitmproxy stopped")
            except:
                self.mitm_process.kill()
                logger.warning("[WARN] mitmproxy force killed")
            
            self.mitm_process = None
            
            # Wait for file write completion
            time.sleep(2)
    
    def filter_traffic(self) -> bool:
        """
        Filter system traffic
        
        Returns:
            True if filtering successful
        """
        logger.info("\n" + "=" * 60)
        logger.info("Step 4/6: Filtering System Traffic")
        logger.info("=" * 60)
        
        try:
            from traffic_capture.traffic_filter import filter_single_app
            filter_single_app(self.package_name, session_timestamp=self.session_timestamp)
            logger.success("[OK] Traffic filtered")
            return True
        except Exception as e:
            logger.error(f"[ERROR] Traffic filtering failed: {e}")
            return False
    
    def correlate_data(self) -> bool:
        """
        Correlate UI events and traffic data
        
        Returns:
            True if successful
        """
        logger.info("\n" + "=" * 60)
        logger.info("Step 5/6: Correlating UI Events and Traffic")
        logger.info("=" * 60)
        
        try:
            from correlation.correlator import DataCorrelator
            from config import CORRELATION_DIR, TRAFFIC_FILTERED_DIR
            
            # Check if HapTest events data exists
            # HapTest generated event files are in subdirectories of test output
            has_events = False
            events_dir = None
            
            if self.use_haptest:
                # Find HapTest generated timestamp folder (format: YYYY-MM-DD-HH-MM-SS)
                import re
                timestamp_pattern = re.compile(r'\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}')
                
                for item in self.output_dir.iterdir():
                    if item.is_dir() and timestamp_pattern.match(item.name):
                        events_folder = item / "events"
                        if events_folder.exists():
                            # Check if event files exist
                            event_files = list(events_folder.glob("transition_*.json"))
                            if event_files:
                                events_dir = item
                                has_events = True
                                logger.info(f"   Found HapTest events directory: {events_dir.name}")
                                logger.info(f"   Event files: {len(event_files)}")
                                break
            
            if has_events:
                logger.info("   Mode: Full correlation (UI events + Traffic)")
                
                # Use haptest_parser to generate standardized events
                from correlation.haptest_parser import load_haptest_events, save_standardized_events
                
                logger.info("   Parsing HapTest transition files...")
                events = load_haptest_events(self.output_dir)
                
                if not events:
                    logger.warning("   No events loaded, falling back to traffic-only mode")
                    has_events = False
                else:
                    # Save standardized events
                    standardized_events_file = self.output_dir / "standardized_events.json"
                    save_standardized_events(events, standardized_events_file)
                    
                    # Execute correlation (using causal correlation mode)
                    correlator = DataCorrelator(
                        self.output_dir, 
                        time_window=3000,
                        session_timestamp=self.session_timestamp,
                        correlation_mode="causal"  # Use causal correlation algorithm
                    )
                    result = correlator.correlate(self.package_name)
                    
                    # Export correlation results
                    output_file = CORRELATION_DIR / f"{self.package_name}-{self.session_timestamp}-correlation.json"
                    correlator.export(output_file)
                    
                    logger.success(f"[OK] Correlated {result['metadata']['total_correlations']} events")
                    logger.info(f"   Total requests matched: {result['metadata']['total_requests']}")
                    logger.info(f"   UI events: {result['metadata'].get('total_ui_events', 0)}")
                    
                    return True
                
            else:
                logger.info("   Mode: Traffic-only analysis (no UI events)")
                
                # Find traffic file (handle various possible filename formats)
                # Prefer files with timestamp
                if self.session_timestamp:
                    pattern = f"{self.package_name}-*-{self.session_timestamp}-simple.json"
                    matches = list(TRAFFIC_FILTERED_DIR.glob(pattern))
                    if matches:
                        traffic_file = matches[0]
                        logger.info(f"   Found timestamped traffic file: {traffic_file.name}")
                    else:
                        traffic_file = None
                else:
                    traffic_file = None
                
                if traffic_file is None:
                    traffic_file = TRAFFIC_FILTERED_DIR / f"{self.package_name}-simple.json"
                    
                    if not traffic_file.exists():
                        # Try to find pkg-app-*-simple.json format
                        pattern = f"{self.package_name}-*-simple.json"
                        matches = list(TRAFFIC_FILTERED_DIR.glob(pattern))
                        
                        if matches:
                            # Use the latest file
                            matches.sort(key=lambda f: f.stat().st_mtime, reverse=True)
                            traffic_file = matches[0]
                            logger.info(f"   Found traffic file: {traffic_file.name}")
                        else:
                            logger.error(f"[ERROR] Traffic file not found: {traffic_file}")
                            logger.error(f"   Also tried pattern: {pattern}")
                            return False
                
                # Read traffic data
                traffic_data = json.loads(traffic_file.read_text(encoding='utf-8'))
                traffic_items = traffic_data.get('traffic', [])
                
                if not traffic_items:
                    logger.warning("[WARN] No traffic data to analyze")
                    return False
                
                logger.info(f"   Found {len(traffic_items)} traffic requests")
                
                # Create pseudo-correlation data (each request as an analysis unit)
                correlations = []
                for i, req in enumerate(traffic_items):
                    correlation = {
                        "event": {
                            "eventId": f"traffic_{i}_{req.get('traffic_id', '')}",
                            "eventType": "network_request",
                            "pageName": "app_runtime",
                            "timestamp": req.get('timestamp', 0)
                        },
                        "requests": [req],
                        "request_count": 1,
                        "plaintext_data": {
                            "urls": [req.get('url', '')],
                            "query_params": req.get('query', {}),
                            "headers": req.get('headers', {}),
                            "post_data": [req.get('content', '')] if req.get('content') else []
                        },
                        "time_window_ms": 0
                    }
                    correlations.append(correlation)
                
                # Save correlation data
                correlation_data = {
                    "metadata": {
                        "total_correlations": len(correlations),
                        "total_requests": len(traffic_items),
                        "mode": "traffic_only",
                        "session_timestamp": self.session_timestamp
                    },
                    "correlations": correlations
                }
                
                # Output file with timestamp
                output_file = CORRELATION_DIR / f"{self.package_name}-{self.session_timestamp}-correlation.json"
                output_file.write_text(
                    json.dumps(correlation_data, ensure_ascii=False, indent=2),
                    encoding='utf-8'
                )
                
                logger.success(f"[OK] Prepared {len(correlations)} items for analysis")
                logger.info(f"   Correlation file: {output_file}")
            
            return True
            
        except Exception as e:
            logger.error(f"[ERROR] Data correlation failed: {e}")
            import traceback
            traceback.print_exc()
            return False
    
    def analyze_privacy(self) -> Optional[dict]:
        """
        Execute LLM privacy analysis
        
        Returns:
            Analysis report, None if failed
        """
        logger.info("\n" + "=" * 60)
        logger.info("Step 6/6: Analyzing Privacy Data with LLM")
        logger.info("=" * 60)
        logger.info("[WARN] This may take several minutes depending on traffic volume")
        
        # If device static info available, notify static matching optimization
        if self.device_info:
            logger.info("[Device] Device info available - will perform static matching optimization")
        
        try:
            from privacy_analysis.privacy_analyzer import PrivacyAnalyzer
            from config import CORRELATION_DIR
            
            # Use timestamped correlation file
            correlation_file = CORRELATION_DIR / f"{self.package_name}-{self.session_timestamp}-correlation.json"
            
            if not correlation_file.exists():
                logger.error(f"[ERROR] Correlation file not found: {correlation_file}")
                return None
            
            # self.output_dir is HapTest output directory containing ptg.dot file
            haptest_output_dir = self.output_dir
            
            # Create analyzer with device static info (for static matching optimization)
            analyzer = PrivacyAnalyzer(
                delay_seconds=1.0, 
                session_timestamp=self.session_timestamp,
                device_info=self.device_info,
                package_name=self.package_name
            )
            analyzer.analyze_file_by_step(correlation_file, haptest_output_dir=haptest_output_dir)
            report = analyzer.generate_report(self.package_name)
            
            logger.success("[OK] Privacy analysis completed")
            
            return report
            
        except Exception as e:
            logger.error(f"[ERROR] Privacy analysis failed: {e}")
            import traceback
            traceback.print_exc()
            return None
    
    def run_complete_pipeline(self) -> bool:
        """
        Run the complete privacy detection pipeline
        
        Returns:
            True if all steps successful
        """
        logger.info("\n" + "=" * 80)
        logger.info("[Start] VIGIL: Visual Intent-Guided Inconsistency Locator")
        logger.info("=" * 80)
        logger.info(f"[Package] Package: {self.package_name}")
        logger.info(f"[Network] Proxy: {self.computer_ip}:{MITM_PROXY_PORT}")
        if self.max_events:
            logger.info(f"[Time] Stop after: {self.max_events} events")
        else:
            logger.info(f"[Time] Duration: {self.test_duration} seconds")
        logger.info(f"[Dir] Output: {self.output_dir}")
        logger.info("=" * 80)
        
        try:
            # Step 0: Extract device static info (for static matching optimization)
            # This step failing doesn't affect main flow, just can't do static matching
            self.extract_device_info()
            
            # Step 1: Start mitmproxy
            if not self.start_mitmproxy():
                logger.error("[ERROR] Pipeline aborted: mitmproxy failed to start")
                return False
            
            # Step 2: Capture traffic
            if not self.capture_traffic():
                logger.warning("[WARN] Traffic capture incomplete")
            
            # Step 3: Stop mitmproxy
            self.stop_mitmproxy()
            
            # Step 4: Filter traffic
            if not self.filter_traffic():
                logger.error("[ERROR] Pipeline aborted: traffic filtering failed")
                return False
            
            # Step 5: Correlate data
            if not self.correlate_data():
                logger.error("[ERROR] Pipeline aborted: data correlation failed")
                return False
            
            # Step 6: Privacy analysis (uses device static info for optimization)
            report = self.analyze_privacy()
            if report is None:
                logger.error("[ERROR] Pipeline aborted: privacy analysis failed")
                return False
            
            # Complete
            logger.info("\n" + "=" * 80)
            logger.success("[Success] Privacy Detection Pipeline Completed Successfully!")
            logger.info("=" * 80)
            logger.info("\n[Stats] Results Summary:")
            logger.info(f"   • Total events analyzed: {report['metadata']['total_events_analyzed']}")
            logger.info(f"   • Data collection instances: {report['metadata'].get('total_data_collection_instances', 'N/A')}")
            logger.info(f"   • Events with data collection: {report['metadata'].get('events_with_data_collection', 'N/A')}")
            
            if report.get('statistics', {}).get('top_privacy_types'):
                logger.info(f"\n[Top] Top Data Types Collected:")
                for ptype in report['statistics']['top_privacy_types'][:5]:
                    count = report['statistics'].get('instance_distribution', {}).get(ptype, 0)
                    logger.info(f"   • {ptype}: {count}")
            
            from config import PRIVACY_ANALYSIS_DIR
            privacy_manifest_file = PRIVACY_ANALYSIS_DIR / f"{self.package_name}-{self.session_timestamp}-privacy_manifest.json"
            logger.info(f"\n[File] Detailed report: {privacy_manifest_file}")
            logger.info("=" * 80)
            
            return True
            
        except KeyboardInterrupt:
            logger.warning("\n[WARN] Pipeline interrupted by user")
            self.stop_mitmproxy()
            return False
        except Exception as e:
            logger.error(f"\n[ERROR] Pipeline failed: {e}")
            import traceback
            traceback.print_exc()
            self.stop_mitmproxy()
            return False


def main():
    """Command line entry point"""
    import argparse
    
    parser = argparse.ArgumentParser(
        description='VIGIL - Visual Intent-Guided Inconsistency Locator',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Run with HapTest automation - by duration (recommended)
  python main_controller.py com.example.app 192.168.1.100 --duration 60

  # Run with HapTest automation - by event count
  python main_controller.py com.example.app 192.168.1.100 --max-events 100

  # Run with manual testing
  python main_controller.py com.example.app 192.168.1.100 --manual

  # Custom HapTest policy
  python main_controller.py com.example.app 192.168.1.100 --policy greedy

  # With custom output directory
  python main_controller.py com.example.app 192.168.1.100 -o ./my_output
        """
    )
    
    parser.add_argument('package_name', help='App package name (e.g., com.example.app)')
    parser.add_argument('computer_ip', help='Computer IP address for proxy')
    parser.add_argument('--duration', '-d', type=int, default=60,
                       help='Test duration in seconds (default: 60). Ignored if --max-events is set.')
    parser.add_argument('--max-events', '-e', type=int, default=None,
                       help='Maximum number of events to execute before stopping. Takes priority over --duration.')
    parser.add_argument('--output', '-o', help='Custom output directory')
    parser.add_argument('--manual', action='store_true',
                       help='Use manual testing mode instead of HapTest automation')
    parser.add_argument('--policy', '-p', choices=['random', 'greedy', 'dfs', 'naive'], default='random',
                       help='HapTest exploration policy (default: random)')
    parser.add_argument('--llm', action='store_true',
                       help='Enable LLM-guided exploration for traffic triggering')

    # HapTest event balancing (pass-through to node bin/haptest)
    parser.add_argument('--balance-events', dest='balance_events', action='store_true', default=True,
                        help='Balance event types to avoid getting stuck on input/click (default: enabled)')
    parser.add_argument('--no-balance-events', dest='balance_events', action='store_false',
                        help='Disable event balancing (legacy behavior)')
    parser.add_argument('--max-consecutive-same-event-type', type=int, default=3,
                        help='Max consecutive events of the same type before diversification (default: 3)')
    parser.add_argument('--max-input-per-component', type=int, default=1,
                        help='Max InputTextEvent per component id (default: 1)')
    parser.add_argument('--max-input-per-page', type=int, default=1,
                        help='Max InputTextEvent per page structural signature (default: 1)')
    
    args = parser.parse_args()
    
    # Configure logger
    logger.remove()  # Remove default handler
    logger.add(
        sys.stderr,
        format="<green>{time:HH:mm:ss}</green> | <level>{level: <8}</level> | <level>{message}</level>",
        level="INFO",
        colorize=True
    )
    
    # Validate parameters
    if args.max_events is not None:
        if args.max_events < 1:
            logger.error("--max-events must be at least 1")
            sys.exit(1)
    elif args.duration < 10:
        logger.error("Duration must be at least 10 seconds")
        sys.exit(1)
    
    output_dir = Path(args.output) if args.output else None
    
    # Create controller and run
    controller = MainController(
        package_name=args.package_name,
        computer_ip=args.computer_ip,
        test_duration=args.duration,
        max_events=args.max_events,
        output_dir=output_dir,
        use_haptest=not args.manual,
        haptest_policy=args.policy,
        use_llm=args.llm,
        balance_events=args.balance_events,
        max_consecutive_same_event_type=args.max_consecutive_same_event_type,
        max_input_per_component=args.max_input_per_component,
        max_input_per_page=args.max_input_per_page,
    )
    
    success = controller.run_complete_pipeline()
    
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
