#!/usr/bin/env python3
import io
import os
import sys
import time
import subprocess
import json
from pathlib import Path
from datetime import datetime
from typing import Optional, List
from loguru import logger

if sys.platform == "win32":
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')

PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python_modules"))
sys.path.insert(0, str(PROJECT_ROOT / "Open-AutoGLM"))

from config import (
    MITM_PROXY_PORT,
    OUTPUT_DIR,
    TRAFFIC_OUTPUT_DIR,
    TRAFFIC_FILTERED_DIR,
    CORRELATION_DIR,
    PRIVACY_ANALYSIS_DIR
)
from traffic_capture.traffic_filter import extract_plaintext_data

def _build_plaintext_data(requests: list) -> dict:
    """
    Build plaintext_data in the format expected by LLM analyzer.
    
    Args:
        requests: List of request dictionaries
        
    Returns:
        Dictionary with urls, query_params, headers, post_data, decoded_bodies
    """
    plaintext_data = {
        "urls": [],
        "query_params": {},
        "headers": {},
        "post_data": [],
        "decoded_bodies": []
    }
    
    for req in requests:
        # Extract URL
        url = req.get('url', '')
        if url and url not in plaintext_data["urls"]:
            plaintext_data["urls"].append(url)
        
        # Extract query parameters from req['query'] or req['plaintext']
        query = req.get('query', {})
        for k, v in query.items():
            if k not in plaintext_data["query_params"]:
                plaintext_data["query_params"][k] = []
            val_str = str(v) if v is not None else ''
            if val_str and val_str not in plaintext_data["query_params"][k]:
                plaintext_data["query_params"][k].append(val_str)
        
        # Also extract from plaintext if available (handles query.xxx format)
        plaintext = req.get('plaintext', {})
        for k, v in plaintext.items():
            if k.startswith('query.'):
                param_name = k[6:]  # Remove 'query.' prefix
                if param_name not in plaintext_data["query_params"]:
                    plaintext_data["query_params"][param_name] = []
                val_str = str(v) if v is not None else ''
                if val_str and val_str not in plaintext_data["query_params"][param_name]:
                    plaintext_data["query_params"][param_name].append(val_str)
            elif k == 'content_json':
                if v and v not in plaintext_data["decoded_bodies"]:
                    plaintext_data["decoded_bodies"].append(v)
            elif k == 'content' and v:
                if v not in plaintext_data["post_data"]:
                    plaintext_data["post_data"].append(v)
        
        # Extract key headers
        headers = req.get('headers', {})
        privacy_header_keys = [
            'User-Agent', 'Authorization', 'Cookie', 'X-Device-ID',
            'X-Request-ID', 'X-Client-ID', 'X-User-ID', 'X-Token',
            'access_token', 'hjuseragent', 'device-id', 'device-info'
        ]
        for key in headers:
            if any(pk.lower() in key.lower() for pk in privacy_header_keys):
                if key not in plaintext_data["headers"]:
                    plaintext_data["headers"][key] = []
                val = headers[key]
                if val and val not in plaintext_data["headers"][key]:
                    plaintext_data["headers"][key].append(val)
        
        # Extract content (POST data)
        content = req.get('content', '')
        if content and not content.startswith('HEX_') and not content.startswith('RAW_'):
            if len(content) < 2000 and content not in plaintext_data["post_data"]:
                plaintext_data["post_data"].append(content)
    
    return plaintext_data


from autoglm_privacy.config import (
    TaskPath,
    OperationStep,
    load_task_path,
    AUTOGLM_OUTPUT_DIR,
    AUTOGLM_ROOT
)


class VigilController:
    
    def __init__(
        self,
        task_path: TaskPath,
        computer_ip: str,
        api_key: str,
        base_url: str = "https://open.bigmodel.cn/api/paas/v4",
        model: str = "autoglm-phone",
        device_type: str = "hdc",
        output_dir: Optional[Path] = None,
        warmup_seconds: int = 60
    ):
        self.task_path = task_path
        self.package_name = task_path.package_name
        self.computer_ip = computer_ip
        self.api_key = api_key
        self.base_url = base_url
        self.model = model
        self.device_type = device_type
        self.warmup_seconds = warmup_seconds
        
        self.session_timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.output_dir = output_dir or (AUTOGLM_OUTPUT_DIR / f"{self.package_name}_{self.session_timestamp}")
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
        self.mitm_process = None
        self.device_info = None
        self.step_traffic_map = {}
        self.warmup_blacklist_urls = set()
        self.warmup_blacklist_signatures = {}  # {url_prefix: set of content_hashes}
        self.warmup_end_time = 0
        
        logger.info(f"Controller initialized for task: {task_path.name}")
        logger.info(f"Package: {self.package_name}")
        logger.info(f"Steps: {len(task_path.steps)}")
        logger.info(f"Warmup period: {warmup_seconds}s")
        logger.info(f"Output: {self.output_dir}")
    
    def _get_url_prefix(self, url: str) -> str:
        """
        Extract URL prefix for similarity matching.
        
        Examples:
            http://ms.pptv.com/ccmces-web/ios_8.8.0_11_xxx.json -> http://ms.pptv.com/ccmces-web/
            http://api.example.com/v1/users/123 -> http://api.example.com/v1/users/
        """
        from urllib.parse import urlparse
        parsed = urlparse(url.split('?')[0])  # Remove query string first
        path = parsed.path
        
        # Extract path up to but not including the last segment (which is often dynamic)
        if path:
            # Remove trailing filename or dynamic segment
            parts = path.rstrip('/').rsplit('/', 1)
            if len(parts) > 1:
                prefix_path = parts[0] + '/'
            else:
                prefix_path = '/'
        else:
            prefix_path = '/'
        
        return f"{parsed.scheme}://{parsed.netloc}{prefix_path}"
    
    def _get_request_signature(self, req: dict) -> str:
        """
        Generate a content signature for a request based on query params.
        Used for matching similar requests with different URLs but same content.
        
        Returns:
            A hash string representing the request content
        """
        import hashlib
        
        # Build signature from sorted query params (keys + values)
        query = req.get('query', {})
        signature_parts = []
        
        for key in sorted(query.keys()):
            value = str(query.get(key, ''))
            signature_parts.append(f"{key}={value}")
        
        # Also include POST content if present
        content = req.get('content', '')
        if content:
            signature_parts.append(f"content:{content[:500]}")
        
        signature_str = '&'.join(signature_parts)
        return hashlib.md5(signature_str.encode()).hexdigest()
    
    def _is_warmup_duplicate(self, req: dict) -> bool:
        """
        Check if a request matches warmup traffic patterns.
        
        Matching rules (in order):
        1. Exact URL match -> duplicate
        2. Base URL match (without query) -> duplicate
        3. URL prefix match + same content signature -> duplicate
        """
        url = req.get('url', '')
        base_url = url.split('?')[0]
        
        # Rule 1 & 2: Exact URL or base URL match
        if url in self.warmup_blacklist_urls or base_url in self.warmup_blacklist_urls:
            return True
        
        # Rule 3: URL prefix + content signature match
        url_prefix = self._get_url_prefix(url)
        if url_prefix in self.warmup_blacklist_signatures:
            req_signature = self._get_request_signature(req)
            if req_signature in self.warmup_blacklist_signatures[url_prefix]:
                return True
        
        return False
    
    def launch_app_for_warmup(self) -> bool:
        """Launch the target app for warmup traffic collection."""
        logger.info("=" * 60)
        logger.info("Warmup Phase: Launching App")
        logger.info("=" * 60)
        
        try:
            # First, try to get the main ability name from bundle info
            ability_name = self._get_main_ability_name()
            
            if ability_name:
                # Use explicit ability name: hdc shell aa start -a <ability> -b <package>
                cmd = ["hdc", "shell", "aa", "start", "-a", ability_name, "-b", self.package_name]
                logger.info(f"Launching app: {' '.join(cmd)}")
                
                result = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=30
                )
                
                if result.returncode == 0 and "successfully" in result.stdout.lower():
                    logger.success(f"[OK] App launched: {self.package_name} ({ability_name})")
                    return True
                else:
                    logger.warning(f"[WARN] Launch with {ability_name} failed: {result.stdout} {result.stderr}")
            
            # Fallback: Try common ability names
            common_abilities = ["EntryAbility", "MainAbility", "MainActivity"]
            for ability in common_abilities:
                cmd = ["hdc", "shell", "aa", "start", "-a", ability, "-b", self.package_name]
                logger.info(f"Trying: {' '.join(cmd)}")
                
                result = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=30
                )
                
                if result.returncode == 0 and "successfully" in result.stdout.lower():
                    logger.success(f"[OK] App launched with {ability}: {self.package_name}")
                    return True
            
            logger.warning(f"[WARN] All launch attempts failed, app might already be running")
            return True  # Continue anyway
                    
        except subprocess.TimeoutExpired:
            logger.warning("[WARN] App launch timeout - continuing anyway")
            return True
        except Exception as e:
            logger.error(f"[ERROR] Failed to launch app: {e}")
            return False
    
    def _get_main_ability_name(self) -> Optional[str]:
        """Extract main ability name from bundle info using hdc."""
        try:
            cmd = ["hdc", "shell", "bm", "dump", "-n", self.package_name]
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30
            )
            
            if result.returncode == 0:
                # Parse JSON output to find mainAbility or mainElementName
                output = result.stdout.strip()
                # Find the JSON part (starts with package name)
                if "{" in output:
                    json_start = output.index("{")
                    json_str = output[json_start:]
                    try:
                        bundle_info = json.loads(json_str)
                        
                        # Try to find mainAbility from hapModuleInfos
                        hap_modules = bundle_info.get("hapModuleInfos", [])
                        for module in hap_modules:
                            main_ability = module.get("mainAbility") or module.get("mainElementName")
                            if main_ability:
                                logger.debug(f"Found main ability: {main_ability}")
                                return main_ability
                    except json.JSONDecodeError:
                        pass
            
            return None
        except Exception as e:
            logger.debug(f"Could not get bundle info: {e}")
            return None
    
    def collect_warmup_traffic(self) -> set:
        """
        Collect traffic during warmup period and return URLs as blacklist.
        
        Returns:
            Set of URLs captured during warmup period
        """
        logger.info("=" * 60)
        logger.info(f"Warmup Phase: Collecting baseline traffic ({self.warmup_seconds}s)")
        logger.info("=" * 60)
        
        warmup_start_time = int(time.time() * 1000)
        
        # Wait for the warmup period
        logger.info(f"Waiting {self.warmup_seconds}s for warmup traffic...")
        for remaining in range(self.warmup_seconds, 0, -10):
            logger.info(f"   Warmup: {remaining}s remaining...")
            time.sleep(min(10, remaining))
        
        self.warmup_end_time = int(time.time() * 1000)
        
        # Now read traffic captured so far
        # mitmproxy writes to: {pkg_name}-{app_name}-{timestamp}-simple.json
        app_name = self.package_name.split('.')[-1]
        traffic_file = TRAFFIC_OUTPUT_DIR / f"{self.package_name}-{app_name}-{self.session_timestamp}-simple.json"
        
        blacklist_urls = set()
        
        if not traffic_file.exists():
            # Try glob pattern for different app_name variations
            pattern = f"{self.package_name}-*-{self.session_timestamp}-simple.json"
            matches = list(TRAFFIC_OUTPUT_DIR.glob(pattern))
            if matches:
                traffic_file = matches[0]
        
        if traffic_file.exists():
            try:
                with open(traffic_file, 'r', encoding='utf-8') as f:
                    traffic_data = json.load(f)
                
                traffic_items = traffic_data.get('traffic', [])
                
                for req in traffic_items:
                    req_time = req.get('timestamp', 0)
                    # Only include requests from warmup period
                    if warmup_start_time <= req_time <= self.warmup_end_time:
                        url = req.get('url', '')
                        if url:
                            # Extract base URL (without query parameters) for broader matching
                            base_url = url.split('?')[0]
                            blacklist_urls.add(base_url)
                            # Also add full URL for exact matching
                            blacklist_urls.add(url)
                            
                            # Build URL prefix + content signature index for fuzzy matching
                            url_prefix = self._get_url_prefix(url)
                            req_signature = self._get_request_signature(req)
                            if url_prefix not in self.warmup_blacklist_signatures:
                                self.warmup_blacklist_signatures[url_prefix] = set()
                            self.warmup_blacklist_signatures[url_prefix].add(req_signature)
                
                logger.info(f"[OK] Collected {len(blacklist_urls)} unique URLs during warmup")
                logger.info(f"[OK] Built {len(self.warmup_blacklist_signatures)} URL prefix patterns for fuzzy matching")
                
                # Log some example blacklisted URLs
                if blacklist_urls:
                    sample = list(blacklist_urls)[:5]
                    logger.debug("Sample blacklisted URLs:")
                    for url in sample:
                        logger.debug(f"   - {url[:80]}...")
                        
            except Exception as e:
                logger.warning(f"[WARN] Could not read warmup traffic: {e}")
        else:
            logger.warning(f"[WARN] No traffic file found yet: {traffic_file}")
        
        return blacklist_urls
    
    def extract_device_info(self) -> bool:
        logger.info("=" * 60)
        logger.info("Step 0: Extracting Device Information")
        logger.info("=" * 60)
        
        try:
            from device.device_info_extractor import DeviceInfoExtractor
            extractor = DeviceInfoExtractor()
            device_info = extractor.extract()
            
            if device_info:
                self.device_info = extractor
                logger.success(f"[OK] Device: {device_info.brand} {device_info.model}")
                return True
            else:
                logger.warning("[WARN] Device info extraction failed")
                return False
        except Exception as e:
            logger.warning(f"[WARN] Device info extraction error: {e}")
            return False
    
    def start_mitmproxy(self) -> bool:
        logger.info("=" * 60)
        logger.info("Step 1: Starting mitmproxy")
        logger.info("=" * 60)
        
        try:
            addon_script = PROJECT_ROOT / "python_modules" / "traffic_capture" / "httpdump.py"
            
            if not addon_script.exists():
                logger.error(f"mitmproxy addon not found: {addon_script}")
                return False
            
            app_name = self.package_name.split('.')[-1]
            mitm_log = TRAFFIC_OUTPUT_DIR / f"{self.package_name}-{self.session_timestamp}-mitmdump.log"
            
            cmd = [
                "mitmdump",
                "-s", str(addon_script),
                "--set", f"pkg_name={self.package_name}",
                "--set", f"app_name={app_name}",
                "--set", f"session_timestamp={self.session_timestamp}",
                "--listen-host", "0.0.0.0",
                "--listen-port", str(MITM_PROXY_PORT),
                "--ssl-insecure"
            ]
            
            logger.info(f"Command: {' '.join(cmd)}")
            
            with open(mitm_log, "w", encoding="utf-8") as log_file:
                self.mitm_process = subprocess.Popen(
                    cmd,
                    stdout=log_file,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8"
                )
            
            time.sleep(3)
            
            if self.mitm_process.poll() is not None:
                logger.error("[ERROR] mitmproxy failed to start")
                return False
            
            logger.success(f"[OK] mitmproxy started (PID: {self.mitm_process.pid})")
            logger.info(f"   Listening on: 0.0.0.0:{MITM_PROXY_PORT}")
            return True
            
        except Exception as e:
            logger.error(f"Failed to start mitmproxy: {e}")
            return False
    
    def stop_mitmproxy(self):
        if self.mitm_process:
            logger.info("Stopping mitmproxy...")
            try:
                self.mitm_process.terminate()
                self.mitm_process.wait(timeout=5)
                logger.success("[OK] mitmproxy stopped")
            except:
                self.mitm_process.kill()
                logger.warning("[WARN] mitmproxy force killed")
            
            self.mitm_process = None
            time.sleep(2)
    
    def execute_step(self, step: OperationStep, step_index: int) -> dict:
        logger.info(f"\n{'='*60}")
        logger.info(f"Executing Step {step_index + 1}: {step.description or step.instruction[:50]}")
        logger.info(f"{'='*60}")
        
        # Use milliseconds to match traffic timestamp format
        step_start_time = int(time.time() * 1000)
        
        result = {
            "step_index": step_index,
            "instruction": step.instruction,
            "description": step.description,
            "start_time": step_start_time,
            "success": False,
            "agent_output": None,
            "error": None
        }
        
        try:
            cmd = [
                sys.executable,
                str(AUTOGLM_ROOT / "main.py"),
                "--device-type", self.device_type,
                "--base-url", self.base_url,
                "--model", self.model,
                "--apikey", self.api_key,
                step.instruction
            ]
            
            logger.info(f"AutoGLM instruction: {step.instruction}")
            
            process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                cwd=str(AUTOGLM_ROOT)
            )
            
            output_lines = []
            in_thinking = False
            in_action = False
            thinking_buffer = []
            
            # Use iter for real-time line reading
            for line in iter(process.stdout.readline, ''):
                if not line:
                    break
                    
                output_lines.append(line)
                stripped = line.rstrip()
                
                # Detect section headers and toggle state
                if "思考过程" in line:
                    in_thinking = True
                    in_action = False
                    thinking_buffer = []
                    logger.info(f"   💭 思考过程:")
                elif "执行动作" in line:
                    # Print accumulated thinking content before switching to action
                    if thinking_buffer:
                        combined_thinking = ''.join(thinking_buffer).strip()
                        if combined_thinking:
                            # Clean up <think> tags
                            combined_thinking = combined_thinking.replace('<think>', '').replace('</think>', '')
                            for think_line in combined_thinking.split('\n'):
                                if think_line.strip():
                                    logger.info(f"      {think_line.strip()}")
                    in_action = True
                    in_thinking = False
                    thinking_buffer = []
                    logger.info(f"   🎯 执行动作:")
                elif "任务完成" in line or "Task completed" in line:
                    in_thinking = False
                    in_action = False
                    logger.success(f"   {stripped}")
                elif "ERROR" in line or "Error" in line:
                    logger.error(f"   {stripped}")
                elif "---" in line or "===" in line:
                    # Section separator - print thinking buffer if any
                    if in_thinking and thinking_buffer:
                        combined = ''.join(thinking_buffer).strip()
                        if combined:
                            combined = combined.replace('<think>', '').replace('</think>', '')
                            for think_line in combined.split('\n'):
                                if think_line.strip():
                                    logger.info(f"      {think_line.strip()}")
                        thinking_buffer = []
                elif in_thinking:
                    # Accumulate thinking content
                    thinking_buffer.append(stripped + '\n')
                elif in_action:
                    # Print action content
                    if stripped and not stripped.startswith('-') and not stripped.startswith('='):
                        logger.info(f"      {stripped}")
            
            process.wait(timeout=120)
            
            result["agent_output"] = "".join(output_lines)
            result["success"] = process.returncode == 0
            
            if result["success"]:
                logger.success(f"[OK] Step {step_index + 1} completed")
            else:
                logger.warning(f"[WARN] Step {step_index + 1} returned code {process.returncode}")
            
        except subprocess.TimeoutExpired:
            logger.warning(f"[WARN] Step {step_index + 1} timeout")
            result["error"] = "timeout"
            process.kill()
        except Exception as e:
            logger.error(f"[ERROR] Step {step_index + 1} failed: {e}")
            result["error"] = str(e)
        
        logger.info(f"Waiting {step.wait_seconds}s for network traffic...")
        time.sleep(step.wait_seconds)
        
        # Use milliseconds to match traffic timestamp format
        result["end_time"] = int(time.time() * 1000)
        result["duration"] = (result["end_time"] - step_start_time) / 1000  # Duration in seconds for readability
        
        return result
    
    def execute_all_steps(self) -> List[dict]:
        logger.info("\n" + "=" * 60)
        logger.info("Step 2: Executing Task Steps with AutoGLM")
        logger.info("=" * 60)
        logger.info(f"Total steps: {len(self.task_path.steps)}")
        
        results = []
        for i, step in enumerate(self.task_path.steps):
            result = self.execute_step(step, i)
            results.append(result)
            
            self.step_traffic_map[i] = {
                "start_time": result["start_time"],
                "end_time": result["end_time"],
                "instruction": step.instruction
            }
        
        successful = sum(1 for r in results if r["success"])
        logger.info(f"\n[Summary] {successful}/{len(results)} steps completed successfully")
        
        return results
    
    def filter_traffic(self) -> bool:
        logger.info("\n" + "=" * 60)
        logger.info("Step 3: Filtering Traffic")
        logger.info("=" * 60)
        
        try:
            from traffic_capture.traffic_filter import filter_single_app
            filter_single_app(self.package_name, session_timestamp=self.session_timestamp)
            logger.success("[OK] Traffic filtered")
            return True
        except Exception as e:
            logger.error(f"[ERROR] Traffic filtering failed: {e}")
            return False
    
    def correlate_traffic_with_steps(self) -> dict:
        logger.info("\n" + "=" * 60)
        logger.info("Step 4: Correlating Traffic with Steps")
        logger.info("=" * 60)
        
        app_name = self.package_name.split('.')[-1]
        traffic_file = TRAFFIC_FILTERED_DIR / f"{self.package_name}-{app_name}-{self.session_timestamp}-simple.json"
        
        if not traffic_file.exists():
            pattern = f"{self.package_name}-*-{self.session_timestamp}-simple.json"
            matches = list(TRAFFIC_FILTERED_DIR.glob(pattern))
            if matches:
                traffic_file = matches[0]
            else:
                logger.warning(f"Traffic file not found: {pattern}")
                return {"correlations": []}
        
        try:
            with open(traffic_file, 'r', encoding='utf-8') as f:
                traffic_data = json.load(f)
            
            traffic_items = traffic_data.get('traffic', [])
            original_count = len(traffic_items)
            logger.info(f"Found {original_count} traffic requests")
            
            # Filter out warmup blacklist URLs
            if self.warmup_blacklist_urls or self.warmup_blacklist_signatures:
                filtered_items = []
                blacklisted_count = 0
                url_match_count = 0
                signature_match_count = 0
                timestamp_match_count = 0
                
                for req in traffic_items:
                    req_time = req.get('timestamp', 0)
                    
                    # Skip if request is from warmup period (by timestamp)
                    if req_time < self.warmup_end_time:
                        blacklisted_count += 1
                        timestamp_match_count += 1
                        continue
                    
                    # Skip if matches warmup patterns (URL or content signature)
                    if self._is_warmup_duplicate(req):
                        blacklisted_count += 1
                        # Determine which rule matched for logging
                        url = req.get('url', '')
                        base_url = url.split('?')[0]
                        if url in self.warmup_blacklist_urls or base_url in self.warmup_blacklist_urls:
                            url_match_count += 1
                        else:
                            signature_match_count += 1
                        continue
                    
                    filtered_items.append(req)
                
                traffic_items = filtered_items
                logger.info(f"[Blacklist] Filtered out {blacklisted_count} warmup/recurring requests")
                logger.info(f"[Blacklist]   - By timestamp: {timestamp_match_count}")
                logger.info(f"[Blacklist]   - By URL match: {url_match_count}")
                logger.info(f"[Blacklist]   - By content signature: {signature_match_count}")
                logger.info(f"[Blacklist] Remaining: {len(traffic_items)} task-specific requests")
            
            correlations = []
            unmatched_traffic = list(traffic_items)  # Track traffic not matched to any step
            
            for step_idx, step_info in self.step_traffic_map.items():
                step_traffic = []
                step_start = step_info['start_time']  # Already in milliseconds
                step_end = step_info['end_time']  # Already in milliseconds
                
                logger.debug(f"  Step {step_idx + 1} time range: {step_start} - {step_end}")
                
                for req in traffic_items:
                    req_time = req.get('timestamp', 0)
                    # Both timestamps are now in milliseconds
                    if step_start <= req_time <= step_end:
                        step_traffic.append(req)
                        if req in unmatched_traffic:
                            unmatched_traffic.remove(req)
                
                correlation = {
                    "step_index": step_idx,
                    "instruction": step_info['instruction'],
                    "start_time": step_start,
                    "end_time": step_end,
                    "request_count": len(step_traffic),
                    "requests": step_traffic
                }
                correlations.append(correlation)
                logger.info(f"  Step {step_idx + 1}: {len(step_traffic)} requests")
            
            # Log unmatched traffic for debugging
            if unmatched_traffic:
                logger.info(f"  Unmatched traffic: {len(unmatched_traffic)} requests (outside step time ranges)")
            
            correlation_file = CORRELATION_DIR / f"{self.package_name}-{self.session_timestamp}-step-correlation.json"
            correlation_file.parent.mkdir(parents=True, exist_ok=True)
            
            result = {
                "task_name": self.task_path.name,
                "package_name": self.package_name,
                "session_timestamp": self.session_timestamp,
                "total_steps": len(self.task_path.steps),
                "total_requests_original": original_count,
                "total_requests_filtered": len(traffic_items),
                "warmup_blacklist_size": len(self.warmup_blacklist_urls),
                "correlations": correlations
            }
            
            with open(correlation_file, 'w', encoding='utf-8') as f:
                json.dump(result, f, ensure_ascii=False, indent=2)
            
            logger.success(f"[OK] Correlation saved: {correlation_file}")
            return result
            
        except Exception as e:
            logger.error(f"[ERROR] Correlation failed: {e}")
            import traceback
            traceback.print_exc()
            return {"correlations": []}
    
    def analyze_privacy(self) -> Optional[dict]:
        logger.info("\n" + "=" * 60)
        logger.info("Step 5: Analyzing Privacy Data")
        logger.info("=" * 60)
        
        try:
            from privacy_analysis.privacy_analyzer import PrivacyAnalyzer
            
            correlation_file = CORRELATION_DIR / f"{self.package_name}-{self.session_timestamp}-correlation.json"
            
            if not correlation_file.exists():
                step_corr_file = CORRELATION_DIR / f"{self.package_name}-{self.session_timestamp}-step-correlation.json"
                if step_corr_file.exists():
                    with open(step_corr_file, 'r', encoding='utf-8') as f:
                        step_data = json.load(f)
                    
                    correlations = []
                    all_correlated_traffic_ids = set()
                    
                    # First, create correlations for traffic matched to steps
                    for corr in step_data.get('correlations', []):
                        for req in corr.get('requests', []):
                            traffic_id = req.get('traffic_id', '')
                            all_correlated_traffic_ids.add(traffic_id)
                            # Extract plaintext data for LLM analysis
                            if 'plaintext' not in req or not req.get('plaintext'):
                                req['plaintext'] = extract_plaintext_data(req)
                            # Build plaintext_data in the format expected by LLM analyzer
                            plaintext_data = _build_plaintext_data([req])
                            correlations.append({
                                "event": {
                                    "eventId": f"step_{corr['step_index']}_{traffic_id}",
                                    "eventType": "autoglm_step",
                                    "pageName": corr.get('instruction', 'Unknown step')[:50],
                                    "timestamp": req.get('timestamp', 0)
                                },
                                "requests": [req],
                                "plaintext_data": plaintext_data,
                                "request_count": 1
                            })
                    
                    # If no correlations were created, load all traffic from the filtered file
                    # This ensures privacy analysis runs even when time-based matching fails
                    if not correlations:
                        logger.warning("[WARN] No time-matched correlations found, loading all traffic for analysis")
                        app_name = self.package_name.split('.')[-1]
                        traffic_file = TRAFFIC_FILTERED_DIR / f"{self.package_name}-{app_name}-{self.session_timestamp}-simple.json"
                        
                        if not traffic_file.exists():
                            pattern = f"{self.package_name}-*-{self.session_timestamp}-simple.json"
                            matches = list(TRAFFIC_FILTERED_DIR.glob(pattern))
                            if matches:
                                traffic_file = matches[0]
                        
                        if traffic_file.exists():
                            with open(traffic_file, 'r', encoding='utf-8') as f:
                                traffic_data = json.load(f)
                            
                            traffic_items = traffic_data.get('traffic', [])
                            logger.info(f"Loading {len(traffic_items)} traffic items for privacy analysis")
                            
                            for idx, req in enumerate(traffic_items):
                                traffic_id = req.get('traffic_id', f'req_{idx}')
                                # Extract plaintext data for LLM analysis
                                if 'plaintext' not in req or not req.get('plaintext'):
                                    req['plaintext'] = extract_plaintext_data(req)
                                # Build plaintext_data in the format expected by LLM analyzer
                                plaintext_data = _build_plaintext_data([req])
                                correlations.append({
                                    "event": {
                                        "eventId": f"session_{self.session_timestamp}_{traffic_id}",
                                        "eventType": "autoglm_session",
                                        "pageName": f"AutoGLM Session - {self.task_path.name}",
                                        "timestamp": req.get('timestamp', 0)
                                    },
                                    "requests": [req],
                                    "plaintext_data": plaintext_data,
                                    "request_count": 1
                                })
                    
                    total_requests = step_data.get('total_requests', len(correlations))
                    full_correlation = {
                        "metadata": {
                            "total_correlations": len(correlations),
                            "total_requests": total_requests,
                            "mode": "autoglm_step"
                        },
                        "correlations": correlations
                    }
                    
                    logger.info(f"Created {len(correlations)} correlations for privacy analysis")
                    
                    with open(correlation_file, 'w', encoding='utf-8') as f:
                        json.dump(full_correlation, f, ensure_ascii=False, indent=2)
            
            if not correlation_file.exists():
                logger.error(f"[ERROR] Correlation file not found: {correlation_file}")
                return None
            
            analyzer = PrivacyAnalyzer(
                delay_seconds=1.0,
                session_timestamp=self.session_timestamp,
                device_info=self.device_info
            )
            
            analyzer.analyze_file(correlation_file)
            report = analyzer.generate_report(self.package_name)
            
            logger.success("[OK] Privacy analysis completed")
            return report
            
        except Exception as e:
            logger.error(f"[ERROR] Privacy analysis failed: {e}")
            import traceback
            traceback.print_exc()
            return None
    
    def run_complete_pipeline(self) -> bool:
        logger.info("\n" + "=" * 80)
        logger.info("[Start] VIGIL: Visual Intent-Guided Inconsistency Locator")
        logger.info("=" * 80)
        logger.info(f"[Task] {self.task_path.name}: {self.task_path.description}")
        logger.info(f"[Package] {self.package_name}")
        logger.info(f"[Steps] {len(self.task_path.steps)}")
        logger.info("=" * 80)
        
        try:
            self.extract_device_info()
            
            if not self.start_mitmproxy():
                logger.error("[ERROR] Pipeline aborted: mitmproxy failed")
                return False
            
            # Warmup phase: collect baseline traffic before task execution
            if self.warmup_seconds > 0:
                if not self.launch_app_for_warmup():
                    logger.warning("[WARN] App launch for warmup failed, continuing anyway")
                
                self.warmup_blacklist_urls = self.collect_warmup_traffic()
                logger.info(f"[Warmup] Collected {len(self.warmup_blacklist_urls)} URLs as dynamic blacklist")
            
            step_results = self.execute_all_steps()
            
            self.stop_mitmproxy()
            
            if not self.filter_traffic():
                logger.warning("[WARN] Traffic filtering incomplete")
            
            correlation = self.correlate_traffic_with_steps()
            
            report = self.analyze_privacy()
            
            results_file = self.output_dir / "pipeline_results.json"
            pipeline_results = {
                "task": self.task_path.to_dict(),
                "session_timestamp": self.session_timestamp,
                "step_results": step_results,
                "correlation_summary": {
                    "total_requests": correlation.get('total_requests', 0),
                    "steps_with_traffic": sum(1 for c in correlation.get('correlations', []) if c.get('request_count', 0) > 0)
                },
                "privacy_summary": report.get('metadata', {}) if report else None
            }
            
            with open(results_file, 'w', encoding='utf-8') as f:
                json.dump(pipeline_results, f, ensure_ascii=False, indent=2)
            
            logger.info("\n" + "=" * 80)
            logger.success("[Success] Pipeline Completed!")
            logger.info("=" * 80)
            logger.info(f"Results: {results_file}")
            
            if report:
                privacy_manifest_file = PRIVACY_ANALYSIS_DIR / f"{self.package_name}-{self.session_timestamp}-privacy_manifest.json"
                logger.info(f"Privacy report: {privacy_manifest_file}")
            
            return True
            
        except KeyboardInterrupt:
            logger.warning("\n[WARN] Pipeline interrupted")
            self.stop_mitmproxy()
            return False
        except Exception as e:
            logger.error(f"\n[ERROR] Pipeline failed: {e}")
            import traceback
            traceback.print_exc()
            self.stop_mitmproxy()
            return False


def main():
    import argparse
    
    parser = argparse.ArgumentParser(
        description='VIGIL - Visual Intent-Guided Inconsistency Locator for HarmonyOS apps',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    parser.add_argument('--config', '-c', required=True, help='Task path config file (JSON)')
    parser.add_argument('--ip', required=True, help='Computer IP for proxy')
    parser.add_argument('--apikey', default=os.environ.get('ZHIPU_API_KEY', ''), help='Zhipu BigModel API key (or set ZHIPU_API_KEY env var)')
    parser.add_argument('--base-url', default='https://open.bigmodel.cn/api/paas/v4')
    parser.add_argument('--model', default='autoglm-phone')
    parser.add_argument('--device-type', default='hdc', choices=['adb', 'hdc'])
    parser.add_argument('--output', '-o', help='Output directory')
    parser.add_argument('--warmup', type=int, default=60, help='Warmup period in seconds (default: 60, 0 to disable)')
    parser.add_argument('--create-example', action='store_true', help='Create example config file')
    
    args = parser.parse_args()
    
    logger.remove()
    logger.add(
        sys.stderr,
        format="<green>{time:HH:mm:ss}</green> | <level>{level: <8}</level> | <level>{message}</level>",
        level="INFO",
        colorize=True
    )
    
    if args.create_example:
        from autoglm_privacy.config import create_example_config
        example_file = Path(args.config)
        create_example_config(example_file)
        return
    
    if not args.apikey:
        logger.error("API key is required. Use --apikey or set ZHIPU_API_KEY environment variable")
        sys.exit(1)
    
    config_file = Path(args.config)
    task_path = load_task_path(config_file)
    
    if not task_path:
        logger.error(f"Failed to load config: {config_file}")
        logger.info("Use --create-example to create an example config file")
        sys.exit(1)
    
    output_dir = Path(args.output) if args.output else None
    
    controller = VigilController(
        task_path=task_path,
        computer_ip=args.ip,
        api_key=args.apikey,
        base_url=args.base_url,
        model=args.model,
        device_type=args.device_type,
        output_dir=output_dir,
        warmup_seconds=args.warmup
    )
    
    success = controller.run_complete_pipeline()
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
