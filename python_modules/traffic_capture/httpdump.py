"""
mitmproxy Traffic Capture Plugin

"""
import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path

# Add parent directory to path to import config
sys.path.insert(0, str(Path(__file__).parent.parent))

from mitmproxy import ctx, http, io as mitmio


class VigilTrafficCapture:
    """
    VIGIL traffic capture plugin for HarmonyOS apps
    
    Features:
    1. Capture HTTP/HTTPS requests and responses
    2. Real-time traffic data saving
    3. Save raw binary traffic (for deep analysis)
    4. Auto-format JSON output
    """
    
    def __init__(self):
        self.pkg_name = ""
        self.app_name = ""
        self.traffic_items = []
        self.output_dir = None
        self.simple_traffic_file = None
        self.raw_traffic_file = None
        
    def load(self, loader):
        """
        Load mitmproxy configuration options
        """
        loader.add_option(
            name="pkg_name",
            typespec=str,
            default="",
            help="HarmonyOS app package name (e.g., com.example.app)"
        )
        
        loader.add_option(
            name="app_name",
            typespec=str,
            default="",
            help="App name, for file naming (e.g., myapp)"
        )
        
        loader.add_option(
            name="session_timestamp",
            typespec=str,
            default="",
            help="Session timestamp, to distinguish different runs (e.g., 20251126_092100)"
        )
        
    def running(self):
        """
        Called when mitmproxy starts
        Initialize output file paths
        """
        # Get configuration from command line arguments
        self.pkg_name = ctx.options.pkg_name if ctx.options.pkg_name else "unknown"
        self.app_name = ctx.options.app_name if ctx.options.app_name else "app"
        self.session_timestamp = ctx.options.session_timestamp if ctx.options.session_timestamp else ""
        
        # Set output directory (relative to project root)
        project_root = Path(__file__).parent.parent.parent
        self.output_dir = project_root / "output" / "traffic"
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
        # Set output file paths (with timestamp to avoid overwriting)
        if self.session_timestamp:
            self.simple_traffic_file = self.output_dir / f"{self.pkg_name}-{self.app_name}-{self.session_timestamp}-simple.json"
            self.raw_traffic_file = self.output_dir / f"{self.pkg_name}-{self.app_name}-{self.session_timestamp}-raw.bin"
        else:
            self.simple_traffic_file = self.output_dir / f"{self.pkg_name}-{self.app_name}-simple.json"
            self.raw_traffic_file = self.output_dir / f"{self.pkg_name}-{self.app_name}-raw.bin"
        
        # Clear old files (if exist)
        if self.simple_traffic_file.exists():
            self.simple_traffic_file.unlink()
        if self.raw_traffic_file.exists():
            self.raw_traffic_file.unlink()
        
        # Create empty JSON file immediately so warmup phase can read it
        self._write_empty_traffic_file()
            
        ctx.log.info(f"[VIGIL] Starting traffic capture")
        ctx.log.info(f"[VIGIL] Package: {self.pkg_name}")
        ctx.log.info(f"[VIGIL] App name: {self.app_name}")
        ctx.log.info(f"[VIGIL] Timestamp: {self.session_timestamp}")
        ctx.log.info(f"[VIGIL] Output dir: {self.output_dir}")
    
    def _write_empty_traffic_file(self):
        """Create initial empty traffic JSON file"""
        if not self.simple_traffic_file:
            return
        try:
            traffic_json = {
                "package_name": self.pkg_name,
                "app_name": self.app_name,
                "total_requests": 0,
                "images_captured": 0,
                "capture_time": datetime.now().isoformat(),
                "traffic": []
            }
            with open(self.simple_traffic_file, "w", encoding="utf-8") as f:
                json.dump(traffic_json, f, indent=4, ensure_ascii=False)
        except Exception as e:
            ctx.log.error(f"[VIGIL] Create empty file failed: {e}")
        
    def request(self, flow: http.HTTPFlow):
        """
        Capture HTTP request
        
        Args:
            flow: mitmproxy's HTTPFlow object
        """
        # Extract request basic info
        flow_id = flow.id
        flow_url = flow.request.url
        
        # Extract query parameters
        query_dict = {}
        for k, v in flow.request.query.items():
            query_dict[k] = v
            
        # Decode request content
        request_content = self._decode_content(flow.request.content)
        
        # Extract request headers
        headers_dict = {}
        for k, v in flow.request.headers.items():
            headers_dict[k] = v
            
        # Build traffic record (referencing WhisperCatcher's data structure)
        flow_item = self._create_traffic_item(
            package_name=self.pkg_name,
            traffic_id=flow_id,
            url=flow_url,
            method=flow.request.method,
            headers=headers_dict,
            query=query_dict,
            content=request_content
        )
        
        # Save to memory list
        self.traffic_items.append(flow_item)
        
        # Log output
        ctx.log.info(f"[REQUEST] {flow.request.method} {flow_url}")
        
    def response(self, flow: http.HTTPFlow):
        """
        Capture HTTP response
        
        Args:
            flow: mitmproxy's HTTPFlow object
        """
        # Save raw binary traffic (includes request and response)
        # This is useful for subsequent deep analysis
        if self.raw_traffic_file:
            with open(self.raw_traffic_file, "ab") as f:
                writer = mitmio.FlowWriter(f)
                writer.add(flow)
        
        # Check if it's an image response
        content_type_raw = flow.response.headers.get("content-type", "").lower()
        # Extract primary MIME type (handle comma-separated values like "image/jpeg,image/pjpeg")
        content_type = content_type_raw.split(',')[0].strip()
        if any(img_type in content_type for img_type in ["image/", "jpeg", "jpg", "png", "gif", "webp", "bmp"]):
            # Find corresponding request record (precise match using flow.id)
            flow_id = flow.id
            
            # Find corresponding request record in traffic_items and update
            for item in self.traffic_items:
                if item.get('traffic_id') == flow_id:
                    # Save response body (image data)
                    try:
                        import base64
                        response_body = flow.response.content
                        if response_body:
                            # Convert to Base64 for easier subsequent processing
                            base64_data = base64.b64encode(response_body).decode('utf-8')
                            item['response_body'] = f"data:{content_type};base64,{base64_data}"
                            item['response_body_size'] = len(response_body)
                            item['content_type'] = content_type
                            ctx.log.info(f"[IMAGE] Captured {content_type} ({len(response_body)} bytes): {item['url'][:80]}")
                            
                            # Write to file immediately (prevent data loss if process is forcefully terminated)
                            self._write_traffic_to_file()
                    except Exception as e:
                        ctx.log.error(f"[IMAGE] Failed to capture image: {e}")
                    break
                
        # Log output
        ctx.log.info(f"[RESPONSE] {flow.response.status_code} {flow.request.url}")
        
        # Write to file after every response for real-time availability
        self._write_traffic_to_file()
        
    def _write_traffic_to_file(self):
        """Write traffic data to JSON file (real-time update)"""
        if not self.simple_traffic_file:
            return
            
        if not self.traffic_items:
            return
            
        try:
            # Count images
            image_count = sum(1 for item in self.traffic_items if 'response_body' in item)
            
            # Wrap into standard JSON format
            traffic_json = {
                "package_name": self.pkg_name,
                "app_name": self.app_name,
                "total_requests": len(self.traffic_items),
                "images_captured": image_count,
                "capture_time": datetime.now().isoformat(),
                "traffic": self.traffic_items
            }
            
            # Write formatted JSON
            with open(self.simple_traffic_file, "w", encoding="utf-8") as f:
                json.dump(traffic_json, f, indent=4, ensure_ascii=False)
                
        except Exception as e:
            ctx.log.error(f"[VIGIL] Write file failed: {e}")
    
    def done(self):
        """
        Called when mitmproxy exits
        Format and save final JSON file (including request and response data)
        """
        if not self.simple_traffic_file:
            ctx.log.warn("[VIGIL] No output file path")
            return
            
        if not self.traffic_items:
            ctx.log.warn("[VIGIL] No traffic data captured")
            return
            
        try:
            # Final write
            self._write_traffic_to_file()
            
            # Statistics
            image_count = sum(1 for item in self.traffic_items if 'response_body' in item)
            
            ctx.log.info(f"[VIGIL] Traffic capture completed")
            ctx.log.info(f"[VIGIL] Total requests: {len(self.traffic_items)}")
            ctx.log.info(f"[VIGIL] Images captured: {image_count}")
            ctx.log.info(f"[VIGIL] Saved to: {self.simple_traffic_file}")
            
        except Exception as e:
            ctx.log.error(f"[VIGIL] Format output failed: {e}")
            import traceback
            ctx.log.error(traceback.format_exc())
            
    def _decode_content(self, content: bytes) -> str:
        """
                Safely decode request content
        
        Args:
            content: Byte content
            
        Returns:
            Decoded string
        """
        if not content:
            return ""
            
        # Try UTF-8 decoding
        try:
            return content.decode("utf-8")
        except UnicodeDecodeError:
            pass
            
        # Try Latin-1 decoding
        try:
            return content.decode("latin-1")
        except UnicodeDecodeError:
            pass
            
        # If all fail, return hex representation
        return f"RAW_CONTENT_{content.hex()}"
        
    def _create_traffic_item(self, package_name, traffic_id, url, method, headers, query, content):
        """
                Create standardized traffic record
        
        Returns:
            Traffic record dictionary
        """
        return {
            "package_name": package_name,
            "traffic_id": traffic_id,
            "timestamp": int(time.time() * 1000),  # Millisecond timestamp
            "time_str": datetime.now().isoformat(),
            "url": url,
            "request_method": method,
            "headers": headers,
            "query": query,
            "content": content,
            "log": ""
        }
        
    def _append_to_file(self, item: dict):
        """
                Append traffic record to file in real-time
        
        Args:
            item: Traffic record dictionary
        """
        if not self.simple_traffic_file:
            return
            
        try:
            with open(self.simple_traffic_file, "a", encoding="utf-8") as f:
                json.dump(item, f, indent=4, ensure_ascii=False)
                f.write(",\n")
        except Exception as e:
            ctx.log.error(f"[HarmonyTrafficCapture] File write failed: {e}")


# mitmproxy plugin registration
# Must export addons list
addons = [VigilTrafficCapture()]
