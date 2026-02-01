"""
LLM Privacy Data Inference Module
"""
import json
import os
import re
import time
from pathlib import Path
from typing import Dict, List, Optional, Any
from loguru import logger
import sys

sys.path.insert(0, str(Path(__file__).parent.parent))
from config import LLM_CONFIG_FILE, PRIVACY_CATEGORIES
from traffic_capture.content_decoder import ContentDecoder

try:
    from openai import OpenAI
except ImportError:
    logger.error("openai package not installed. Run: pip install openai")
    sys.exit(1)


# Create global decoder instance
_content_decoder = ContentDecoder()


class PrivacyLLM:
    """LLM Privacy Data Analyzer"""
    
    def __init__(self, config_file: Optional[Path] = None, device_info_extractor=None):
        """
        Initialize LLM client
        
        Args:
            config_file: LLM config file path
            device_info_extractor: Device info extractor (optional, for static matching)
        """
        config_file = config_file or LLM_CONFIG_FILE
        
        if not config_file.exists():
            raise FileNotFoundError(f"LLM config file not found: {config_file}")
        
        try:
            self.config = json.loads(config_file.read_text(encoding='utf-8'))
        except Exception as e:
            raise ValueError(f"Failed to load LLM config: {e}")
        
        # Validate config
        if self.config.get('api_key', '').startswith('YOUR_API_KEY'):
            raise ValueError("Please set a valid API key in llm_config.json")
        
        # Create client
        self.client = OpenAI(
            api_key=self.config['api_key'],
            base_url=self.config.get('base_url', 'https://api.openai.com/v1')
        )
        
        self.model = self.config['model']
        self.temperature = self.config.get('temperature', 0.3)
        self.max_tokens = self.config.get('max_tokens', 4000)
        self.timeout = self.config.get('timeout', 60)
        
        logger.info(f"LLM initialized: {self.model}")
        
        # Initialize vision model (using singleton, lazy initialization)
        self.vision_llm = None
        
        # Device info extractor (for static matching)
        self.device_info_extractor = device_info_extractor
        
        self.session_output_dir: Optional[Path] = None
        
    def set_device_info_extractor(self, extractor):
        """
        Set device info extractor
        
        Args:
            extractor: DeviceInfoExtractor instance
        """
        self.device_info_extractor = extractor
        if extractor and extractor.match_patterns:
            logger.info(f"[Link] Device info extractor set with {len(extractor.match_patterns)} match patterns")
    
    def set_session_output_dir(self, output_dir: Path):
        self.session_output_dir = output_dir
        output_dir.mkdir(parents=True, exist_ok=True)
        logger.info(f"[Output] Session output directory: {output_dir}")
        
    def _init_vision_llm(self):
        """
        Lazy initialize vision model (using singleton pattern)
        
        Returns:
            VisionLLM singleton instance
        """
        if self.vision_llm is None:
            try:
                from privacy_analysis.vision_llm import get_vision_llm
                self.vision_llm = get_vision_llm()
                logger.debug("[Link] Using VisionLLM singleton instance")
            except Exception as e:
                logger.warning(f"Failed to initialize VisionLLM: {e}")
                self.vision_llm = None
        return self.vision_llm
    
    # ============= Static Privacy Keyword Matching Rules =============
    # Static pattern matching based on field names/parameter names for quick identification
    PRIVACY_KEYWORD_PATTERNS = {
        # Device identifiers
        'device_id': ('DeviceID', 'high'),
        'deviceid': ('DeviceID', 'high'),
        'device-id': ('DeviceID', 'high'),
        'udid': ('UDID', 'high'),
        'imei': ('IMEI', 'high'),
        'imsi': ('IMSI', 'high'),
        'oaid': ('OAID', 'high'),
        'idfa': ('IDFA', 'high'),
        'idfv': ('IDFV', 'high'),
        'android_id': ('AndroidID', 'high'),
        'androidid': ('AndroidID', 'high'),
        'mac': ('MAC Address', 'medium'),
        'mac_address': ('MAC Address', 'high'),
        'macaddress': ('MAC Address', 'high'),
        'serial': ('Serial Number', 'medium'),
        'serial_number': ('Serial Number', 'high'),
        'serialno': ('Serial Number', 'high'),
        
        # Geolocation
        'latitude': ('Precise Location (Latitude)', 'high'),
        'lat': ('Precise Location (Latitude)', 'medium'),
        'longitude': ('Precise Location (Longitude)', 'high'),
        'lng': ('Precise Location (Longitude)', 'medium'),
        'lon': ('Precise Location (Longitude)', 'medium'),
        'location': ('Location', 'medium'),
        'geo': ('Location', 'medium'),
        'gps': ('GPS Location', 'high'),
        'city': ('Coarse Location (City)', 'medium'),
        'country': ('Coarse Location (Country)', 'low'),
        'province': ('Coarse Location (Province)', 'medium'),
        'region': ('Coarse Location (Region)', 'low'),
        'address': ('Address', 'medium'),
        
        # User information
        'phone': ('Phone Number', 'high'),
        'mobile': ('Phone Number', 'high'),
        'tel': ('Phone Number', 'medium'),
        'telephone': ('Phone Number', 'high'),
        'email': ('Email Address', 'high'),
        'mail': ('Email Address', 'medium'),
        'username': ('Username', 'high'),
        'user_name': ('Username', 'high'),
        'user_id': ('UserID', 'high'),
        'userid': ('UserID', 'high'),
        'uid': ('UserID', 'medium'),
        'account': ('Account', 'medium'),
        'account_id': ('AccountID', 'high'),
        'name': ('Name', 'low'),
        'real_name': ('Real Name', 'high'),
        'realname': ('Real Name', 'high'),
        'nickname': ('Nickname', 'medium'),
        'nick_name': ('Nickname', 'medium'),
        
        # Sensitive data
        'password': ('Password', 'high'),
        'passwd': ('Password', 'high'),
        'pwd': ('Password', 'medium'),
        'token': ('Auth Token', 'high'),
        'access_token': ('Access Token', 'high'),
        'refresh_token': ('Refresh Token', 'high'),
        'session': ('Session ID', 'medium'),
        'session_id': ('Session ID', 'high'),
        'sessionid': ('Session ID', 'high'),
        'cookie': ('Cookie', 'medium'),
        'auth': ('Authentication', 'medium'),
        'authorization': ('Authorization', 'high'),
        'api_key': ('API Key', 'high'),
        'apikey': ('API Key', 'high'),
        
        # Network information
        'ip': ('IP Address', 'medium'),
        'ip_address': ('IP Address', 'high'),
        'ipaddress': ('IP Address', 'high'),
        'client_ip': ('IP Address', 'high'),
        'remote_ip': ('IP Address', 'high'),
        'wifi': ('WiFi Info', 'medium'),
        'ssid': ('WiFi SSID', 'high'),
        'bssid': ('WiFi BSSID', 'high'),
        
        # Device information
        'model': ('Device Model', 'medium'),
        'device_model': ('Device Model', 'high'),
        'brand': ('Brand/OemName', 'medium'),
        'manufacturer': ('Manufacturer', 'medium'),
        'os_version': ('OperatingSystem Version', 'high'),
        'osversion': ('OperatingSystem Version', 'high'),
        'system_version': ('OperatingSystem Version', 'high'),
        'app_version': ('App Version', 'medium'),
        'appversion': ('App Version', 'medium'),
        'version': ('Version', 'low'),
        'resolution': ('Device Resolution', 'medium'),
        'screen': ('Screen Info', 'low'),
        
        # Tracking and analytics
        'tracking_id': ('Tracking ID', 'high'),
        'trackingid': ('Tracking ID', 'high'),
        'trace_id': ('Trace ID', 'medium'),
        'traceid': ('Trace ID', 'medium'),
        'request_id': ('Request ID', 'low'),
        'requestid': ('Request ID', 'low'),
        'click_id': ('Click ID', 'medium'),
        'campaign_id': ('Campaign ID', 'medium'),
        'ad_id': ('Advertising ID', 'high'),
        'adid': ('Advertising ID', 'high'),
    }
    
    def _match_privacy_keywords(self, plaintext: Dict) -> List[Dict]:
        """
        Keyword-based static privacy matching
        
        Quickly identify common privacy types based on field names/parameter names without calling LLM
        
        Args:
            plaintext: Plaintext data dictionary
            
        Returns:
            List of matched privacy data
        """
        matched = []
        matched_keys = set()  # Avoid duplicates
        
        def check_key(key: str, value: Any, location: str):
            """Check if key name matches privacy keywords"""
            if not isinstance(key, str):
                return
            
            key_lower = key.lower()
            
            # Exact match
            if key_lower in self.PRIVACY_KEYWORD_PATTERNS:
                privacy_type, confidence = self.PRIVACY_KEYWORD_PATTERNS[key_lower]
                match_key = f"{location}.{key}"
                
                if match_key not in matched_keys:
                    matched_keys.add(match_key)
                    
                    # Get sample value (masked)
                    value_sample = self._mask_value(value)
                    
                    matched.append({
                        "data_type": privacy_type,
                        "value_sample": value_sample,
                        "collection_point": f"{location} (key: '{key}')",
                        "purpose": "Unknown",
                        "purpose_detail": f"Detected via keyword matching on field name '{key}'",
                        "data_recipient": "Unknown",
                        "confidence": confidence,
                        "matched_by": "static_keyword"
                    })
                    return
            
            # Partial match (key name contains privacy keyword)
            for pattern, (privacy_type, confidence) in self.PRIVACY_KEYWORD_PATTERNS.items():
                if len(pattern) >= 4 and pattern in key_lower:  # At least 4 characters
                    match_key = f"{location}.{key}"
                    
                    if match_key not in matched_keys:
                        matched_keys.add(match_key)
                        
                        value_sample = self._mask_value(value)
                        
                        # Partial match lowers confidence
                        adjusted_confidence = 'medium' if confidence == 'high' else 'low'
                        
                        matched.append({
                            "data_type": privacy_type,
                            "value_sample": value_sample,
                            "collection_point": f"{location} (key: '{key}' contains '{pattern}')",
                            "purpose": "Unknown",
                            "purpose_detail": f"Detected via partial keyword matching",
                            "data_recipient": "Unknown",
                            "confidence": adjusted_confidence,
                            "matched_by": "static_keyword_partial"
                        })
                        break  # Only match first one
        
        def search_dict(d: Dict, location: str):
            """Recursively search dictionary"""
            for key, value in d.items():
                check_key(key, value, location)
                
                if isinstance(value, dict):
                    search_dict(value, f"{location}.{key}")
                elif isinstance(value, list):
                    for i, item in enumerate(value):
                        if isinstance(item, dict):
                            search_dict(item, f"{location}.{key}[{i}]")
        
        # Search query parameters
        if plaintext.get('query_params'):
            for key, values in plaintext['query_params'].items():
                check_key(key, values, "query_param")
                if isinstance(values, dict):
                    search_dict(values, f"query_param.{key}")
        
        # Search headers (only check specific key headers)
        if plaintext.get('headers'):
            privacy_header_keys = ['user-agent', 'authorization', 'cookie', 'x-device-id', 
                                   'x-request-id', 'x-client-id', 'x-user-id', 'x-token']
            for key, values in plaintext['headers'].items():
                if any(pk in key.lower() for pk in privacy_header_keys):
                    check_key(key, values, "header")
        
        # Search POST data
        if plaintext.get('post_data'):
            for i, data in enumerate(plaintext['post_data']):
                if isinstance(data, dict):
                    search_dict(data, f"post_data[{i}]")
        
        # Search decoded bodies
        if plaintext.get('decoded_bodies'):
            for i, data in enumerate(plaintext['decoded_bodies']):
                if isinstance(data, dict):
                    search_dict(data, f"decoded_body[{i}]")
        
        return matched
    
    def _mask_value(self, value: Any) -> str:
        """Mask sensitive values"""
        if value is None:
            return "[null]"
        
        value_str = str(value)
        
        # Truncate long values
        if len(value_str) > 100:
            value_str = value_str[:50] + "..." + value_str[-20:]
        
        # Mask phone numbers (11 digits)
        if re.match(r'^\d{11}$', value_str):
            return value_str[:3] + "****" + value_str[-4:]
        
        # Mask email
        if '@' in value_str and '.' in value_str:
            parts = value_str.split('@')
            if len(parts[0]) > 2:
                return parts[0][:2] + "***@" + parts[1]
        
        # Mask long strings (possibly tokens etc.)
        if len(value_str) > 20 and re.match(r'^[a-zA-Z0-9_-]+$', value_str):
            return value_str[:8] + "..." + value_str[-4:]
        
        return value_str
    
    def _match_device_info_in_plaintext(self, plaintext: Dict) -> List[Dict]:
        """
        Match device info in plaintext data
        
        Args:
            plaintext: Plaintext data dictionary
            
        Returns:
            List of matched privacy data
        """
        if not self.device_info_extractor or not self.device_info_extractor.match_patterns:
            return []
        matched = []
        matched_values = set()  # Avoid duplicates
        
        def search_in_value(value, location: str):
           # Helper function: search for device info matches in value"""
            if isinstance(value, str):
                # Match against device info extractor patterns
                match = self.device_info_extractor.match_value(value)
                if match and value not in matched_values:
                    matched_values.add(value)
                    matched.append({
                        "data_type": match['privacy_type'],
                        "value_sample": value,
                        "collection_point": location,
                        "purpose": "Unknown",
                        "purpose_detail": f"Device {match['field_name']} detected via static matching",
                        "data_recipient": "Unknown",
                        "confidence": match['confidence'],
                        "matched_by": "static_device_info"
                    })
                else:
                    # Substring match
                    for pattern, info in self.device_info_extractor.match_patterns.items():
                        if len(pattern) >= 6 and pattern in value and pattern not in matched_values:
                            matched_values.add(pattern)
                            matched.append({
                                "data_type": info['privacy_type'],
                                "value_sample": pattern,
                                "collection_point": f"{location} (substring match)",
                                "purpose": "Unknown",
                                "purpose_detail": f"Device {info['field_name']} detected via static matching",
                                "data_recipient": "Unknown",
                                "confidence": "medium" if info['confidence'] == 'high' else 'low',
                                "matched_by": "static_device_info"
                            })
            elif isinstance(value, list):
                for i, item in enumerate(value):
                    search_in_value(item, f"{location}[{i}]")
            elif isinstance(value, dict):
                for k, v in value.items():
                    search_in_value(v, f"{location}.{k}")
        
        # Search query parameters
        if plaintext.get('query_params'):
            for key, values in plaintext['query_params'].items():
                search_in_value(values, f"query_param '{key}'")
        
        # Search headers
        if plaintext.get('headers'):
            for key, values in plaintext['headers'].items():
                search_in_value(values, f"header '{key}'")
        
        # Search POST data
        if plaintext.get('post_data'):
            for i, data in enumerate(plaintext['post_data']):
                search_in_value(data, f"post_data[{i}]")
        
        # Search decoded bodies
        if plaintext.get('decoded_bodies'):
            for i, data in enumerate(plaintext['decoded_bodies']):
                search_in_value(data, f"decoded_body[{i}]")
        
        return matched
    
    def _analyze_screenshot(self, screenshot_path: str) -> Optional[Dict]:
        """
        Use vision model to analyze screenshot
        
        Args:
            screenshot_path: Screenshot path
            
        Returns:
            Screenshot analysis result
        """
        if not screenshot_path:
            return None
            
        from pathlib import Path
        if not Path(screenshot_path).exists():
            logger.warning(f"Screenshot not found: {screenshot_path}")
            return None
            
        vlm = self._init_vision_llm()
        if vlm is None:
            return None
            
        try:
            result = vlm.analyze_screenshot(screenshot_path)
            return result
        except Exception as e:
            logger.warning(f"Screenshot analysis failed: {e}")
            return None
    
    def _analyze_image_responses(self, requests: List[Dict]) -> List[Dict]:
        """
        Analyze image responses in traffic, extract privacy-related information
        
        Args:
            requests: Traffic request list
            
        Returns:
            Image analysis result list
        """
        results = []
        
        for req in requests:
            response_body = req.get('response_body', '')
            if not response_body or not response_body.startswith('data:image'):
                continue
            
            url = req.get('url', '')
            
            # Use VisionLLM to analyze image
            vlm = self._init_vision_llm()
            if vlm is None:
                # If no VisionLLM, only record that image exists but cannot analyze
                results.append({
                    'url': url,
                    'description': '[Image detected but VisionLLM not available for analysis]',
                    'text_content': None,
                    'privacy_elements': []
                })
                continue
            
            try:
                # Extract Base64 data and media type from data URL
                # Format: data:image/jpeg;base64,/9j/4AAQ...
                if ',' not in response_body:
                    continue
                
                header_part, base64_data = response_body.split(',', 1)
                
                # Extract media type (e.g. image/jpeg, image/png)
                media_type = "image/jpeg"  # Default
                if header_part.startswith('data:'):
                    type_part = header_part[5:]  # Remove "data:"
                    if ';' in type_part:
                        media_type = type_part.split(';')[0]
                
                # Already a simple structure, convert directly
                analysis = vlm.analyze_image_for_privacy(base64_data, media_type=media_type)
                
                if analysis and analysis.get('success', False):
                    results.append({
                        'url': url,
                        'description': analysis.get('description', ''),
                        'text_content': analysis.get('extracted_text', ''),
                        'privacy_elements': analysis.get('privacy_concerns', []),
                        'has_privacy': analysis.get('has_privacy', False)
                    })
                    
            except Exception as e:
                logger.warning(f"Failed to analyze image from {url[:50]}...: {e}")
                continue
        
        return results
        
    def _deduplicate_plaintext_data(self, plaintext: Dict) -> Dict:
        """
        Deduplicate plaintext data
        
        Args:
            plaintext: Original plaintext data dictionary
            
        Returns:
            Deduplicated plaintext data dictionary
        """
        deduped = {}
        
        # Process URLs - deduplicate
        if plaintext.get('urls'):
            urls = plaintext['urls']
            if isinstance(urls, list):
                deduped['urls'] = list(set(urls))
            else:
                deduped['urls'] = urls
        
        # Process query_params - deduplicate values list for each key
        if plaintext.get('query_params'):
            query_params = plaintext['query_params']
            deduped_params = {}
            for key, values in query_params.items():
                if isinstance(values, list):
                    # Deduplicate, preserve order
                    seen = set()
                    unique_values = []
                    for v in values:
                        v_str = str(v) if not isinstance(v, str) else v
                        if v_str not in seen:
                            seen.add(v_str)
                            unique_values.append(v)
                    deduped_params[key] = unique_values if len(unique_values) > 1 else unique_values[0] if unique_values else None
                else:
                    deduped_params[key] = values
            deduped['query_params'] = deduped_params
        
        # Process headers - deduplicate values list for each key
        if plaintext.get('headers'):
            headers = plaintext['headers']
            deduped_headers = {}
            for key, values in headers.items():
                if isinstance(values, list):
                    seen = set()
                    unique_values = []
                    for v in values:
                        v_str = str(v) if not isinstance(v, str) else v
                        if v_str not in seen:
                            seen.add(v_str)
                            unique_values.append(v)
                    deduped_headers[key] = unique_values if len(unique_values) > 1 else unique_values[0] if unique_values else None
                else:
                    deduped_headers[key] = values
            deduped['headers'] = deduped_headers
        
        # Process post_data - deduplicate
        if plaintext.get('post_data'):
            post_data = plaintext['post_data']
            if isinstance(post_data, list):
                seen = set()
                unique_data = []
                for item in post_data:
                    item_str = json.dumps(item, sort_keys=True) if isinstance(item, (dict, list)) else str(item)
                    if item_str not in seen:
                        seen.add(item_str)
                        unique_data.append(item)
                deduped['post_data'] = unique_data
            else:
                deduped['post_data'] = post_data
        
        # Process decoded_bodies - deduplicate
        if plaintext.get('decoded_bodies'):
            # Add decoded bodies = plaintext['decoded_bodies']
            decoded_bodies = plaintext['decoded_bodies']
            if isinstance(decoded_bodies, list):
                seen = set()
                unique_bodies = []
                for item in decoded_bodies:
                    item_str = json.dumps(item, sort_keys=True) if isinstance(item, (dict, list)) else str(item)
                    if item_str not in seen:
                        seen.add(item_str)
                        unique_bodies.append(item)
                deduped['decoded_bodies'] = unique_bodies
            else:
                deduped['decoded_bodies'] = decoded_bodies
        
        return deduped
        
    def build_prompt(self, correlation: Dict, screenshot_analysis: Optional[Dict] = None, ptg_context: Optional[Dict] = None) -> str:
        """
        Build privacy analysis prompt
        
        Args:
            correlation: Correlated data (including events and traffic)
            screenshot_analysis: Screenshot analysis results (from vision model)
            ptg_context: Page Transition Graph context (from PTG parser)
            
            Prompt string
        """
        event = correlation['event']
        requests = correlation['requests']
        plaintext = correlation.get('plaintext_data', {})
        
        # Format privacy type list
        privacy_list = "\n".join([f"  - {t}" for t in PRIVACY_CATEGORIES])
        
        # Build prompt
        prompt = f"""## Role
You are a mobile application privacy analyst helping developers generate privacy manifests (privacy declarations). Your task is to identify what personal data the app collects and infer the likely purpose/usage of each data collection.

## Task
Analyze the following app runtime record (UI event + associated network requests) and:
1. Identify all privacy-sensitive data types being collected/transmitted
2. Infer the **purpose/usage** of each data collection based on context (UI page, API endpoint, request parameters, etc.)

Your output will be used to generate a privacy manifest that declares "what data is collected" and "why it is collected".

## Privacy Data Types to Identify
{privacy_list}

## Common Data Collection Purposes (for reference)
  - Analytics: App usage statistics, crash reporting, performance monitoring
  - Advertising: Ad targeting, ad attribution, marketing campaigns
  - Authentication: User login, session management, account verification
  - Personalization: Content recommendations, user preferences
  - Functionality: Core app features that require the data
  - Third-party SDK: Data collected by integrated SDKs
  - Unknown: Purpose cannot be determined from available context

## Runtime Record

### UI Event
- Event Type: {event.get('eventType', 'unknown')}
- Page Name: {event.get('pageName', 'unknown')}
- Timestamp: {event.get('timestamp', 0)}
- Event ID: {event.get('eventId', 'unknown')}
- Ability Name: {event.get('abilityName', 'unknown')}
- Bundle Name: {event.get('bundleName', 'unknown')}
"""
        
        # Add component info (if available)
        component = event.get('component')
        if component:
            prompt += f"""
### Interacted Component
- Type: {component.get('type', 'unknown')}
- Text: {component.get('text', '')}
- Bounds: {component.get('bounds', [])}
"""
        
        # Add PTG page context (if available)
        if ptg_context:
            prompt += f"""
### App Navigation Context (from Page Transition Graph)
- App Structure: {ptg_context.get('app_structure', 'Unknown')}
"""
            if ptg_context.get('navigation_summary'):
                prompt += f"- Main Navigation Flow: {ptg_context['navigation_summary']}\n"
            
            # Current page info (including semantic labels)
            if ptg_context.get('current_page'):
                current_label = ptg_context.get('current_page_label', '')
                current_type = ptg_context.get('current_page_type', '')
                if current_label:
                    prompt += f"- Current Page: {current_label} ({ptg_context['current_page']})"
                    if current_type:
                        prompt += f" - Type: {current_type}"
                    prompt += "\n"
                else:
                    prompt += f"- Current Page: {ptg_context['current_page']}\n"
            
            # Predecessor pages (supports dict list format)
            if ptg_context.get('previous_pages'):
                prev_pages = ptg_context['previous_pages']
                if prev_pages and isinstance(prev_pages[0], dict):
                    # Dict format: [{"id": "xxx", "label": "Home"}, ...]
                    prev_strs = [f"{p.get('label', 'Unknown')} ({p.get('id', '')})" for p in prev_pages]
                else:
                    # String format (backward compatible)
                    prev_strs = prev_pages
                prompt += f"- Previous Pages: {', '.join(prev_strs)}\n"
            
            # Successor pages (supports dict list format)
            if ptg_context.get('next_pages'):
                next_pages = ptg_context['next_pages']
                if next_pages and isinstance(next_pages[0], dict):
                    # Dict format: [{"id": "xxx", "label": "VideoPlayer"}, ...]
                    next_strs = [f"{p.get('label', 'Unknown')} ({p.get('id', '')})" for p in next_pages]
                else:
                    # String format (backward compatible)
                    next_strs = next_pages
                prompt += f"- Next Pages: {', '.join(next_strs)}\n"
        
        # Add screenshot analysis result (if available)
        if screenshot_analysis and not screenshot_analysis.get('error'):
            prompt += f"""
### Screenshot Analysis (by Vision Model)
- Page Type: {screenshot_analysis.get('page_type', 'unknown')}
- Page Description: {screenshot_analysis.get('page_description', '')}
- UI Elements: {', '.join(screenshot_analysis.get('ui_elements', [])[:10])}
- Text Content: {', '.join(screenshot_analysis.get('text_content', [])[:20])}
- Potential Privacy Elements: {', '.join(screenshot_analysis.get('potential_privacy', []))}
"""
        
        # ============= Optimization: only add deduplicated plaintext data summary, no longer add original request details =============
        # This can: 1) reduce prompt length 2) avoid duplicate data confusing LLM 3) save token cost
        
        # Add request count statistics (no longer show each request's details)
        prompt += f"""
### Network Traffic Summary
- Total Requests: {len(requests)}
- Unique Hosts: {len(set(req.get('host', '') for req in requests if req.get('host')))}
"""
        
        # Add deduplicated plaintext data (this is the main data source for LLM analysis)
        if plaintext and any(plaintext.values()):
            # Deduplicate plaintext data
            deduped_plaintext = self._deduplicate_plaintext_data(plaintext)
            
            prompt += "\n### Extracted Plaintext Data (deduplicated)\n"
            prompt += "The following data was extracted from all network requests. Analyze these to identify privacy-sensitive information.\n\n"
            
            # URLs summary - show all
            if deduped_plaintext.get('urls'):
                urls = deduped_plaintext['urls']
                prompt += f"**Target URLs ({len(urls)} unique):**\n"
                for url in urls:
                    prompt += f"  - {url}\n"
                prompt += "\n"
            
            # Query Parameters (deduplicated)
            if deduped_plaintext.get('query_params'):
                prompt += f"**Query Parameters:**\n```json\n{json.dumps(deduped_plaintext['query_params'], ensure_ascii=False, indent=2)}\n```\n\n"
            
            # Headers (deduplicated, only keep important ones)
            if deduped_plaintext.get('headers'):
                headers = deduped_plaintext['headers']
                # Filter out headers that may contain privacy info
                privacy_relevant_headers = {}
                privacy_header_keys = [
                    'user-agent', 'authorization', 'cookie', 'x-device-id', 
                    'x-request-id', 'x-client-id', 'x-user-id', 'x-token',
                    'x-udid', 'x-imei', 'x-oaid', 'device-id', 'device-info'
                ]
                for key, value in headers.items():
                    if any(pk in key.lower() for pk in privacy_header_keys):
                        privacy_relevant_headers[key] = value
                
                if privacy_relevant_headers:
                    prompt += f"**Key Headers (may contain device/user identifiers):**\n```json\n{json.dumps(privacy_relevant_headers, ensure_ascii=False, indent=2)}\n```\n\n"
            
            # POST Data / Request Bodies (deduplicated) - show all
            if deduped_plaintext.get('post_data'):
                post_data = deduped_plaintext['post_data']
                prompt += f"**POST Data ({len(post_data)} unique bodies):**\n"
                for i, data in enumerate(post_data, 1):
                    if isinstance(data, (dict, list)):
                        data_str = json.dumps(data, ensure_ascii=False)
                    else:
                        data_str = str(data)
                    # Truncate overly long single content
                    if len(data_str) > 2000:
                        data_str = data_str[:2000] + "... [truncated]"
                    prompt += f"  {i}. {data_str}\n"
                prompt += "\n"
            
            # Decoded Bodies (if decoded data is available) - show all
            if deduped_plaintext.get('decoded_bodies'):
                decoded = deduped_plaintext['decoded_bodies']
                prompt += f"**Decoded Request Bodies ({len(decoded)} unique):**\n"
                for i, data in enumerate(decoded, 1):
                    if isinstance(data, (dict, list)):
                        data_str = json.dumps(data, ensure_ascii=False)
                    else:
                        data_str = str(data)
                    if len(data_str) > 2000:
                        data_str = data_str[:2000] + "... [truncated]"
                    prompt += f"  {i}. {data_str}\n"
                prompt += "\n"
        else:
            prompt += "\n### Extracted Plaintext Data\nNo plaintext data extracted from network requests.\n"
        
        # ============= Check if LLM call is needed =============
        # Analyze image responses (response_body field)
        image_analysis_results = self._analyze_image_responses(requests)
        if image_analysis_results:
            prompt += "\n### Image Response Analysis (by Vision Model)\n"
            prompt += "The following images were retrieved by the app and analyzed for privacy-relevant content:\n\n"
            for i, img_result in enumerate(image_analysis_results, 1):  # show all
                prompt += f"**Image {i}:** {img_result.get('url', 'Unknown URL')}\n"
                if img_result.get('description'):
                    prompt += f"  - Description: {img_result['description']}\n"
                if img_result.get('text_content'):
                    prompt += f"  - Text in Image: {img_result['text_content']}\n"
                if img_result.get('privacy_elements'):
                    # privacy_elements is a list of dictionaries containing {type, value, confidence}
                    privacy_items = img_result['privacy_elements']
                    if isinstance(privacy_items, list) and len(privacy_items) > 0:
                        prompt += f"  - Privacy Data Found:\n"
                        for item in privacy_items:
                            if isinstance(item, dict):
                                ptype = item.get('type', 'unknown')
                                pvalue = item.get('value', '')
                                pconf = item.get('confidence', '')
                                prompt += f"    * [{ptype}] {pvalue}"
                                if pconf:
                                    prompt += f" (confidence: {pconf})"
                                prompt += "\n"
                            else:
                                prompt += f"    * {item}\n"
                if img_result.get('has_privacy'):
                    prompt += f"  - Contains Privacy Info: Yes\n"
                prompt += "\n"
        
        # Output specification
        prompt += """
## Output Requirements

Analyze the above data and return a JSON object suitable for generating a **privacy manifest**:

```json
{
  "collected_data": [
    {
      "data_type": "privacy data type (from the list above)",
      "value_sample": "example value found (masked if sensitive, e.g., 189****5303)",
      "collection_point": "where collected (e.g., query param 'username' in Request 1)",
      "purpose": "inferred purpose (Analytics/Advertising/Authentication/Personalization/Functionality/Third-party SDK/Unknown)",
      "purpose_detail": "specific explanation of why this data appears to be collected",
      "data_recipient": "who receives this data (e.g., app backend, analytics service, ad network)",
      "confidence": "high/medium/low"
    }
  ],
  "summary": {
    "total_data_types": 3,
    "purposes_identified": ["Authentication", "Analytics"],
    "brief": "Brief summary of data collection behavior observed"
  }
}
```

**Guidelines:**
1. Only include data types that are **ACTUALLY PRESENT AS PLAINTEXT VALUES** in the network traffic (URL, query params, headers, or request body)
2. Infer purpose from context: page name, API endpoint pattern, request parameters, SDK signatures
3. Mask sensitive values (e.g., phone: 189****5303, not full number)
4. If purpose cannot be determined, use "Unknown" but still report the data collection
5. If NO privacy data is found, return: `{"collected_data": [], "summary": {"total_data_types": 0, "purposes_identified": [], "brief": "No personal data collection detected"}}`

**IMPORTANT - What does NOT count as privacy data collection:**
- **IP Address**: Do NOT report IP address unless it appears as an explicit plaintext value (e.g., "ip=192.168.1.1" in query params). The fact that IP addresses are inherently transmitted for network communication does NOT count.
- **Encrypted/Encoded data**: If the request body is encrypted or Base64 encoded and cannot be decoded to reveal plaintext personal data, do NOT speculate about what might be inside.

Only report data that is **explicitly visible as plaintext** in the traffic (e.g., "device_id=xxx", "phone=138xxxx", "imei=xxx").

Focus on helping developers understand WHAT data their app collects and WHY, not on security risk assessment.
"""
        
        return prompt
        
    def analyze(self, correlation: Dict, retry: int = 2, use_vision: bool = True, ptg_context: Optional[Dict] = None) -> Dict:
        """
        Analyze a single correlation event
        
        Args:
            correlation: Correlated data
            retry: Number of retries
            use_vision: Whether to use the vision model to analyze screenshots
            ptg_context: Page Transition Graph context (optional, obtained from ptg_parser)
            
        Returns:
            Analysis result dictionary
        """
        event_id = correlation['event'].get('eventId', 'unknown')
        requests = correlation.get('requests', [])
        
        # Check if there's substantial data needing LLM analysis
        if not requests or len(requests) == 0:
            logger.info(f"[Skip] Event {event_id}: No network requests, skipping LLM analysis")
            return {
                "privacy_instances": [],
                "details": [],
                "collected_data": [],
                "summary": {
                    "total_data_types": 0,
                    "purposes_identified": [],
                    "brief": "No network requests associated with this UI event"
                },
                "skipped": True,
                "skip_reason": "no_network_requests"
            }

        # Get screenshot path: the standardized correlation structure is in event.screenshotPath
        screenshot_path = correlation.get('event', {}).get('screenshotPath')
        screenshot_analysis = None
        
        # Optional: persist prompt / raw response to disk for reproduction and auditing
        persist_io = bool(self.config.get('persist_llm_io', False))
        persist_dir = self.config.get('persist_dir')
        if persist_dir:
            persist_base = Path(persist_dir)
        else:
            # repo_root/HapTest/python_modules/privacy_analysis/llm_query.py
            # repo_root/HapTest/output/...
            persist_base = (Path(__file__).resolve().parents[1] / 'output' / 'privacy_analysis' / 'sessions')

        # If vision model is enabled and a screenshot exists, use VisionLLM for analysis
        # Note: Vision model calls are "enhanced information"; any failure should not block the main LLM analysis and persistence.
        # Uses singleton pattern, and screenshot analysis has built-in caching, so the same screenshot won't be analyzed repeatedly.
        if use_vision and screenshot_path and os.path.exists(screenshot_path):
            try:
                from .vision_llm import get_vision_llm
                vision_llm = get_vision_llm()  # Use singleton
                # Use analyze_screenshot method to get screenshot analysis results (built-in cache)
                result = vision_llm.analyze_screenshot(screenshot_path)
                if result.get('success'):
                    screenshot_analysis = result  # Use the full result directly
                    logger.info(f"[Screenshot] Generated screenshot analysis for event {event_id}")
                else:
                    logger.warning(f"Screenshot analysis returned no success: {result.get('error', 'unknown')}")
            except BaseException as e:
                logger.warning(f"Vision LLM analysis failed (ignored): {e}")
                screenshot_analysis = None
        
        # ============= Static Matching: First match values in traffic using device information =============
        plaintext = correlation.get('plaintext_data', {})
        static_matched = []  # Collect all static matches      
        # 1. Exact value matching based on device information
        if self.device_info_extractor and plaintext:
            device_matched = self._match_device_info_in_plaintext(plaintext)
            if device_matched:
                logger.info(f"[Link] Event {event_id}: {len(device_matched)} privacy instances matched via static device info")
                for m in device_matched:
                    logger.debug(f"   - {m['data_type']}: {m['value_sample']} ({m['collection_point']})")
                static_matched.extend(device_matched)
        
        # 2. Keyword matching (based on field names)
        if plaintext:
            keyword_matched = self._match_privacy_keywords(plaintext)
            if keyword_matched:
                logger.info(f"🔑 Event {event_id}: {len(keyword_matched)} privacy instances matched via keyword patterns")
                for m in keyword_matched:
                    logger.debug(f"   - {m['data_type']}: {m['value_sample']} ({m['collection_point']})")
                static_matched.extend(keyword_matched)
        
        for attempt in range(retry + 1):
            try:
                prompt = self.build_prompt(
                    correlation, 
                    screenshot_analysis=screenshot_analysis,
                    ptg_context=ptg_context
                )

                # Write prompt file (will write for each attempt, useful for debugging retries)
                if persist_io:
                    ts = int(time.time() * 1000)
                    event_dir = persist_base / f"{event_id}"
                    event_dir.mkdir(parents=True, exist_ok=True)
                    (event_dir / f"{ts}.prompt.txt").write_text(prompt, encoding='utf-8')
                
                logger.debug(f"Analyzing event {event_id} (attempt {attempt + 1}/{retry + 1})")
                
                response = self.client.chat.completions.create(
                    model=self.model,
                    messages=[
                        {
                            "role": "system",
                            "content": "You are a privacy analyst helping developers generate privacy manifests. Analyze app network traffic to identify collected personal data types and their purposes."
                        },
                        {
                            "role": "user",
                            "content": prompt
                        }
                    ],
                    temperature=self.temperature,
                    max_tokens=self.max_tokens,
                    timeout=self.timeout
                )
                
                result_text = response.choices[0].message.content

                # Write raw response file
                if persist_io:
                    ts = int(time.time() * 1000)
                    event_dir = persist_base / f"{event_id}"
                    event_dir.mkdir(parents=True, exist_ok=True)
                    (event_dir / f"{ts}.response.txt").write_text(result_text or '', encoding='utf-8')
                
                # Extract JSON result
                result = self._extract_json(result_text)
                
                # Validate result format (new structure: collected_data + summary)
                if not isinstance(result, dict):
                    raise ValueError("LLM returned non-dict result")
                
                if 'collected_data' not in result:
                    result['collected_data'] = []
                if 'summary' not in result:
                    result['summary'] = {"total_data_types": 0, "purposes_identified": [], "brief": ""}
                
                # ============= Merge static matching results into LLM results =============
                if static_matched:
                    # Deduplication: check if static matched types are already in LLM results
                    llm_types = set(item.get('data_type', '') for item in result.get('collected_data', []))
                    for static_item in static_matched:
                        # If LLM did not detect this type, or if the static match value is more precise, add it to the results.
                        # Here we prioritize static matching results (because they are deterministic).
                        if static_item['data_type'] not in llm_types:
                            result['collected_data'].append(static_item)
                            llm_types.add(static_item['data_type'])
                        else:
                            # Even if LLM already detected it, mark it as statically verified
                            for item in result['collected_data']:
                                if item.get('data_type') == static_item['data_type']:
                                    item['static_verified'] = True
                                    item['static_value'] = static_item['value_sample']
                                    break
                    
                    # Record the number of static matches
                    result['static_matched_count'] = len(static_matched)
                
                # Compatible with old field: extract privacy_instances list from collected_data
                result['privacy_instances'] = list(set(
                    item.get('data_type', '') for item in result.get('collected_data', [])
                ))
                # Retain 'details' field for downstream compatibility (mapped from collected_data)
                result['details'] = result.get('collected_data', [])
                
                # Add image analysis results (if any)
                if screenshot_path:
                    result['screenshot_path'] = screenshot_path
                if screenshot_analysis:
                    result['screenshot_analysis'] = screenshot_analysis
                
                logger.info(f"[OK] Event {event_id}: {len(result['privacy_instances'])} privacy instances found")
                
                return result
                
            except Exception as e:
                logger.warning(f"LLM analysis failed (attempt {attempt + 1}): {e}")
                if attempt < retry:
                    time.sleep(2)  # Wait then retry
                else:
                    logger.error(f"[ERROR] Event {event_id}: All retry attempts failed")
                    return {
                        "privacy_instances": [],
                        "details": [],
                        "error": str(e),
                        "summary": f"Analysis failed: {str(e)}"
                    }
        
    def _extract_json(self, text: str) -> Dict:
        """
        Extract JSON from LLM response
        
        Args:
            text: LLM response text
            
        Returns:
            Parsed JSON object
        """
        # Try to parse directly
        try:
            return json.loads(text)
        except:
            pass
        
        # Try to extract JSON code block
        if "```json" in text:
            try:
                json_str = text.split("```json")[1].split("```")[0].strip()
                return json.loads(json_str)
            except:
                pass
        
        # Try to extract content between { }
        try:
            start = text.index('{')
            end = text.rindex('}') + 1
            json_str = text[start:end]
            return json.loads(json_str)
        except:
            pass
        
        raise ValueError(f"Failed to extract JSON from LLM response: {text[:200]}")

    def _merge_plaintext_data(self, correlations: List[Dict]) -> Dict:
        merged = {
            'urls': [],
            'query_params': {},
            'headers': {},
            'post_data': [],
            'decoded_bodies': []
        }
        
        for corr in correlations:
            plaintext = corr.get('plaintext_data', {})
            
            if plaintext.get('urls'):
                merged['urls'].extend(plaintext['urls'])
            
            if plaintext.get('query_params'):
                for key, values in plaintext['query_params'].items():
                    if key not in merged['query_params']:
                        merged['query_params'][key] = []
                    if isinstance(values, list):
                        merged['query_params'][key].extend(values)
                    else:
                        merged['query_params'][key].append(values)
            
            if plaintext.get('headers'):
                for key, values in plaintext['headers'].items():
                    if key not in merged['headers']:
                        merged['headers'][key] = []
                    if isinstance(values, list):
                        merged['headers'][key].extend(values)
                    else:
                        merged['headers'][key].append(values)
            
            if plaintext.get('post_data'):
                merged['post_data'].extend(plaintext['post_data'])
            
            if plaintext.get('decoded_bodies'):
                merged['decoded_bodies'].extend(plaintext['decoded_bodies'])
        
        merged['urls'] = list(set(merged['urls']))
        return merged

    def _collect_all_requests(self, correlations: List[Dict]) -> List[Dict]:
        all_requests = []
        for corr in correlations:
            all_requests.extend(corr.get('requests', []))
        return all_requests

    def build_prompt_for_step(self, step_id: str, step_name: str, correlations: List[Dict], 
                               screenshot_analysis: Optional[Dict] = None, 
                               ptg_context: Optional[Dict] = None) -> str:
        all_requests = self._collect_all_requests(correlations)
        merged_plaintext = self._merge_plaintext_data(correlations)
        
        privacy_list = "\n".join([f"  - {t}" for t in PRIVACY_CATEGORIES])
        
        prompt = f"""## Role
You are a mobile application privacy analyst helping developers generate privacy manifests (privacy declarations). Your task is to identify what personal data the app collects and infer the likely purpose/usage of each data collection.

## Task
Analyze the following app runtime record (UI step + associated network requests) and:
1. Identify all privacy-sensitive data types being collected/transmitted
2. Infer the **purpose/usage** of each data collection based on context (UI page, API endpoint, request parameters, etc.)

Your output will be used to generate a privacy manifest that declares "what data is collected" and "why it is collected".

## Privacy Data Types to Identify
{privacy_list}

## Common Data Collection Purposes (for reference)
  - Analytics: App usage statistics, crash reporting, performance monitoring
  - Advertising: Ad targeting, ad attribution, marketing campaigns
  - Authentication: User login, session management, account verification
  - Personalization: Content recommendations, user preferences
  - Functionality: Core app features that require the data
  - Third-party SDK: Data collected by integrated SDKs
  - Unknown: Purpose cannot be determined from available context

## Runtime Record

### UI Step
- Step ID: {step_id}
- Step Name: {step_name}
- Total Traffic Records: {len(correlations)}
"""
        
        if ptg_context:
            prompt += f"""
### App Navigation Context (from Page Transition Graph)
- App Structure: {ptg_context.get('app_structure', 'Unknown')}
"""
            if ptg_context.get('navigation_summary'):
                prompt += f"- Main Navigation Flow: {ptg_context['navigation_summary']}\n"
        
        if screenshot_analysis and not screenshot_analysis.get('error'):
            prompt += f"""
### Screenshot Analysis (by Vision Model)
- Page Type: {screenshot_analysis.get('page_type', 'unknown')}
- Page Description: {screenshot_analysis.get('page_description', '')}
- UI Elements: {', '.join(screenshot_analysis.get('ui_elements', [])[:10])}
- Potential Privacy Elements: {', '.join(screenshot_analysis.get('potential_privacy', []))}
"""
        
        unique_hosts = set()
        for corr in correlations:
            for req in corr.get('requests', []):
                if req.get('host'):
                    unique_hosts.add(req.get('host'))
        
        prompt += f"""
### Network Traffic Summary
- Total Requests: {len(all_requests)}
- Unique Hosts: {len(unique_hosts)}
"""
        
        if merged_plaintext and any(merged_plaintext.values()):
            deduped_plaintext = self._deduplicate_plaintext_data(merged_plaintext)
            
            prompt += "\n### Extracted Plaintext Data (deduplicated from all traffic)\n"
            prompt += "The following data was extracted from all network requests in this step. Analyze these to identify privacy-sensitive information.\n\n"
            
            if deduped_plaintext.get('urls'):
                urls = deduped_plaintext['urls']
                prompt += f"**Target URLs ({len(urls)} unique):**\n"
                for url in urls[:50]:
                    prompt += f"  - {url}\n"
                if len(urls) > 50:
                    prompt += f"  ... and {len(urls) - 50} more\n"
                prompt += "\n"
            
            if deduped_plaintext.get('query_params'):
                prompt += f"**Query Parameters:**\n```json\n{json.dumps(deduped_plaintext['query_params'], ensure_ascii=False, indent=2)}\n```\n\n"
            
            if deduped_plaintext.get('headers'):
                headers = deduped_plaintext['headers']
                privacy_header_keys = [
                    'user-agent', 'authorization', 'cookie', 'x-device-id', 
                    'x-request-id', 'x-client-id', 'x-user-id', 'x-token',
                    'x-udid', 'x-imei', 'x-oaid', 'device-id', 'device-info'
                ]
                privacy_relevant_headers = {}
                for key, value in headers.items():
                    if any(pk in key.lower() for pk in privacy_header_keys):
                        privacy_relevant_headers[key] = value
                
                if privacy_relevant_headers:
                    prompt += f"**Key Headers (may contain device/user identifiers):**\n```json\n{json.dumps(privacy_relevant_headers, ensure_ascii=False, indent=2)}\n```\n\n"
            
            if deduped_plaintext.get('post_data'):
                post_data = deduped_plaintext['post_data']
                prompt += f"**POST Data ({len(post_data)} unique bodies):**\n"
                for i, data in enumerate(post_data[:30], 1):
                    if isinstance(data, (dict, list)):
                        data_str = json.dumps(data, ensure_ascii=False)
                    else:
                        data_str = str(data)
                    if len(data_str) > 2000:
                        data_str = data_str[:2000] + "... [truncated]"
                    prompt += f"  {i}. {data_str}\n"
                if len(post_data) > 30:
                    prompt += f"  ... and {len(post_data) - 30} more\n"
                prompt += "\n"
            
            if deduped_plaintext.get('decoded_bodies'):
                decoded = deduped_plaintext['decoded_bodies']
                prompt += f"**Decoded Request Bodies ({len(decoded)} unique):**\n"
                for i, data in enumerate(decoded[:30], 1):
                    if isinstance(data, (dict, list)):
                        data_str = json.dumps(data, ensure_ascii=False)
                    else:
                        data_str = str(data)
                    if len(data_str) > 2000:
                        data_str = data_str[:2000] + "... [truncated]"
                    prompt += f"  {i}. {data_str}\n"
                if len(decoded) > 30:
                    prompt += f"  ... and {len(decoded) - 30} more\n"
                prompt += "\n"
        else:
            prompt += "\n### Extracted Plaintext Data\nNo plaintext data extracted from network requests.\n"
        
        image_analysis_results = self._analyze_image_responses(all_requests)
        if image_analysis_results:
            prompt += "\n### Image Response Analysis (by Vision Model)\n"
            prompt += "The following images were retrieved by the app and analyzed for privacy-relevant content:\n\n"
            for i, img_result in enumerate(image_analysis_results[:10], 1):
                prompt += f"**Image {i}:** {img_result.get('url', 'Unknown URL')}\n"
                if img_result.get('description'):
                    prompt += f"  - Description: {img_result['description']}\n"
                if img_result.get('text_content'):
                    prompt += f"  - Text in Image: {img_result['text_content']}\n"
                if img_result.get('privacy_elements'):
                    privacy_items = img_result['privacy_elements']
                    if isinstance(privacy_items, list) and len(privacy_items) > 0:
                        prompt += f"  - Privacy Data Found:\n"
                        for item in privacy_items:
                            if isinstance(item, dict):
                                ptype = item.get('type', 'unknown')
                                pvalue = item.get('value', '')
                                pconf = item.get('confidence', '')
                                prompt += f"    * [{ptype}] {pvalue}"
                                if pconf:
                                    prompt += f" (confidence: {pconf})"
                                prompt += "\n"
                            else:
                                prompt += f"    * {item}\n"
                prompt += "\n"
        
        prompt += """
## Output Requirements

Analyze the above data and return a JSON object suitable for generating a **privacy manifest**:

```json
{
  "collected_data": [
    {
      "data_type": "privacy data type (from the list above)",
      "value_sample": "example value found (masked if sensitive, e.g., 189****5303)",
      "collection_point": "where collected (e.g., query param 'username' in POST data)",
      "purpose": "inferred purpose (Analytics/Advertising/Authentication/Personalization/Functionality/Third-party SDK/Unknown)",
      "purpose_detail": "specific explanation of why this data appears to be collected",
      "data_recipient": "who receives this data (e.g., app backend, analytics service, ad network)",
      "confidence": "high/medium/low"
    }
  ],
  "summary": {
    "total_data_types": 3,
    "purposes_identified": ["Authentication", "Analytics"],
    "brief": "Brief summary of data collection behavior observed"
  }
}
```

**Guidelines:**
1. Only include data types that are **ACTUALLY PRESENT AS PLAINTEXT VALUES** in the network traffic (URL, query params, headers, or request body)
2. Infer purpose from context: page name, API endpoint pattern, request parameters, SDK signatures
3. Mask sensitive values (e.g., phone: 189****5303, not full number)
4. If purpose cannot be determined, use "Unknown" but still report the data collection
5. If NO privacy data is found, return: `{"collected_data": [], "summary": {"total_data_types": 0, "purposes_identified": [], "brief": "No personal data collection detected"}}`

**IMPORTANT - What does NOT count as privacy data collection:**
- **IP Address**: Do NOT report IP address unless it appears as an explicit plaintext value (e.g., "ip=192.168.1.1" in query params). The fact that IP addresses are inherently transmitted for network communication does NOT count.
- **Encrypted/Encoded data**: If the request body is encrypted or Base64 encoded and cannot be decoded to reveal plaintext personal data, do NOT speculate about what might be inside.

Only report data that is **explicitly visible as plaintext** in the traffic (e.g., "device_id=xxx", "phone=138xxxx", "imei=xxx").

Focus on helping developers understand WHAT data their app collects and WHY, not on security risk assessment.
"""
        
        return prompt

    def analyze_step(self, step_id: str, step_name: str, correlations: List[Dict], 
                     retry: int = 2, use_vision: bool = True, 
                     ptg_context: Optional[Dict] = None) -> Dict:
        if not correlations:
            logger.info(f"[Skip] Step {step_id}: No correlations, skipping LLM analysis")
            return {
                "step_id": step_id,
                "step_name": step_name,
                "privacy_instances": [],
                "details": [],
                "collected_data": [],
                "summary": {
                    "total_data_types": 0,
                    "purposes_identified": [],
                    "brief": "No traffic associated with this step"
                },
                "skipped": True,
                "skip_reason": "no_correlations"
            }
        
        all_requests = self._collect_all_requests(correlations)
        if not all_requests:
            logger.info(f"[Skip] Step {step_id}: No network requests, skipping LLM analysis")
            return {
                "step_id": step_id,
                "step_name": step_name,
                "privacy_instances": [],
                "details": [],
                "collected_data": [],
                "summary": {
                    "total_data_types": 0,
                    "purposes_identified": [],
                    "brief": "No network requests in this step"
                },
                "skipped": True,
                "skip_reason": "no_network_requests"
            }
        
        screenshot_path = None
        screenshot_analysis = None
        for corr in correlations:
            sp = corr.get('event', {}).get('screenshotPath')
            if sp and os.path.exists(sp):
                screenshot_path = sp
                break
        
        if use_vision and screenshot_path:
            try:
                from .vision_llm import get_vision_llm
                vision_llm = get_vision_llm()
                result = vision_llm.analyze_screenshot(screenshot_path)
                if result.get('success'):
                    screenshot_analysis = result
                    logger.info(f"[Screenshot] Generated screenshot analysis for step {step_id}")
            except BaseException as e:
                logger.warning(f"Vision LLM analysis failed (ignored): {e}")
        
        merged_plaintext = self._merge_plaintext_data(correlations)
        static_matched = []
        
        if self.device_info_extractor and merged_plaintext:
            device_matched = self._match_device_info_in_plaintext(merged_plaintext)
            if device_matched:
                logger.info(f"[Link] Step {step_id}: {len(device_matched)} privacy instances matched via static device info")
                static_matched.extend(device_matched)
        
        if merged_plaintext:
            keyword_matched = self._match_privacy_keywords(merged_plaintext)
            if keyword_matched:
                logger.info(f"[Key] Step {step_id}: {len(keyword_matched)} privacy instances matched via keyword patterns")
                static_matched.extend(keyword_matched)
        
        persist_io = bool(self.config.get('persist_llm_io', False))
        
        for attempt in range(retry + 1):
            try:
                prompt = self.build_prompt_for_step(
                    step_id, step_name, correlations,
                    screenshot_analysis=screenshot_analysis,
                    ptg_context=ptg_context
                )
                
                if persist_io and self.session_output_dir:
                    ts = int(time.time() * 1000)
                    prompt_file = self.session_output_dir / f"{step_id}.prompt.txt"
                    prompt_file.write_text(prompt, encoding='utf-8')
                
                logger.debug(f"Analyzing step {step_id} (attempt {attempt + 1}/{retry + 1})")
                
                response = self.client.chat.completions.create(
                    model=self.model,
                    messages=[
                        {
                            "role": "system",
                            "content": "You are a privacy analyst helping developers generate privacy manifests. Analyze app network traffic to identify collected personal data types and their purposes."
                        },
                        {
                            "role": "user",
                            "content": prompt
                        }
                    ],
                    temperature=self.temperature,
                    max_tokens=self.max_tokens,
                    timeout=self.timeout
                )
                
                result_text = response.choices[0].message.content
                
                if persist_io and self.session_output_dir:
                    response_file = self.session_output_dir / f"{step_id}.response.txt"
                    response_file.write_text(result_text or '', encoding='utf-8')
                
                result = self._extract_json(result_text)
                
                if not isinstance(result, dict):
                    raise ValueError("LLM returned non-dict result")
                
                if 'collected_data' not in result:
                    result['collected_data'] = []
                if 'summary' not in result:
                    result['summary'] = {"total_data_types": 0, "purposes_identified": [], "brief": ""}
                
                if static_matched:
                    llm_types = set(item.get('data_type', '') for item in result.get('collected_data', []))
                    for static_item in static_matched:
                        if static_item['data_type'] not in llm_types:
                            result['collected_data'].append(static_item)
                            llm_types.add(static_item['data_type'])
                        else:
                            for item in result['collected_data']:
                                if item.get('data_type') == static_item['data_type']:
                                    item['static_verified'] = True
                                    item['static_value'] = static_item['value_sample']
                                    break
                    result['static_matched_count'] = len(static_matched)
                
                result['step_id'] = step_id
                result['step_name'] = step_name
                result['privacy_instances'] = list(set(
                    item.get('data_type', '') for item in result.get('collected_data', [])
                ))
                result['details'] = result.get('collected_data', [])
                result['traffic_count'] = len(all_requests)
                result['request_count'] = len(all_requests)
                
                if screenshot_path:
                    result['screenshot_path'] = screenshot_path
                if screenshot_analysis:
                    result['screenshot_analysis'] = screenshot_analysis
                
                logger.info(f"[OK] Step {step_id}: {len(result['privacy_instances'])} privacy instances found from {len(all_requests)} requests")
                
                return result
                
            except Exception as e:
                logger.warning(f"LLM analysis failed (attempt {attempt + 1}): {e}")
                if attempt < retry:
                    time.sleep(2)
                else:
                    logger.error(f"[ERROR] Step {step_id}: All retry attempts failed")
                    return {
                        "step_id": step_id,
                        "step_name": step_name,
                        "privacy_instances": [],
                        "details": [],
                        "collected_data": [],
                        "error": str(e),
                        "summary": {"total_data_types": 0, "purposes_identified": [], "brief": f"Analysis failed: {str(e)}"},
                        "traffic_count": len(all_requests),
                        "request_count": len(all_requests)
                    }
        
        return {
            "step_id": step_id,
            "step_name": step_name,
            "privacy_instances": [],
            "details": [],
            "collected_data": [],
            "error": "Unknown error",
            "summary": {"total_data_types": 0, "purposes_identified": [], "brief": "Analysis failed"},
            "traffic_count": len(all_requests),
            "request_count": len(all_requests)
        }


# def test_llm():
#     """Test LLM connection"""
#     try:
#         llm = PrivacyLLM()
#         
#         # Construct test data
#         test_correlation = {
#             "event": {
#                 "eventId": "test_001",
#                 "eventType": "click",
#                 "pageName": "MainPage",
#                 "timestamp": 1234567890000
#             },
#             "requests": [
#                 {
#                     "url": "https://api.example.com/user/profile?uid=123456&phone=13800138000",
#                     "method": "GET",
#                     "query": {"uid": "123456", "phone": "13800138000"},
#                     "content": "",
#                     "time_diff_ms": 100
#                 }
#             ],
#             "plaintext_data": {
#                 "query_params": {"uid": ["123456"], "phone": ["13800138000"]}
#             }
#         }
        
#         logger.info("Testing LLM with sample data...")
#         result = llm.analyze(test_correlation)
        
#         logger.info("Test result:")
#         logger.info(json.dumps(result, ensure_ascii=False, indent=2))
        
#         return True
        
#     except Exception as e:
#         logger.error(f"LLM test failed: {e}")
#         return False


# if __name__ == "__main__":
#     import argparse
    
#     parser = argparse.ArgumentParser(description='Test LLM privacy analysis')
#     parser.add_argument('--test', action='store_true', help='Run test')
    
#     args = parser.parse_args()
    
#     # Configure logging
#     logger.add(
#         sys.stdout,
#         format="<green>{time:HH:mm:ss}</green> | <level>{level: <8}</level> | <level>{message}</level>",
#         level="INFO"
#     )
    
#     if args.test:
#         test_llm()
#     else:
#         print("Usage: python llm_query.py --test")
