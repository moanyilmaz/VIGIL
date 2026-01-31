"""
Vision language model module - Use VLM to identify screenshots and extract image text
Support: page content recognition, OCR text recognition

Performance optimization:
- Singleton pattern: Avoid repeated initialization of VisionLLM instance
- Screenshot analysis cache: Do not repeat analysis for the same screenshot path
- Base64 image analysis cache: Do not repeat analysis for the same image data
"""
import json
import base64
import time
import hashlib
import threading
from pathlib import Path
from typing import Dict, Optional, Union
from loguru import logger
import sys

sys.path.insert(0, str(Path(__file__).parent.parent))
from config import LLM_CONFIG_FILE

try:
    from openai import OpenAI
except ImportError:
    logger.error("openai package not installed. Run: pip install openai")
    sys.exit(1)


# ============= Singleton Pattern Global Instance =============
_vision_llm_instance: Optional['VisionLLM'] = None
_vision_llm_lock = threading.Lock()


def get_vision_llm(config_file: Optional[Path] = None) -> 'VisionLLM':
    """
    Get VisionLLM singleton instance
    
    Args:
        config_file: Config file path (only effective on first call)
        
    Returns:
        VisionLLM singleton instance
    """
    global _vision_llm_instance
    
    if _vision_llm_instance is None:
        with _vision_llm_lock:
            # Double-check locking
            if _vision_llm_instance is None:
                _vision_llm_instance = VisionLLM(config_file)
                logger.info("[Config] VisionLLM singleton instance created")
    
    return _vision_llm_instance


def reset_vision_llm():
    """
    Reset VisionLLM singleton (for testing or config changes)
    """
    global _vision_llm_instance
    with _vision_llm_lock:
        _vision_llm_instance = None
        logger.info("[Refresh] VisionLLM singleton reset")


class VisionLLM:
    """
    Vision Language Model - For image understanding and OCR
    
    Features:
    1. Recognize page content and functions from screenshots
    2. Extract text from images (replaces traditional OCR)
    3. Analyze potential privacy information in images
    """
    
    # Default vision model
    DEFAULT_VISION_MODEL = "qwen/qwen-2.5-vl-72b-instruct"
    
    def __init__(self, config_file: Optional[Path] = None):
        """
        Initialize vision LLM client
        
        Args:
            config_file: LLM config file path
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
        
        # Use vision model from config, or use default
        self.model = self.config.get('vision_model', self.DEFAULT_VISION_MODEL)
        self.temperature = self.config.get('temperature', 0.3)
        self.max_tokens = self.config.get('max_tokens', 4000)
        self.timeout = self.config.get('timeout', 60)
        
        # ============= Cache initialization =============
        # Screenshot analysis cache: {file_path: analysis_result}
        self._screenshot_cache: Dict[str, Dict] = {}
        # Base64 image analysis cache: {hash: analysis_result}
        self._image_cache: Dict[str, Dict] = {}
        # Cache statistics
        self._cache_hits = 0
        self._cache_misses = 0
        
        logger.info(f"VisionLLM initialized: {self.model}")
    
    def _encode_image(self, image_path: Union[str, Path]) -> str:
        """
        Encode image as base64
        
        Args:
            image_path: Image path
            
        Returns:
            Base64 encoded image string
        """
        image_path = Path(image_path)
        if not image_path.exists():
            raise FileNotFoundError(f"Image not found: {image_path}")
        
        with open(image_path, "rb") as f:
            return base64.b64encode(f.read()).decode("utf-8")
    
    def _get_image_media_type(self, image_path: Union[str, Path]) -> str:
        """Get image MIME type"""
        suffix = Path(image_path).suffix.lower()
        media_types = {
            '.png': 'image/png',
            '.jpg': 'image/jpeg',
            '.jpeg': 'image/jpeg',
            '.gif': 'image/gif',
            '.webp': 'image/webp',
            '.bmp': 'image/bmp'
        }
        return media_types.get(suffix, 'image/png')
    
    def get_cache_stats(self) -> Dict:
        """
        Get cache statistics
        
        Returns:
            Cache statistics dictionary
        """
        total_requests = self._cache_hits + self._cache_misses
        hit_rate = (self._cache_hits / total_requests * 100) if total_requests > 0 else 0
        
        return {
            "screenshot_cache_size": len(self._screenshot_cache),
            "image_cache_size": len(self._image_cache),
            "cache_hits": self._cache_hits,
            "cache_misses": self._cache_misses,
            "hit_rate": f"{hit_rate:.1f}%"
        }
    
    def clear_cache(self):
        """Clear all caches"""
        self._screenshot_cache.clear()
        self._image_cache.clear()
        self._cache_hits = 0
        self._cache_misses = 0
        logger.info("[Delete] VisionLLM cache cleared")
    
    def analyze_screenshot(self, image_path: Union[str, Path], retry: int = 2) -> Dict:
        """
        Analyze app screenshot, recognize page content and functions
        
        Supports caching: Same path screenshots won't be analyzed repeatedly
        
        Args:
            image_path: Screenshot path
            retry: Number of retries
            
        Returns:
            Analysis result dictionary containing:
            - page_type: Page type (e.g. "Home", "Login", "Settings" etc.)
            - page_description: Page description
            - ui_elements: List of recognized UI elements
            - text_content: Text content in the page
            - potential_privacy: Elements that may involve privacy
        """
        # ============= Cache check =============
        cache_key = str(Path(image_path).resolve())
        if cache_key in self._screenshot_cache:
            self._cache_hits += 1
            logger.debug(f"[Cache] Screenshot cache HIT: {Path(image_path).name} (hits: {self._cache_hits})")
            # Return cached result, mark as from cache
            cached_result = self._screenshot_cache[cache_key].copy()
            cached_result['from_cache'] = True
            return cached_result
        
        self._cache_misses += 1
        
        prompt = """Please analyze this mobile app screenshot and identify the following information:

1. **Page Type**: What type of page is this? (e.g., Home, Login, Personal Center, Settings, Video Player, etc.)
2. **Page Description**: Briefly describe the main functions and content of this page
3. **UI Elements**: List the main interactive elements (buttons, input fields, lists, etc.)
4. **Text Content**: Extract all visible text (including buttons, labels, titles, etc.)
5. **Potential Privacy Elements**: Any elements that may involve personal data collection (input fields, authorization requests, etc.)

Please return the result in JSON format:
```json
{
  "page_type": "Page type",
  "page_description": "Page description",
  "ui_elements": ["Element 1", "Element 2", ...],
  "text_content": ["Text 1", "Text 2", ...],
  "potential_privacy": ["Privacy element description 1", ...]
}
```"""
        
        result = self._call_vision_api(image_path, prompt, retry)
        
        # ============= Cache storage =============
        if result.get('success', False):
            self._screenshot_cache[cache_key] = result
            logger.debug(f"📝 Screenshot cached: {Path(image_path).name} (total: {len(self._screenshot_cache)})")
        
        return result
    
    def extract_text(self, image_path: Union[str, Path], retry: int = 2) -> Dict:
        """
        Extract text from image (OCR alternative)
        
        Args:
            image_path: Image path
            retry: Number of retries
            
        Returns:
            Extraction result dictionary, containing:
            - success: Whether successful
            - text: Extracted text (merged string)
            - text_blocks: List of text blocks
            - language: Detected language
        """
        prompt = """Please carefully identify all text content in this image.

Requirements:
1. Extract all visible text in the image, including Chinese, English, numbers, etc.
2. Maintain the reading order of the text
3. Distinguish different text blocks

Please return the result in JSON format:
```json
{
  "text": "Complete content of all merged text",
  "text_blocks": ["Text block 1", "Text block 2", ...],
  "language": "Main language (e.g., zh-CN, en-US, mixed)"
}
```

If there is no text in the image, return:
```json
{
  "text": "",
  "text_blocks": [],
  "language": "none"
}
```"""
        
        result = self._call_vision_api(image_path, prompt, retry)
        
        # Ensure consistent return format
        if 'error' in result:
            return {
                'success': False,
                'text': '',
                'text_blocks': [],
                'error': result.get('error', 'Unknown error')
            }
        
        return {
            'success': True,
            'text': result.get('text', ''),
            'text_blocks': result.get('text_blocks', []),
            'language': result.get('language', 'unknown')
        }
    
    def analyze_privacy_in_image(self, image_path: Union[str, Path], retry: int = 2) -> Dict:
        """
        Analyze image to extract privacy-related information
        
        Args:
            image_path: Image path
            retry: Number of retries
            
        Returns:
            Analysis result
        """
        prompt = """Please carefully examine this image and identify any potentially privacy-sensitive information it may contain.

Types of privacy information to detect include:
- Phone numbers
- Email addresses
- ID card numbers
- Bank card numbers
- Passwords or verification codes
- Real names
- Address information
- Device identifiers (IMEI, MAC address, etc.)
- Other personal identification information

Please return the result in JSON format:
```json
{
  "has_privacy": true/false,
  "privacy_items": [
    {
      "type": "Privacy type",
      "value": "Detected value or description",
      "confidence": "high/medium/low"
    }
  ],
  "summary": "Summary"
}
```

If no privacy information is found, return:
```json
{
  "has_privacy": false,
  "privacy_items": [],
  "summary": "No privacy-sensitive information found"
}
```"""
        
        return self._call_vision_api(image_path, prompt, retry)
    
    def analyze_image_for_privacy(
        self, 
        base64_data: str, 
        media_type: str = "image/jpeg",
        retry: int = 2
    ) -> Dict:
        """
        Analyze privacy information in Base64 encoded images (for images captured in HTTP responses)
        
        Supports cache: Same image data won't be analyzed repeatedly (based on hash)
        
        Args:
            base64_data: Base64 encoded image data (without data:image/xxx;base64, prefix)
            media_type: Image media type, e.g., "image/jpeg", "image/png"
            retry: Number of retries
            
        Returns:
            Analysis result dictionary, containing:
            - success: Whether successful
            - extracted_text: Extracted text content
            - privacy_concerns: Privacy-related findings
            - description: Image description
            - has_privacy: Whether privacy information is included
        """
        # ============= Cache check (based on Base64 data hash) =============
        # Use first 10KB for efficiency to avoid calculating hash for full Base64 data
        cache_key = hashlib.md5(base64_data[:10000].encode()).hexdigest()
        
        if cache_key in self._image_cache:
            self._cache_hits += 1
            logger.debug(f"[Cache] Image cache HIT: hash={cache_key[:8]}... (hits: {self._cache_hits})")
            return self._image_cache[cache_key]
        
        self._cache_misses += 1
        
        prompt = """Please analyze this image for privacy-related information.

Tasks:
1. **Image Type**: What type of image is this? (photo, ID card, QR code, screenshot, etc.)
2. **Text Content**: Extract all visible text (this is very important for privacy detection!)
3. **Privacy Elements**: Whether any of the following are included:
   - Personal ID information (ID card, passport, bank card numbers, etc.)
   - Biometric features (face, fingerprint, etc.)
   - Location information (address, map, GPS coordinates, etc.)
   - Contact information (phone, email, etc.)
   - Account information, password-related
   - Other Personal Identifiable Information (PII)
4. **Content Description**: Briefly describe the main content and purpose of the image

Please return the result in JSON format:
```json
{
  "extracted_text": "All text content in the image",
  "privacy_concerns": [
    {
      "type": "Privacy type (e.g., phone, email, name, address, device_id, etc.)",
      "value": "Specific value or description (if a specific value can be identified)",
      "confidence": "high/medium/low"
    }
  ],
  "description": "Brief description of image content",
  "has_privacy": true/false
}
```

If the image cannot be recognized or is blank, return:
```json
{
  "extracted_text": "",
  "privacy_concerns": [],
  "description": "Image cannot be recognized or is blank",
  "has_privacy": false
}
```"""
        
        result = self._call_vision_api_with_base64(base64_data, media_type, prompt, retry)
        
        # ============= Cache storage =============
        if result.get('success', False):
            self._image_cache[cache_key] = result
            logger.debug(f"📝 Image cached: hash={cache_key[:8]}... (total: {len(self._image_cache)})")
        
        return result
    
    def _call_vision_api_with_base64(
        self,
        base64_data: str,
        media_type: str,
        prompt: str,
        retry: int = 2
    ) -> Dict:
        """
        Call Vision API with Base64 data (no need to read from file)
        
        Args:
            base64_data: Base64 encoded image data
            media_type: Image MIME type
            prompt: Prompt text
            retry: Number of retries
            
        Returns:
            API response result
        """
        for attempt in range(retry + 1):
            try:
                logger.debug(f"Calling Vision API with Base64 data (attempt {attempt + 1}/{retry + 1})")
                
                response = self.client.chat.completions.create(
                    model=self.model,
                    messages=[
                        {
                            "role": "user",
                            "content": [
                                {
                                    "type": "image_url",
                                    "image_url": {
                                        "url": f"data:{media_type};base64,{base64_data}"
                                    }
                                },
                                {
                                    "type": "text",
                                    "text": prompt
                                }
                            ]
                        }
                    ],
                    temperature=self.temperature,
                    max_tokens=self.max_tokens,
                    timeout=self.timeout
                )
                
                result_text = response.choices[0].message.content
                
                # Extract JSON result
                result = self._extract_json(result_text)
                
                # Add success flag
                result['success'] = True
                
                logger.debug(f"Vision API call with Base64 successful")
                return result
                
            except Exception as e:
                logger.warning(f"Vision API call failed (attempt {attempt + 1}): {e}")
                if attempt < retry:
                    time.sleep(2)
                else:
                    logger.error(f"Vision API call failed after {retry + 1} attempts")
                    return {
                        "success": False,
                        "extracted_text": "",
                        "privacy_concerns": [],
                        "description": f"Vision API call failed: {e}",
                        "has_privacy": False,
                        "error": str(e)
                    }
    
    def _call_vision_api(
        self, 
        image_path: Union[str, Path], 
        prompt: str, 
        retry: int = 2
    ) -> Dict:
        """
        Call Vision API
        
        Args:
            image_path: Image path
            prompt: Prompt text
            retry: Number of retries
            
        Returns:
            API response result
        """
        # First validate the image
        try:
            from PIL import Image
            with Image.open(image_path) as img:
                img.load()  # Force load to validate
                width, height = img.size
                if width < 1 or height < 1:
                    return {"error": "Invalid image dimensions", "success": False}
        except Exception as e:
            return {"error": f"Invalid image file: {e}", "success": False}
        
        for attempt in range(retry + 1):
            try:
                # Encode image
                base64_image = self._encode_image(image_path)
                media_type = self._get_image_media_type(image_path)
                
                logger.debug(f"Calling Vision API (attempt {attempt + 1}/{retry + 1})")
                
                response = self.client.chat.completions.create(
                    model=self.model,
                    messages=[
                        {
                            "role": "user",
                            "content": [
                                {
                                    "type": "image_url",
                                    "image_url": {
                                        "url": f"data:{media_type};base64,{base64_image}"
                                    }
                                },
                                {
                                    "type": "text",
                                    "text": prompt
                                }
                            ]
                        }
                    ],
                    temperature=self.temperature,
                    max_tokens=self.max_tokens,
                    timeout=self.timeout
                )
                
                result_text = response.choices[0].message.content
                
                # Extract JSON result
                result = self._extract_json(result_text)
                
                # Add success flag
                result['success'] = True
                
                logger.debug(f"Vision API call successful")
                return result
                
            except Exception as e:
                logger.warning(f"Vision API call failed (attempt {attempt + 1}): {e}")
                if attempt < retry:
                    # Retry after 1 second
                    wait_time = 2 ** (attempt + 1)
                    time.sleep(wait_time)
                else:
                    logger.error(f"Vision API call failed after {retry + 1} attempts")
                    return {
                        "error": str(e),
                        "success": False
                    }
    
    def _extract_json(self, text: str) -> Dict:
        """
        Extract JSON result from API response
        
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
        
        # Return original text
        return {"raw_response": text}


def test_vision_llm():
    """Test Vision LLM"""
    import argparse
    
    parser = argparse.ArgumentParser(description='Test Vision LLM')
    parser.add_argument('--image', type=str, help='Test image path')
    parser.add_argument('--mode', type=str, choices=['screenshot', 'ocr', 'privacy'], 
                       default='screenshot', help='Test mode')
    
    args = parser.parse_args()
    
    # Configure logger
    logger.add(
        sys.stdout,
        format="<green>{time:HH:mm:ss}</green> | <level>{level: <8}</level> | <level>{message}</level>",
        level="DEBUG"
    )
    
    try:
        vlm = VisionLLM()
        
        if args.image:
            image_path = Path(args.image)
            if not image_path.exists():
                logger.error(f"Image not found: {image_path}")
                return False
            
            if args.mode == 'screenshot':
                logger.info(f"Analyzing screenshot: {image_path}")
                result = vlm.analyze_screenshot(image_path)
            elif args.mode == 'ocr':
                logger.info(f"Extracting text from: {image_path}")
                result = vlm.extract_text(image_path)
            else:
                logger.info(f"Analyzing privacy in: {image_path}")
                result = vlm.analyze_privacy_in_image(image_path)
            
            logger.info("Result:")
            logger.info(json.dumps(result, ensure_ascii=False, indent=2))
            return True
        else:
            logger.info("VisionLLM initialized successfully")
            logger.info(f"Model: {vlm.model}")
            return True
            
    except Exception as e:
        logger.error(f"Vision LLM test failed: {e}")
        return False


if __name__ == "__main__":
    test_vision_llm()
