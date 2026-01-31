"""
Multi-modal privacy information extractor - Image detection and content recognition
Support: Image detection, Base64 image restoration, VisionLLM image content recognition

Technical route map "Multi-modal privacy information extraction" layer
Payload recognition and restoration ⇢ Image content recognition

Use VisionLLM for image content recognition, high accuracy, supports complex scenes
"""
import base64
import io
import os
import re
import sys
import hashlib
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple
from loguru import logger

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

# Required dependency: Pillow
try:
    from PIL import Image
    PIL_AVAILABLE = True
except ImportError:
    PIL_AVAILABLE = False
    logger.warning("PIL not installed, image processing function is unavailable. Install: pip install Pillow")

# VisionLLM for image content recognition
VISION_LLM_AVAILABLE = False
try:
    from privacy_analysis.vision_llm import VisionLLM
    VISION_LLM_AVAILABLE = True
except ImportError:
    pass


class MultimodalExtractor:
    """
    Multimodal Information Extractor
    
    Features:
    1. Detect image data in traffic
    2. Restore Base64 encoded images
    3. Use OCR to recognize text in images (optional pytesseract or VisionLLM)
    
    OCR results will be added to traffic records for subsequent privacy analysis.
    """
    
    # Image magic bytes
    IMAGE_SIGNATURES = {
        b'\xff\xd8\xff': 'jpeg',
        b'\x89PNG\r\n\x1a\n': 'png',
        b'GIF87a': 'gif',
        b'GIF89a': 'gif',
        b'RIFF': 'webp',  # WebP (needs more checking)
        b'BM': 'bmp',
    }
    
    # Base64 Image Data URI pattern
    DATA_URI_PATTERN = re.compile(
        r'data:image/(jpeg|jpg|png|gif|webp|bmp);base64,([A-Za-z0-9+/=]+)',
        re.IGNORECASE
    )
    
    def __init__(self, output_dir: Path = None, use_vision_llm: bool = False):
        """
                Initialize extractor
        
        Args:
            output_dir: Image output directory
            use_vision_llm: Whether to use VisionLLM for image content recognition
                           VisionLLM has higher accuracy but requires network connection
        """
        self.output_dir = output_dir
        self.use_vision_llm = use_vision_llm
        
        # VisionLLM availability check
        self.vision_llm_available = VISION_LLM_AVAILABLE
        
        # Initialize VisionLLM - using singleton pattern
        self.vision_llm = None
        if self.use_vision_llm and self.vision_llm_available:
            try:
                from privacy_analysis.vision_llm import get_vision_llm
                self.vision_llm = get_vision_llm()
                logger.info("Using VisionLLM singleton for image content recognition")
            except Exception as e:
                logger.warning(f"VisionLLM initialization failed: {e}")
                self.use_vision_llm = False
        
        # Determine availability
        if self.use_vision_llm and self.vision_llm:
            self.ocr_available = True
            self.ocr_engine = 'vision_llm'
        else:
            self.ocr_available = False
            self.ocr_engine = None
        
        # Statistics
        self.stats = {
            'images_detected': 0,
            'images_decoded': 0,
            'ocr_processed': 0,
            'ocr_engine': self.ocr_engine,
            'errors': 0
        }
        
        if self.output_dir:
            self.output_dir.mkdir(parents=True, exist_ok=True)
            
        if not self.ocr_available:
            logger.warning("OCR feature unavailable, please install pytesseract + Tesseract-OCR or configure VisionLLM")
            
    def detect_image_in_content(self, content: str) -> List[Dict[str, Any]]:
        """
        Detect image data in content
        
        Args:
            content: Request/response content
            
        Returns:
            List of detected image info
        """
        images = []
        
        if not content:
            return images
            
        # 1. Detect Base64 images in Data URI format
        for match in self.DATA_URI_PATTERN.finditer(content):
            image_type = match.group(1).lower()
            base64_data = match.group(2)
            images.append({
                'type': 'data_uri',
                'format': image_type,
                'data': base64_data,
                'position': match.start()
            })
            self.stats['images_detected'] += 1
            
        # 2. Detect pure Base64 encoded images (check magic bytes after decoding)
        # Find strings that might be Base64 images
        base64_pattern = re.compile(r'[A-Za-z0-9+/]{100,}={0,2}')
        for match in base64_pattern.finditer(content):
            base64_str = match.group(0)
            # Avoid duplicate detection of Data URI content
            if any(img['data'] == base64_str for img in images):
                continue
                
            image_data = self._try_decode_base64_image(base64_str)
            if image_data:
                images.append({
                    'type': 'base64',
                    'format': image_data['format'],
                    'data': base64_str,
                    'position': match.start()
                })
                self.stats['images_detected'] += 1
                
        return images
        
    def _try_decode_base64_image(self, base64_str: str) -> Optional[Dict]:
        """Try to decode Base64 to image"""
        try:
            decoded = base64.b64decode(base64_str)
            
            # Check magic bytes
            for signature, fmt in self.IMAGE_SIGNATURES.items():
                if decoded.startswith(signature):
                    return {
                        'format': fmt,
                        'bytes': decoded
                    }
                    
            # Special handling for WebP (RIFF....WEBP)
            if decoded.startswith(b'RIFF') and b'WEBP' in decoded[:12]:
                return {
                    'format': 'webp',
                    'bytes': decoded
                }
                
        except Exception:
            pass
            
        return None
    
    def _extract_image_format_from_data_url(self, data_url: str) -> str:
        """Extract image format from data URL"""
        try:
            if not data_url.startswith('data:'):
                return 'unknown'
            
            # Handle malformed data URLs like "data:image/jpeg,image/pjpeg;base64,..."
            # Extract the part between "data:" and ";base64" or first comma
            mime_part = data_url.split(';', 1)[0].replace('data:', '')
            # Take first MIME type if comma-separated
            mime_type = mime_part.split(',')[0].strip()
            
            parts = mime_type.split('/', 1)
            if len(parts) >= 2:
                mime_subtype = parts[1].lower()
                format_map = {
                    'jpeg': 'jpg',
                    'jpg': 'jpg',
                    'png': 'png',
                    'gif': 'gif',
                    'webp': 'webp',
                    'bmp': 'bmp',
                    'svg+xml': 'svg',
                    'x-icon': 'ico',
                    'vnd.microsoft.icon': 'ico',
                    'icon': 'ico',
                    'x-ms-bmp': 'bmp',
                    'tiff': 'tiff',
                    'x-tiff': 'tiff',
                    'avif': 'avif',
                    'heic': 'heic',
                    'heif': 'heif'
                }
                return format_map.get(mime_subtype, mime_subtype)
        except Exception:
            pass
        
        return 'unknown'
    
    def _extract_base64_from_data_url(self, data_url: str) -> str:
        """Extract base64 data from data URL, handling malformed formats"""
        if not data_url:
            return ''
        
        # Look for ";base64," marker and take everything after it
        base64_marker = ';base64,'
        idx = data_url.find(base64_marker)
        if idx != -1:
            return data_url[idx + len(base64_marker):]
        
        # Fallback: split by comma and hope for the best
        if ',' in data_url:
            return data_url.split(',', 1)[1]
        
        return data_url
        
    def decode_and_save_image(
        self, 
        base64_data: str, 
        image_format: str,
        traffic_id: str = None
    ) -> Optional[Path]:
        """
        Decode and save Base64 image
        
        Args:
            base64_data: Base64 encoded image data
            image_format: Image format (jpeg, png, etc.)
            traffic_id: Traffic ID (for naming)
            
        Returns:
            Saved file path
        """
        if not PIL_AVAILABLE:
            logger.warning("PIL not installed, cannot process image")
            return None
        
        # Skip unsupported formats
        unsupported_formats = {'svg', 'unknown'}
        if image_format in unsupported_formats:
            logger.debug(f"Skipping unsupported format: {image_format}")
            return None
            
        try:
            # Decode
            image_bytes = base64.b64decode(base64_data)
            
            # Create image object and validate
            image_io = io.BytesIO(image_bytes)
            image = Image.open(image_io)
            
            # Force load image data to verify validity
            image.load()
            
            # Check if image dimensions are reasonable (exclude corrupted or invalid images)
            width, height = image.size
            if width < 1 or height < 1 or width > 10000 or height > 10000:
                logger.debug(f"Skipping image with abnormal dimensions: {width}x{height}")
                return None
            
            # Handle special formats: convert ico to png for saving
            save_format = image_format
            if image_format == 'ico':
                save_format = 'png'
            
            # Generate filename
            if traffic_id:
                filename = f"{traffic_id}_{hashlib.md5(base64_data[:100].encode()).hexdigest()[:8]}.{save_format}"
            else:
                filename = f"img_{hashlib.md5(base64_data[:100].encode()).hexdigest()[:8]}.{save_format}"
                
            # Save
            if self.output_dir:
                output_path = self.output_dir / filename
                
                # Convert to RGB/RGBA for compatibility
                if save_format in ('jpg', 'jpeg'):
                    # JPEG doesn't support alpha channel
                    if image.mode in ('RGBA', 'LA', 'P'):
                        image = image.convert('RGB')
                
                image.save(output_path)
                self.stats['images_decoded'] += 1
                logger.debug(f"Image saved: {output_path}")
                return output_path
            else:
                self.stats['images_decoded'] += 1
                return None
                
        except Exception as e:
            # Lower log level, as many base64 data are not real images
            logger.debug(f"Image decoding failed: {e}")
            self.stats['errors'] += 1
            return None
            
    def ocr_image(self, image_source) -> Dict[str, Any]:
        """
        Perform OCR recognition on the image.
        
        Uses VisionLLM or pytesseract engine based on configuration.
        VisionLLM offers higher accuracy, especially for complex layouts and Chinese content.
        Pytesseract is faster and can be used offline.
        
        Args:
            image_source: Image source (Path, bytes, or PIL.Image)
            
        Returns:
            OCR result dictionary, including:
            - success: Whether successful
            - text: Recognized text
            - engine: OCR engine used
            - error: Error message (if any)
        """
        if not self.ocr_available:
            return {
                'success': False,
                'error': 'VisionLLM not available',
                'text': '',
                'engine': None
            }
        
        # Use VisionLLM for image content recognition
        return self._ocr_with_vision_llm(image_source)
    
    def _ocr_with_vision_llm(self, image_source) -> Dict[str, Any]:
        """Use VisionLLM for OCR"""
        try:
            # Ensure image path is string
            if isinstance(image_source, Path):
                image_path = str(image_source)
            elif isinstance(image_source, str):
                image_path = image_source
            elif isinstance(image_source, bytes):
                # Temporarily save bytes as file
                import tempfile
                with tempfile.NamedTemporaryFile(suffix='.png', delete=False) as f:
                    f.write(image_source)
                    image_path = f.name
            elif isinstance(image_source, Image.Image):
                # Temporarily save PIL Image as file
                import tempfile
                with tempfile.NamedTemporaryFile(suffix='.png', delete=False) as f:
                    image_source.save(f, format='PNG')
                    image_path = f.name
            else:
                return {'success': False, 'error': 'Invalid image source', 'text': '', 'engine': 'vision_llm'}
            
            # Call VisionLLM's extract_text method
            result = self.vision_llm.extract_text(image_path)
            
            if result.get('success'):
                text = result.get('text', '')
                self.stats['ocr_processed'] += 1
                return {
                    'success': True,
                    'text': text.strip() if text else '',
                    'engine': 'vision_llm'
                }
            else:
                return {
                    'success': False,
                    'error': result.get('error', 'Unknown error'),
                    'text': '',
                    'engine': 'vision_llm'
                }
            
        except Exception as e:
            logger.error(f"VisionLLM OCR recognition failed: {e}")
            self.stats['errors'] += 1
            return {
                'success': False,
                'error': str(e),
                'text': '',
                'engine': 'vision_llm'
            }
            
    def process_traffic_item(self, traffic_item: dict) -> dict:
        """
                Process single traffic record, extract multimodal info
        
        Args:
            traffic_item: Traffic record
            
        Returns:
            Enhanced traffic record, containing multimodal field:
            - images_found: List of detected images
            - ocr_results: List of OCR recognition results
        """
        enhanced = traffic_item.copy()
        multimodal_data = {
            'images_found': [],
            'ocr_results': []
        }
        
        # 1. Check images in response_body (from HTTP response)
        response_body = traffic_item.get('response_body', '')
        if response_body and response_body.startswith('data:image'):
            images = [{
                'type': 'data_url',
                'format': self._extract_image_format_from_data_url(response_body),
                'position': 'response_body',
                'data': self._extract_base64_from_data_url(response_body)
            }]
            
            for img_info in images:
                image_entry = {
                    'type': 'response_image',
                    'format': img_info['format'],
                    'position': 'response_body',
                    'url': traffic_item.get('url', '')
                }
                
                # Decode and save image
                saved_path = self.decode_and_save_image(
                    img_info['data'],
                    img_info['format'],
                    traffic_item.get('traffic_id', '')
                )
                
                if saved_path:
                    image_entry['saved_path'] = str(saved_path)
                    
                    # Execute OCR or Vision LLM analysis
                    ocr_result = self.ocr_image(saved_path)
                    if ocr_result['success'] and ocr_result['text']:
                        image_entry['ocr_text'] = ocr_result['text']
                        multimodal_data['ocr_results'].append({
                            'image': str(saved_path),
                            'text': ocr_result['text']
                        })
                        
                        # Add OCR text to plaintext
                        if 'plaintext' not in enhanced:
                            enhanced['plaintext'] = {}
                        enhanced['plaintext'][f'image_text_{img_info["format"]}'] = ocr_result['text']
                        
                multimodal_data['images_found'].append(image_entry)
        
        # 2. Detect images in content (Base64 embedded in content)
        content = traffic_item.get('content', '')
        images = self.detect_image_in_content(content)
        
        for img_info in images:
            image_entry = {
                'type': img_info['type'],
                'format': img_info['format'],
                'position': img_info['position']
            }
            
            # Try to decode and save image
            saved_path = self.decode_and_save_image(
                img_info['data'],
                img_info['format'],
                traffic_item.get('traffic_id', '')
            )
            
            if saved_path:
                image_entry['saved_path'] = str(saved_path)
                
                # Execute OCR
                ocr_result = self.ocr_image(saved_path)
                if ocr_result['success'] and ocr_result['text']:
                    image_entry['ocr_text'] = ocr_result['text']
                    multimodal_data['ocr_results'].append({
                        'image': str(saved_path),
                        'text': ocr_result['text']
                    })
                    
            multimodal_data['images_found'].append(image_entry)
            
        if multimodal_data['images_found']:
            enhanced['multimodal'] = multimodal_data
            
        return enhanced
        
    def get_stats(self) -> dict:
        """Get processing statistics"""
        return self.stats.copy()


def extract_multimodal_from_traffic(
    traffic_items: List[dict],
    output_dir: Path = None,
    use_vision_llm: bool = False
) -> Tuple[List[dict], dict]:
    """
        Extract multimodal info from traffic list
    
    Args:
        traffic_items: Traffic record list
        output_dir: Image output directory
        use_vision_llm: Whether to use VisionLLM instead of pytesseract for OCR
        
    Returns:
        (Enhanced traffic list, statistics)
    """
    extractor = MultimodalExtractor(output_dir=output_dir, use_vision_llm=use_vision_llm)
    enhanced_items = []
    
    for item in traffic_items:
        enhanced = extractor.process_traffic_item(item)
        enhanced_items.append(enhanced)
        
    stats = extractor.get_stats()
    
    if stats['images_detected'] > 0:
        logger.info(f"Multimodal extraction statistics:")
        logger.info(f"  - Images detected: {stats['images_detected']}")
        logger.info(f"  - Successfully decoded: {stats['images_decoded']}")
        logger.info(f"  - OCR processed: {stats['ocr_processed']} (engine: {stats.get('ocr_engine', 'N/A')})")
        
    return enhanced_items, stats
