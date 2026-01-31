"""
Traffic Filter - Filter system traffic, keep app traffic

Enhanced features:
- Encoding detection and decoding (gzip/Base64/Hex/URL-encoding)
- Multimodal privacy information extraction (image detection/OCR)
"""
import json
import sys
from pathlib import Path
from typing import Set, List, Optional
from loguru import logger


sys.path.insert(0, str(Path(__file__).parent.parent))

from config import (
    SYSTEM_TRAFFIC_BLACKLIST,
    TRAFFIC_OUTPUT_DIR,
    TRAFFIC_FILTERED_DIR,
    OUTPUT_DIR
)


from traffic_capture.content_decoder import ContentDecoder, decode_all_traffic
from traffic_capture.multimodal_extractor import MultimodalExtractor, extract_multimodal_from_traffic


def load_blacklist(blacklist_file: Path) -> Set[str]:
    """
    Load system traffic blacklist
    
    Args:
        blacklist_file: Blacklist file path
        
    Returns:
        Set of domains
    """
    if not blacklist_file.exists():
        logger.warning(f"Blacklist file not found: {blacklist_file}")
        return set()
        
    domains = set()
    try:
        with open(blacklist_file, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                # Skip empty lines and comments
                if line and not line.startswith('#'):
                    domains.add(line.lower())
                    
        logger.info(f"Loaded {len(domains)} blacklist domains")
        return domains
        
    except Exception as e:
        logger.error(f"Failed to load blacklist: {e}")
        return set()


def is_system_traffic(url: str, blacklist: Set[str]) -> bool:
    """
    Check if URL belongs to system traffic
    
    Args:
        url: Request URL
        blacklist: Domain blacklist
        
    Returns:
        True if it is system traffic
    """
    url_lower = url.lower()
    
    # Check if URL contains blacklisted domain
    for domain in blacklist:
        if domain in url_lower:
            return True
            
    return False


def extract_plaintext_data(traffic_item: dict, decoder: ContentDecoder = None) -> dict:
    """
    Extract plaintext data (query params and content)
    Supports encoding detection and decoding
    
    Args:
        traffic_item: Traffic record
        decoder: Content decoder instance (optional)
        
    Returns:
        Plaintext data dictionary
    """
    plaintext = {}
    
    if decoder is None:
        decoder = ContentDecoder()
    
    # Extract query params (try to decode)
    query = traffic_item.get('query', {})
    if isinstance(query, dict):
        for k, v in query.items():
            if k and v:  # Skip empty key-values
                # Try to decode query value
                if isinstance(v, str):
                    decode_result = decoder.decode_content(v, max_depth=2)
                    if decode_result['is_decoded']:
                        plaintext[f"query.{k}"] = decode_result['decoded']
                        plaintext[f"query.{k}_encoding"] = decode_result['encoding_chain']
                    else:
                        plaintext[f"query.{k}"] = v
                else:
                    plaintext[f"query.{k}"] = v
                
    # Extract content (if not binary data)
    content = traffic_item.get('content', '')
    if content and isinstance(content, str):
        # Try to decode content
        decode_result = decoder.decode_content(content)
        
        if decode_result['is_decoded']:
            decoded_content = decode_result['decoded']
            plaintext['content_encoding'] = decode_result['encoding_chain']
            
            # If decoded to JSON
            if decode_result['decoded_data']:
                plaintext['content_json'] = decode_result['decoded_data']
            elif len(decoded_content) < 2000:
                plaintext['content'] = decoded_content
            else:
                plaintext['content_preview'] = decoded_content[:1000]
        else:
            # Skip binary data (RAW_CONTENT_ prefix)
            if not content.startswith('RAW_CONTENT_'):
                # If content is short, save directly
                if len(content) < 1000:
                    plaintext['content'] = content
                # If content is long, try to parse as JSON
                else:
                    try:
                        content_json = json.loads(content)
                        plaintext['content_json'] = content_json
                    except:
                        # Save first 500 characters
                        plaintext['content_preview'] = content[:500]
                    
    return plaintext


def filter_traffic_file(
    input_file: Path,
    output_file: Path,
    blacklist: Set[str],
    enable_decode: bool = True,
    enable_multimodal: bool = True,  # Extract images from traffic and recognize content
    image_output_dir: Path = None
) -> dict:
    """
    Filter a single traffic file
    
    Args:
        input_file: Input file path
        output_file: Output file path
        blacklist: Domain blacklist
        enable_decode: Enable encoding decoding
        enable_multimodal: Enable multimodal extraction (detect images in traffic and OCR)
        image_output_dir: Image output directory
        
    Returns:
        Statistics dictionary
    """
    try:
        # Read original traffic data
        with open(input_file, 'r', encoding='utf-8') as f:
            content = f.read()
            
        # Try to parse JSON
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            # If parsing fails, try to fix format (handle incomplete httpdump formatting)
            logger.warning(f"JSON format error, trying to fix: {input_file.name}")
            
            # Remove trailing comma
            content = content.strip()
            if content.endswith(','):
                content = content[:-1]
                
            # Wrap as array
            if content and not content.startswith('['):
                content = f"[{content}]"
                
            try:
                data = json.loads(content)
                # If array, wrap as dict
                if isinstance(data, list):
                    data = {
                        "traffic": data,
                        "package_name": "unknown",
                        "app_name": "unknown"
                    }
            except json.JSONDecodeError as e:
                logger.error(f"Cannot fix JSON format: {e}")
                raise
            
        # Extract traffic list (compatible with different formats)
        if isinstance(data, dict):
            traffic_list = data.get('traffic', [])
            package_name = data.get('package_name', 'unknown')
            app_name = data.get('app_name', 'unknown')
        else:
            traffic_list = data if isinstance(data, list) else []
            package_name = 'unknown'
            app_name = 'unknown'
            
        # Initialize decoder and multimodal extractor
        decoder = ContentDecoder() if enable_decode else None
        multimodal_extractor = None
        if enable_multimodal:
            if image_output_dir is None:
                image_output_dir = OUTPUT_DIR / "images" / package_name
            # Use VisionLLM for OCR to avoid Tesseract format compatibility issues
            multimodal_extractor = MultimodalExtractor(output_dir=image_output_dir, use_vision_llm=True)
        
        # Filter system traffic
        filtered_traffic = []
        system_traffic_count = 0
        decode_stats = {'decoded_items': 0, 'encoding_types': {}}
        multimodal_stats = {'images_found': 0, 'ocr_processed': 0, 'privacy_in_images': 0}
        
        for item in traffic_list:
            url = item.get('url', '')
            
            if is_system_traffic(url, blacklist):
                system_traffic_count += 1
                logger.debug(f"Filtered system traffic: {url}")
            else:
                # 1. Extract plaintext data (with encoding decoding)
                item['plaintext'] = extract_plaintext_data(item, decoder)
                
                # 2. Encoding decoding enhancement
                if enable_decode and decoder:
                    enhanced = decoder.decode_traffic_item(item)
                    if 'decoded_content' in enhanced:
                        item['decoded_content'] = enhanced['decoded_content']
                        item['content_encoding_chain'] = enhanced.get('content_encoding_chain', [])
                        decode_stats['decoded_items'] += 1
                        for enc in enhanced.get('content_encoding_chain', []):
                            decode_stats['encoding_types'][enc] = decode_stats['encoding_types'].get(enc, 0) + 1
                    if 'decoded_query' in enhanced:
                        item['decoded_query'] = enhanced['decoded_query']
                        
                # 3. Multimodal information extraction (image detection + OCR)
                if enable_multimodal and multimodal_extractor:
                    enhanced = multimodal_extractor.process_traffic_item(item)
                    if 'multimodal' in enhanced:
                        item['multimodal'] = enhanced['multimodal']
                        multimodal_stats['images_found'] += len(enhanced['multimodal'].get('images_found', []))
                        multimodal_stats['ocr_processed'] += len(enhanced['multimodal'].get('ocr_results', []))
                        multimodal_stats['privacy_in_images'] += len(enhanced['multimodal'].get('privacy_in_images', []))
                
                filtered_traffic.append(item)
                
        # Build output data
        output_data = {
            "package_name": package_name,
            "app_name": app_name,
            "total_before_filter": len(traffic_list),
            "total_after_filter": len(filtered_traffic),
            "system_traffic_count": system_traffic_count,
            "filter_time": Path(__file__).stat().st_mtime,
            "processing": {
                "decode_enabled": enable_decode,
                "multimodal_enabled": enable_multimodal,
                "decode_stats": decode_stats if enable_decode else None,
                "multimodal_stats": multimodal_stats if enable_multimodal else None
            },
            "traffic": filtered_traffic
        }
        
        # Save filtered data
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(output_data, f, ensure_ascii=False, indent=2)
            
        # Statistics
        stats = {
            "input_file": str(input_file),
            "output_file": str(output_file),
            "total_requests": len(traffic_list),
            "filtered_requests": len(filtered_traffic),
            "system_requests": system_traffic_count,
            "retention_rate": f"{len(filtered_traffic)/len(traffic_list)*100:.1f}%" if traffic_list else "0%",
            "decode_stats": decode_stats,
            "multimodal_stats": multimodal_stats
        }
        
        logger.info(
            f"Filter complete: {input_file.name} | "
            f"{len(traffic_list)} -> {len(filtered_traffic)} requests "
            f"(retained {stats['retention_rate']})"
        )
        
        if enable_decode and decode_stats['decoded_items'] > 0:
            logger.info(f"  Encoding decode: {decode_stats['decoded_items']} items, types: {decode_stats['encoding_types']}")
            
        if enable_multimodal and multimodal_stats['images_found'] > 0:
            logger.info(f"  Multimodal extraction: {multimodal_stats['images_found']} images, OCR: {multimodal_stats['ocr_processed']}, privacy: {multimodal_stats['privacy_in_images']}")
        
        return stats
        
    except Exception as e:
        logger.error(f"Failed to filter file {input_file}: {e}")
        return {
            "input_file": str(input_file),
            "error": str(e)
        }


def filter_all_traffic() -> List[dict]:
    """
    Filter all traffic files
    
    Returns:
        List of statistics
    """
    # Load blacklist
    blacklist = load_blacklist(SYSTEM_TRAFFIC_BLACKLIST)
    
    if not blacklist:
        logger.warning("Blacklist is empty, no filtering will be performed")
        
    # Find all traffic files
    traffic_files = list(TRAFFIC_OUTPUT_DIR.glob("*-simple.json"))
    logger.info(f"Found {len(traffic_files)} traffic files to filter")
    
    if not traffic_files:
        logger.warning(f"No traffic files found, please check directory: {TRAFFIC_OUTPUT_DIR}")
        return []
        
    # Filter each file
    all_stats = []
    for traffic_file in traffic_files:
        output_file = TRAFFIC_FILTERED_DIR / traffic_file.name
        stats = filter_traffic_file(traffic_file, output_file, blacklist)
        all_stats.append(stats)
        
    # Aggregate statistics
    total_requests = sum(s.get('total_requests', 0) for s in all_stats)
    total_filtered = sum(s.get('filtered_requests', 0) for s in all_stats)
    
    logger.info("=" * 60)
    logger.info("Traffic filtering complete")
    logger.info("=" * 60)
    logger.info(f"Files processed: {len(traffic_files)}")
    logger.info(f"Total requests: {total_requests}")
    logger.info(f"Retained requests: {total_filtered}")
    logger.info(f"Filtered requests: {total_requests - total_filtered}")
    logger.info(f"Retention rate: {total_filtered/total_requests*100:.1f}%" if total_requests > 0 else "N/A")
    logger.info(f"Output directory: {TRAFFIC_FILTERED_DIR}")
    logger.info("=" * 60)
    
    return all_stats


def filter_single_app(
    package_name: str, 
    app_name: str = None, 
    session_timestamp: str = None,
    enable_decode: bool = True,
    enable_multimodal: bool = True  # Extract images from traffic and recognize content
) -> dict:
    """
    Filter traffic for a single app
    
    Args:
        package_name: App package name
        app_name: App name (optional)
        session_timestamp: Session timestamp (optional, format: YYYYMMDD_HHMMSS)
        enable_decode: Enable encoding decoding (default True)
        enable_multimodal: Enable multimodal extraction (default True, detect images in traffic and OCR)
        
    Returns:
        Statistics dictionary
    """
    # Load blacklist
    blacklist = load_blacklist(SYSTEM_TRAFFIC_BLACKLIST)
    
    # Find corresponding traffic file
    if session_timestamp:
        # Exact match with timestamp
        if app_name:
            pattern = f"{package_name}-{app_name}-{session_timestamp}-simple.json"
        else:
            pattern = f"{package_name}-*-{session_timestamp}-simple.json"
    else:
        # Compatible with old format
        if app_name:
            pattern = f"{package_name}-{app_name}-*-simple.json"
        else:
            pattern = f"{package_name}-*-simple.json"
        
    traffic_files = list(TRAFFIC_OUTPUT_DIR.glob(pattern))
    
    if not traffic_files:
        logger.error(f"Traffic file not found: {pattern}")
        return {"error": "File not found"}
        
    if len(traffic_files) > 1:
        # Use the latest file
        traffic_files.sort(key=lambda f: f.stat().st_mtime, reverse=True)
        logger.warning(f"Found multiple matching files, using the latest: {traffic_files[0]}")
        
    input_file = traffic_files[0]
    output_file = TRAFFIC_FILTERED_DIR / input_file.name
    
    # Image output directory
    image_output_dir = OUTPUT_DIR / "images" / package_name
    if session_timestamp:
        image_output_dir = image_output_dir / session_timestamp
    
    return filter_traffic_file(
        input_file, 
        output_file, 
        blacklist,
        enable_decode=enable_decode,
        enable_multimodal=enable_multimodal,
        image_output_dir=image_output_dir
    )


if __name__ == "__main__":
    # Configure logger
    logger.add(
        sys.stdout,
        format="<green>{time:YYYY-MM-DD HH:mm:ss}</green> | <level>{level: <8}</level> | <level>{message}</level>",
        level="INFO"
    )
    
    # Run filter
    if len(sys.argv) > 1:
        # Filter specific app
        package_name = sys.argv[1]
        app_name = sys.argv[2] if len(sys.argv) > 2 else None
        filter_single_app(package_name, app_name)
    else:
        # Filter all traffic
        filter_all_traffic()
