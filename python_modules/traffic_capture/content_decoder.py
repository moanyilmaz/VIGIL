"""
Content Decoder - Encoding Recognition and Restoration
Supports: gzip, Base64, Hex, URL-encoding, Query String parsing, JSON deep decoding
"""
import base64
import gzip
import zlib
import re
import json
from urllib.parse import unquote, unquote_plus, parse_qs, parse_qsl
from typing import Tuple, Optional, Dict, Any, List, Union
from loguru import logger

# Optional dependency: python-magic for MIME sniffing
try:
    import magic  # type: ignore
    MAGIC_AVAILABLE = True
except Exception:
    magic = None
    MAGIC_AVAILABLE = False

# Optional dependency: blackboxprotobuf for Protobuf blind decoding
try:
    import blackboxprotobuf
    PROTOBUF_AVAILABLE = True
except Exception:
    blackboxprotobuf = None
    PROTOBUF_AVAILABLE = False


class ContentDecoder:
    """
    Content Decoder - Automatically recognize and decode multiple encoding formats
    
    Supported encodings:
    - gzip: Decompress compressed data
    - Base64: Base64 encoding/decoding
    - Hex: Hexadecimal encoding/decoding
    - URL-encoding: URL encoding/decoding
    - Query String: key=value or key1=v1&key2=v2 format parsing
    - JSON deep decoding: Recursive decoding of JSON internal values
    - Unicode escape: \\uXXXX format decoding
    """
    
    # Base64 regex (at least 16 characters of valid Base64, lowered threshold to support more scenarios)
    BASE64_PATTERN = re.compile(r'^[A-Za-z0-9+/]{16,}={0,2}$')
    
    # URL-safe Base64
    BASE64_URL_PATTERN = re.compile(r'^[A-Za-z0-9_-]{16,}={0,2}$')
    
    # Hex string (at least 8 characters, even length)
    HEX_PATTERN = re.compile(r'^[0-9a-fA-F]{8,}$')
    
    # URL encoding pattern
    URL_ENCODED_PATTERN = re.compile(r'%[0-9a-fA-F]{2}')
    
    # Query String pattern: key=value or key1=v1&key2=v2
    QUERY_STRING_PATTERN = re.compile(r'^[a-zA-Z_][a-zA-Z0-9_]*=[^&]+(&[a-zA-Z_][a-zA-Z0-9_]*=[^&]+)*$')
    
    # Single parameter pattern: key=value (value may be encoded content)
    SINGLE_PARAM_PATTERN = re.compile(r'^([a-zA-Z_][a-zA-Z0-9_]*)=(.+)$', re.DOTALL)
    
    # Unicode escape pattern
    UNICODE_ESCAPE_PATTERN = re.compile(r'\\u[0-9a-fA-F]{4}')
    
    # gzip magic bytes
    GZIP_MAGIC = b'\x1f\x8b'
    
    # zlib magic bytes
    ZLIB_MAGIC = [b'\x78\x9c', b'\x78\x01', b'\x78\xda', b'\x78\x5e']
    
    # NDJSON pattern (Newline-Delimited JSON, e.g., Sentry Envelope)
    # Multi-line, each line starts with {
    NDJSON_PATTERN = re.compile(r'^\{.*\}\n\{', re.MULTILINE | re.DOTALL)
    
    # Protobuf magic bytes (varint encoded field number + wire type)
    # Usually starts with 0x08, 0x10, 0x18, etc. (field 1-3 with varint type)
    PROTOBUF_MAGIC_BYTES = [
        b'\x08',  # field 1, varint
        b'\x10',  # field 2, varint  
        b'\x0a',  # field 1, length-delimited
        b'\x12',  # field 2, length-delimited
    ]
    
    def __init__(self):
        self.decode_stats = {
            'gzip': 0,
            'zlib': 0,
            'base64': 0,
            'hex': 0,
            'url_encoding': 0,
            'query_string': 0,
            'unicode_escape': 0,
            'json': 0,
            'json_deep': 0,
            'ndjson': 0,
            'protobuf': 0,
            'binary': 0,
            'failed': 0
        }
        
    def decode_content(self, content: str, max_depth: int = 3) -> Dict[str, Any]:
        """
        Automatically recognize and decode content
        
        Args:
            content: Original content string
            max_depth: Maximum recursive decoding depth (prevent nested encoding)
            
        Returns:
            Decoding result dictionary:
            {
                'original': Original content,
                'decoded': Decoded content,
                'encoding_chain': Encoding chain (e.g., ['base64', 'gzip']),
                'is_decoded': Whether decoding succeeded,
                'decoded_data': Structured data after decoding (if JSON),
                'mime_type': Optional MIME type (depends on python-magic, if available)
            }
        """
        result = {
            'original': content,
            'decoded': content,
            'encoding_chain': [],
            'is_decoded': False,
            'decoded_data': None,
            'mime_type': None
        }
        
        if not content or not isinstance(content, str):
            return result
            
        # Recursive decoding
        current = content
        depth = 0
        
        while depth < max_depth:
            decoded, encoding, mime_type = self._try_decode_once(current)
            
            if encoding:
                result['encoding_chain'].append(encoding)
                result['is_decoded'] = True
                current = decoded
                self.decode_stats[encoding] = self.decode_stats.get(encoding, 0) + 1
                if mime_type and not result.get('mime_type'):
                    result['mime_type'] = mime_type
                depth += 1
            else:
                break
                
        result['decoded'] = current
        
        # Try to parse as JSON and deeply decode JSON internal values
        if result['is_decoded']:
            try:
                parsed = json.loads(current)
                self.decode_stats['json'] += 1
                
                # Deeply decode string values inside JSON
                if isinstance(parsed, dict):
                    decoded_json = self._decode_dict_values(parsed, max_depth=2)
                    if decoded_json != parsed:
                        self.decode_stats['json_deep'] += 1
                    result['decoded_data'] = decoded_json
                elif isinstance(parsed, list):
                    decoded_json = self._decode_list_values(parsed, max_depth=2)
                    if decoded_json != parsed:
                        self.decode_stats['json_deep'] += 1
                    result['decoded_data'] = decoded_json
                else:
                    result['decoded_data'] = parsed
            except:
                pass
        else:
            # Even without outer decoding, try to parse as JSON and deeply decode
            try:
                parsed = json.loads(current)
                if isinstance(parsed, dict):
                    decoded_json = self._decode_dict_values(parsed, max_depth=2)
                    if decoded_json != parsed:
                        result['is_decoded'] = True
                        result['encoding_chain'].append('json_deep')
                        self.decode_stats['json_deep'] += 1
                        result['decoded'] = json.dumps(decoded_json, ensure_ascii=False)
                    result['decoded_data'] = decoded_json
                elif isinstance(parsed, list):
                    decoded_json = self._decode_list_values(parsed, max_depth=2)
                    if decoded_json != parsed:
                        result['is_decoded'] = True
                        result['encoding_chain'].append('json_deep')
                        self.decode_stats['json_deep'] += 1
                        result['decoded'] = json.dumps(decoded_json, ensure_ascii=False)
                    result['decoded_data'] = decoded_json
            except:
                pass
                
        return result
        
    def _try_decode_once(self, content: str) -> Tuple[str, Optional[str], Optional[str]]:
        """
        Try one decoding attempt
        
        Returns:
            (decoded_result, encoding_type, MIME_type) or (original_content, None, None)
        """
        mime_type = None
        
        # 0. Try Unicode escape decoding
        unicode_decoded = self._try_unicode_unescape(content)
        if unicode_decoded and unicode_decoded != content:
            return unicode_decoded, 'unicode_escape', mime_type
        
        # 1. Try URL decoding
        url_decoded = self._try_url_decode(content)
        if url_decoded and url_decoded != content:
            return url_decoded, 'url_encoding', mime_type
            
        # 2. Try Base64 decoding
        base64_decoded = self._try_base64_decode(content)
        if base64_decoded:
            mime_type = self._sniff_mime(base64_decoded)
            if isinstance(base64_decoded, bytes):
                gzip_decoded = self._try_gzip_decompress(base64_decoded)
                if gzip_decoded:
                    return gzip_decoded, 'base64+gzip', mime_type
                # Try to convert to string
                try:
                    return base64_decoded.decode('utf-8'), 'base64', mime_type
                except:
                    return base64_decoded.hex(), 'base64_binary', mime_type
                    
        # 3. Try Hex decoding
        hex_decoded = self._try_hex_decode(content)
        if hex_decoded:
            mime_type = self._sniff_mime(hex_decoded)
            # Check if it's gzip compressed data
            gzip_decoded = self._try_gzip_decompress(hex_decoded)
            if gzip_decoded:
                return gzip_decoded, 'hex+gzip', mime_type
            # Try to convert to string
            try:
                return hex_decoded.decode('utf-8'), 'hex', mime_type
            except:
                pass
                
        # 4. Handle RAW_CONTENT_ prefix (hexadecimal content generated by httpdump)
        if content.startswith('RAW_CONTENT_'):
            hex_str = content[12:]  # Remove prefix
            hex_decoded = self._try_hex_decode(hex_str)
            if hex_decoded:
                mime_type = self._sniff_mime(hex_decoded)
                gzip_decoded = self._try_gzip_decompress(hex_decoded)
                if gzip_decoded:
                    return gzip_decoded, 'raw_hex+gzip', mime_type
                try:
                    return hex_decoded.decode('utf-8'), 'raw_hex', mime_type
                except:
                    pass
        
        # 5. Try to parse Query String format (key=value or key1=v1&key2=v2)
        query_decoded = self._try_query_string_decode(content)
        if query_decoded and query_decoded != content:
            return query_decoded, 'query_string', mime_type
        
        # 6. Try to parse NDJSON (Newline-Delimited JSON, e.g., Sentry Envelope)
        ndjson_decoded = self._try_ndjson_decode(content)
        if ndjson_decoded:
            return ndjson_decoded, 'ndjson', mime_type
        
        # 7. Detect binary/Protobuf data (mark but don't decode)
        binary_info = self._detect_binary_data(content)
        if binary_info:
            return binary_info, 'binary', mime_type
                    
        return content, None, mime_type
    
    def _try_unicode_unescape(self, content: str) -> Optional[str]:
        """Try Unicode escape decoding (\\\\uXXXX)"""
        if not self.UNICODE_ESCAPE_PATTERN.search(content):
            return None
        
        try:
            # Use unicode_escape decoding
            # First encode as latin1, then decode with unicode_escape
            decoded = content.encode('latin1').decode('unicode_escape')
            if decoded != content:
                return decoded
        except:
            pass
        
        return None
    
    def _try_ndjson_decode(self, content: str) -> Optional[str]:
        """
        Try to parse NDJSON (Newline-Delimited JSON) format
        Common in: Sentry Envelope, log streams, etc.
        
        Format example:
        {"sent_at":"2025-12-15T01:30:38.895Z","sdk":{...}}
        {"type":"session"}
        {"sid":"900cc132...","init":true,...}
        """
        if '\n' not in content:
            return None
        
        # Check if it's multi-line JSON
        lines = content.strip().split('\n')
        if len(lines) < 2:
            return None
        
        # Try to parse each line
        parsed_lines = []
        valid_count = 0
        
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
                parsed_lines.append(parsed)
                valid_count += 1
            except:
                # If not JSON, keep original line
                parsed_lines.append(line)
        
        # If at least 2 lines are valid JSON, consider it NDJSON
        if valid_count >= 2:
            return json.dumps(parsed_lines, ensure_ascii=False)
        
        return None
    
    def _detect_binary_data(self, content: str) -> Optional[str]:
        """
        Detect and try to decode binary data (Protobuf, encrypted data, etc.)
        
        If it's Protobuf and blackboxprotobuf library is available, try blind decoding
        Otherwise return meta info for subsequent analysis
        
        Returns:
            JSON string containing decoded result or meta info, or None
        """
        if not content:
            return None
        
        # Calculate non-ASCII character ratio
        try:
            non_ascii = sum(1 for c in content if ord(c) > 127 or ord(c) < 32)
            ratio = non_ascii / len(content)
        except:
            return None
        
        # If non-ASCII ratio is less than 10%, not binary
        if ratio < 0.1:
            return None
        
        # Convert to bytes for analysis
        try:
            raw_bytes = content.encode('latin-1')
        except:
            return None
        
        result = {
            '_binary_info': True,
            'length': len(raw_bytes),
            'non_ascii_ratio': round(ratio * 100, 1),
            'hex_preview': raw_bytes[:32].hex(),
            'type': 'unknown_binary'
        }
        
        # Detect Protobuf characteristics
        is_protobuf = False
        if len(raw_bytes) > 0:
            first_byte = raw_bytes[0]
            wire_type = first_byte & 0x07
            field_num = first_byte >> 3
            
            # Protobuf wire type can only be 0-5
            # Common starts: 0x08 (field 1, varint), 0x0a (field 1, length-delimited)
            if wire_type <= 5 and field_num > 0 and field_num < 20:
                is_protobuf = True
                result['type'] = 'protobuf'
                result['first_field'] = field_num
                result['wire_type'] = wire_type
        
        # Detect GrowingIO characteristics (specific magic bytes)
        if raw_bytes[:2] == b'\x36\x86':
            result['type'] = 'growingio_protobuf'
            is_protobuf = True
        
        # Detect ByteDance SDK characteristics
        if raw_bytes[:4] == b'\x08\xc4\x90\x80':
            result['type'] = 'bytedance_sdk_protobuf'
            is_protobuf = True
        
        # If Protobuf and blackboxprotobuf available, try blind decoding
        if is_protobuf and PROTOBUF_AVAILABLE:
            try:
                message, typedef = blackboxprotobuf.decode_message(raw_bytes)
                result['protobuf_decoded'] = True
                result['protobuf_fields'] = {}
                
                # Extract decoded fields (convert to serializable format)
                for field_num, value in message.items():
                    if isinstance(value, bytes):
                        # Binary field, try to decode as UTF-8 or keep hex
                        try:
                            result['protobuf_fields'][field_num] = value.decode('utf-8')
                        except:
                            result['protobuf_fields'][field_num] = f"<bytes:{len(value)}>"
                    elif isinstance(value, (int, float, str, bool)):
                        result['protobuf_fields'][field_num] = value
                    elif isinstance(value, list):
                        result['protobuf_fields'][field_num] = f"<list:{len(value)}>"
                    else:
                        result['protobuf_fields'][field_num] = str(value)[:100]
                
                # Record field type definition
                result['protobuf_typedef'] = {k: v.get('type', 'unknown') for k, v in typedef.items()}
                
                self.decode_stats['protobuf'] += 1
            except Exception as e:
                result['protobuf_decode_error'] = str(e)[:100]
        
        return json.dumps(result, ensure_ascii=False)
    
    def _try_query_string_decode(self, content: str) -> Optional[str]:
        """
        Try to parse and decode Query String format
        Supports: key=value or key1=v1&key2=v2
        """
        # Check if single parameter format (key=encodedValue)
        single_match = self.SINGLE_PARAM_PATTERN.match(content)
        if single_match:
            key = single_match.group(1)
            value = single_match.group(2)
            
            # Check if value doesn't contain & (truly single parameter)
            if '&' not in value:
                # Recursively decode value
                decoded_value = self._decode_value_recursive(value)
                if decoded_value != value:
                    return json.dumps({key: decoded_value}, ensure_ascii=False)
        
        # Check if multi-parameter Query String format
        if '=' in content and '&' in content:
            try:
                # Parse query string
                params = parse_qsl(content, keep_blank_values=True)
                if params:
                    decoded_params = {}
                    any_decoded = False
                    for key, value in params:
                        decoded_value = self._decode_value_recursive(value)
                        decoded_params[key] = decoded_value
                        if decoded_value != value:
                            any_decoded = True
                    
                    if any_decoded:
                        return json.dumps(decoded_params, ensure_ascii=False)
            except:
                pass
        
        return None
    
    def _decode_value_recursive(self, value: str, max_depth: int = 3) -> Union[str, dict, list]:
        """
        Recursively decode a single value
        
        Returns:
            Decoded value (may be string, dict, or list)
        """
        if not value or max_depth <= 0:
            return value
        
        current = value
        depth = 0
        
        while depth < max_depth:
            # Try various decodings
            decoded = None
            
            # 1. URL decoding
            url_decoded = self._try_url_decode(current)
            if url_decoded and url_decoded != current:
                current = url_decoded
                depth += 1
                continue
            
            # 2. Base64 decoding
            base64_decoded = self._try_base64_decode(current)
            if base64_decoded:
                try:
                    # Check if compressed data
                    gzip_decoded = self._try_gzip_decompress(base64_decoded)
                    if gzip_decoded:
                        current = gzip_decoded
                        depth += 1
                        continue
                    # Convert to string
                    decoded_str = base64_decoded.decode('utf-8')
                    current = decoded_str
                    depth += 1
                    continue
                except:
                    pass
            
            # No more decoding to do
            break
        
        # Try parsing as JSON
        try:
            parsed = json.loads(current)
            # If dict or list, recursively decode internal string values
            if isinstance(parsed, dict):
                return self._decode_dict_values(parsed, max_depth - depth)
            elif isinstance(parsed, list):
                return self._decode_list_values(parsed, max_depth - depth)
            return parsed
        except:
            return current
    
    def _decode_dict_values(self, d: dict, max_depth: int = 2) -> dict:
        """Recursively decode string values in dictionary"""
        if max_depth <= 0:
            return d
        
        result = {}
        for key, value in d.items():
            if isinstance(value, str):
                result[key] = self._decode_value_recursive(value, max_depth)
            elif isinstance(value, dict):
                result[key] = self._decode_dict_values(value, max_depth - 1)
            elif isinstance(value, list):
                result[key] = self._decode_list_values(value, max_depth - 1)
            else:
                result[key] = value
        return result
    
    def _decode_list_values(self, lst: list, max_depth: int = 2) -> list:
        """Recursively decode string values in list"""
        if max_depth <= 0:
            return lst
        
        result = []
        for item in lst:
            if isinstance(item, str):
                result.append(self._decode_value_recursive(item, max_depth))
            elif isinstance(item, dict):
                result.append(self._decode_dict_values(item, max_depth - 1))
            elif isinstance(item, list):
                result.append(self._decode_list_values(item, max_depth - 1))
            else:
                result.append(item)
        return result
        
    def _try_url_decode(self, content: str) -> Optional[str]:
        """Try URL decoding"""
        if not self.URL_ENCODED_PATTERN.search(content):
            return None
            
        try:
            # First try unquote_plus (handles + sign)
            decoded = unquote_plus(content)
            if decoded != content:
                return decoded
            # Then try regular unquote
            decoded = unquote(content)
            if decoded != content:
                return decoded
        except:
            pass
            
        return None
        
    def _try_base64_decode(self, content: str) -> Optional[bytes]:
        """
        Try Base64 decoding
        
        Enhanced features:
        - Auto-pad missing = padding
        - Support standard and URL-safe Base64
        - Smart validation of decoded result
        """
        # Clean content
        cleaned = content.strip()
        
        # Check if matches Base64 pattern
        if not (self.BASE64_PATTERN.match(cleaned) or self.BASE64_URL_PATTERN.match(cleaned)):
            return None
        
        # Try different decoding methods
        for decode_func, pad_needed in [
            (base64.b64decode, True),
            (base64.urlsafe_b64decode, True),
        ]:
            # Try original content
            try:
                decoded = decode_func(cleaned, validate=True)
                if self._is_meaningful_bytes(decoded):
                    return decoded
            except:
                pass
            
            # Try padding
            if pad_needed:
                # Base64 length should be multiple of 4
                missing_padding = (4 - len(cleaned) % 4) % 4
                if missing_padding > 0:
                    padded = cleaned + '=' * missing_padding
                    try:
                        decoded = decode_func(padded, validate=True)
                        if self._is_meaningful_bytes(decoded):
                            return decoded
                    except:
                        pass
            
        return None
        
    def _try_hex_decode(self, content: str) -> Optional[bytes]:
        """Try Hex decoding"""
        # Clean content
        cleaned = content.strip().replace(' ', '').replace('\n', '')
        
        # Check if matches Hex pattern
        if not self.HEX_PATTERN.match(cleaned):
            return None
            
        # Length must be even
        if len(cleaned) % 2 != 0:
            return None
            
        try:
            decoded = bytes.fromhex(cleaned)
            if self._is_meaningful_bytes(decoded):
                return decoded
        except:
            pass
            
        return None
        
    def _try_gzip_decompress(self, data: bytes) -> Optional[str]:
        """Try gzip/zlib decompression"""
        if not data or len(data) < 2:
            return None
            
        # Check gzip magic bytes
        if data[:2] == self.GZIP_MAGIC:
            try:
                decompressed = gzip.decompress(data)
                return decompressed.decode('utf-8')
            except:
                pass
                
        # Check zlib magic bytes
        for magic in self.ZLIB_MAGIC:
            if data[:2] == magic:
                try:
                    decompressed = zlib.decompress(data)
                    return decompressed.decode('utf-8')
                except:
                    pass
                    
        # Try raw deflate
        try:
            decompressed = zlib.decompress(data, -zlib.MAX_WBITS)
            return decompressed.decode('utf-8')
        except:
            pass
            
        return None
        
    def _is_meaningful_bytes(self, data: bytes) -> bool:
        """Check if byte data is meaningful"""
        if not data:
            return False
            
        # Check if compressed data
        if data[:2] == self.GZIP_MAGIC:
            return True
        for magic in self.ZLIB_MAGIC:
            if data[:2] == magic:
                return True
                
        # Check if mostly printable characters
        printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
        ratio = printable / len(data) if data else 0
        
        return ratio > 0.5  # Over 50% are printable characters

    def _sniff_mime(self, data: bytes) -> Optional[str]:
        """
        Optional MIME sniffing (depends on python-magic).
        Returns MIME string or None.
        """
        if not MAGIC_AVAILABLE or not data:
            return None
        try:
            detector = magic.Magic(mime=True)  # type: ignore
            return detector.from_buffer(data)
        except Exception:
            return None
        
    def decode_traffic_item(self, traffic_item: dict) -> dict:
        """
        Decode all possibly encoded fields in traffic record
        
        Args:
            traffic_item: Traffic record
            
        Returns:
            Enhanced traffic record (with decoded_* fields added)
        """
        enhanced = traffic_item.copy()
        
        # Decode content (supports string or list form of payload)
        content = traffic_item.get('content', '')
        if content:
            # Case 1: Content is string, try direct decoding using original logic
            if isinstance(content, str):
                decode_result = self.decode_content(content)
                if decode_result['is_decoded']:
                    enhanced['decoded_content'] = decode_result['decoded']
                    enhanced['content_encoding_chain'] = decode_result['encoding_chain']
                    if decode_result.get('mime_type'):
                        enhanced['decoded_content_mime'] = decode_result['mime_type']
                    if decode_result['decoded_data']:
                        enhanced['decoded_content_json'] = decode_result['decoded_data']
                else:
                    # Case 1.1: String might be JSON array/object, try parsing then decode internal strings
                    try:
                        parsed = json.loads(content)
                        decoded_items = []
                        encoding_chain = []
                        if isinstance(parsed, list):
                            for val in parsed:
                                if isinstance(val, str):
                                    dr = self.decode_content(val)
                                    if dr['is_decoded']:
                                        decoded_items.append(dr['decoded'])
                                        encoding_chain.extend(dr['encoding_chain'])
                        if decoded_items:
                            enhanced['decoded_content'] = decoded_items
                            if encoding_chain:
                                enhanced['content_encoding_chain'] = encoding_chain
                    except Exception:
                        pass
            # Case 2: Content is already a list (common for batch uploaded JSON arrays)
            elif isinstance(content, list):
                decoded_items = []
                encoding_chain = []
                mime_types = []
                for val in content:
                    if isinstance(val, str):
                        dr = self.decode_content(val)
                        if dr['is_decoded']:
                            decoded_items.append(dr['decoded'])
                            encoding_chain.extend(dr['encoding_chain'])
                            if dr.get('mime_type'):
                                mime_types.append(dr['mime_type'])
                if decoded_items:
                    enhanced['decoded_content'] = decoded_items
                    if encoding_chain:
                        enhanced['content_encoding_chain'] = encoding_chain
                    if mime_types:
                        enhanced['decoded_content_mime'] = mime_types
                    
        return enhanced
        
    def get_stats(self) -> dict:
        """Get decoding statistics"""
        return self.decode_stats.copy()


def decode_all_traffic(traffic_items: List[dict]) -> Tuple[List[dict], dict]:
    """
        Decode all traffic records
    
    Args:
        traffic_items: Traffic record list
        
    Returns:
        (Enhanced traffic list, statistics)
    """
    decoder = ContentDecoder()
    enhanced_items = []
    
    for item in traffic_items:
        enhanced = decoder.decode_traffic_item(item)
        enhanced_items.append(enhanced)
        
    stats = decoder.get_stats()
    logger.info(f"Content decoding statistics: {stats}")
    
    return enhanced_items, stats


# Convenience function
def decode_string(content: str) -> str:
    """
    Decode single string
    
    Args:
        content: Possibly encoded content
        
    Returns:
        Decoded content
    """
    decoder = ContentDecoder()
    result = decoder.decode_content(content)
    return result['decoded']