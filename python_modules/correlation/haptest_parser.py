"""
HapTest Event Parser - Convert HapTest transition files to standard event format
"""
import json
from pathlib import Path
from typing import List, Dict
from datetime import datetime
from loguru import logger


def parse_transition_file(transition_file: Path) -> Dict:
    """
    Parse single transition file
    
    Args:
        transition_file: transition JSON file path
        
    Returns:
        Standardized event dictionary
    """
    try:
        data = json.loads(transition_file.read_text(encoding='utf-8'))
        
        # Extract timestamp from filename
        # Format: transition_2025-10-22-17-22-01-020.json
        filename = transition_file.stem
        time_str = filename.replace("transition_", "")
        
        # Convert to millisecond timestamp
        dt = datetime.strptime(time_str, "%Y-%m-%d-%H-%M-%S-%f")
        timestamp_ms = int(dt.timestamp() * 1000)
        
        # Extract event info
        event = data.get('event', {})
        event_type = event.get('type', 'unknown')
        
        # Extract page info
        to_page = data.get('to', {})
        page_path = to_page.get('pagePath', 'unknown')
        bundle_name = to_page.get('bundleName', '')
        ability_name = to_page.get('abilityName', '')
        
        # Extract screenshot path
        snapshot = to_page.get('snapshot', {})
        screenshot_path = snapshot.get('screenCapPath', '')
        
        # Extract component info (if it's a UI interaction event)
        component = event.get('component', {})
        component_type = component.get('type', '')
        component_text = component.get('text', '')
        component_bounds = component.get('bounds', [])
        
        # Build standard event
        standard_event = {
            "eventId": f"haptest_{timestamp_ms}",
            "eventType": event_type,
            "timestamp": timestamp_ms,
            "pageName": page_path,
            "abilityName": ability_name,
            "bundleName": bundle_name,
            "screenshotPath": screenshot_path,
            "component": {
                "type": component_type,
                "text": component_text,
                "bounds": component_bounds
            } if component else None,
            "raw_event": event  # Keep original event data for reference
        }
        
        return standard_event
        
    except Exception as e:
        logger.error(f"Failed to parse transition file {transition_file}: {e}")
        return None


def load_haptest_events(haptest_output_dir: Path) -> List[Dict]:
    """
    Load all events from HapTest output directory
    
    Args:
        haptest_output_dir: HapTest output directory (contains timestamp subdirectory)
        
    Returns:
        Standardized event list, sorted by time
    """
    events = []
    
    # Find timestamp subdirectory
    import re
    timestamp_pattern = re.compile(r'\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}')
    
    for item in haptest_output_dir.iterdir():
        if item.is_dir() and timestamp_pattern.match(item.name):
            events_folder = item / "events"
            
            if not events_folder.exists():
                continue
                
            # Load all transition files
            transition_files = sorted(events_folder.glob("transition_*.json"))
            
            logger.info(f"Found {len(transition_files)} transition files in {events_folder}")
            
            for trans_file in transition_files:
                event = parse_transition_file(trans_file)
                if event:
                    events.append(event)
                    
    # Sort by timestamp
    events.sort(key=lambda e: e['timestamp'])
    
    logger.info(f"Loaded {len(events)} events from HapTest")
    
    return events


def save_standardized_events(events: List[Dict], output_file: Path):
    """
    Save standardized events to JSON file
    
    Args:
        events: Event list
        output_file: Output file path
    """
    output_data = {
        "metadata": {
            "total_events": len(events),
            "source": "haptest_transitions",
            "format_version": "1.0"
        },
        "events": events
    }
    
    output_file.write_text(
        json.dumps(output_data, ensure_ascii=False, indent=2),
        encoding='utf-8'
    )
    
    logger.success(f"Saved {len(events)} standardized events to {output_file}")


def main():
    """Test parser"""
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python haptest_parser.py <haptest_output_dir>")
        sys.exit(1)
        
    haptest_dir = Path(sys.argv[1])
    
    if not haptest_dir.exists():
        logger.error(f"Directory not found: {haptest_dir}")
        sys.exit(1)
        
    # Load events
    events = load_haptest_events(haptest_dir)
    
    # Save standardized events
    output_file = haptest_dir / "standardized_events.json"
    save_standardized_events(events, output_file)
    
    # Display statistics
    event_types = {}
    for event in events:
        etype = event['eventType']
        event_types[etype] = event_types.get(etype, 0) + 1
        
    logger.info("\nEvent type distribution:")
    for etype, count in sorted(event_types.items(), key=lambda x: -x[1]):
        logger.info(f"  {etype}: {count}")


if __name__ == "__main__":
    main()
