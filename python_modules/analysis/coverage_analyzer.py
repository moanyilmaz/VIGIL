"""
Traversal Coverage Analyzer
Analyze HapTest UI traversal coverage
"""
import re
import json
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass
from loguru import logger


@dataclass
class CoverageStats:
    """Coverage statistics"""
    total_pages: int
    total_transitions: int
    total_events: int
    unique_event_types: Dict[str, int]
    pages_per_event: float
    transitions_per_event: float
    avg_revisits: float  # Average visits per page
    exploration_efficiency: float  # Exploration efficiency (new pages/events)


def parse_ptg_file(ptg_path: Path) -> Tuple[int, int, List[str], List[Tuple[str, str]]]:
    """
    Parse PTG DOT file
    
    Returns:
        (page count, transition count, page ID list, edge list)
    """
    content = ptg_path.read_text(encoding='utf-8')
    
    # Extract nodes (pages)
    # Format: "NodeID" [ label = "...", image = "..." ]
    node_pattern = r'"([^"]+)"\s*\[\s*\n?\s*label\s*='
    nodes = re.findall(node_pattern, content)
    
    # Extract edges (transitions)
    # Format: "FromNode" -> "ToNode" [ label = "EventType" ]
    edge_pattern = r'"([^"]+)"\s*->\s*"([^"]+)"'
    edges = re.findall(edge_pattern, content)
    
    return len(nodes), len(edges), nodes, edges


def parse_events_dir(events_dir: Path) -> Tuple[int, Dict[str, int]]:
    """
        Parse events directory
    
    Returns:
        (event count, event type statistics)
    """
    event_files = list(events_dir.glob("transition_*.json"))
    event_types = {}
    
    for f in event_files:
        try:
            data = json.loads(f.read_text(encoding='utf-8'))
            event_type = data.get('event', {}).get('type', 'Unknown')
            event_types[event_type] = event_types.get(event_type, 0) + 1
        except:
            pass
            
    return len(event_files), event_types


def analyze_coverage(output_dir: Path) -> Optional[CoverageStats]:
    """
        Analyze coverage of a single run
    
    Args:
        output_dir: HapTest output directory (contains date subdirectory)
    """
    # Find subdirectory containing ptg.dot
    ptg_files = list(output_dir.glob("*/ptg.dot"))
    if not ptg_files:
        logger.error(f"No ptg.dot found in {output_dir}")
        return None
        
    ptg_path = ptg_files[0]
    session_dir = ptg_path.parent
    events_dir = session_dir / "events"
    
    # Parse PTG
    num_pages, num_transitions, pages, edges = parse_ptg_file(ptg_path)
    
    # Parse events
    num_events, event_types = parse_events_dir(events_dir)
    
    # Calculate statistics
    pages_per_event = num_pages / num_events if num_events > 0 else 0
    transitions_per_event = num_transitions / num_events if num_events > 0 else 0
    
    # Calculate average visits (edges/pages approximation)
    avg_revisits = num_transitions / num_pages if num_pages > 0 else 0
    
    # Exploration efficiency: new pages/events (ideal value close to but <1)
    exploration_efficiency = num_pages / num_events if num_events > 0 else 0
    
    return CoverageStats(
        total_pages=num_pages,
        total_transitions=num_transitions,
        total_events=num_events,
        unique_event_types=event_types,
        pages_per_event=pages_per_event,
        transitions_per_event=transitions_per_event,
        avg_revisits=avg_revisits,
        exploration_efficiency=exploration_efficiency
    )


def print_coverage_report(stats: CoverageStats, app_name: str = "Unknown"):
    """Print coverage report"""
    print("\n" + "=" * 60)
    print(f"[Stats] UI Traversal Coverage Report: {app_name}")
    print("=" * 60)
    
    print(f"\n[Device] Page Coverage:")
    print(f"   • Unique pages discovered: {stats.total_pages}")
    print(f"   • Total transitions: {stats.total_transitions}")
    print(f"   • Total events executed: {stats.total_events}")
    
    print(f"\n[Chart] Efficiency Metrics:")
    print(f"   • Pages per event: {stats.pages_per_event:.3f}")
    print(f"   • Transitions per event: {stats.transitions_per_event:.3f}")
    print(f"   • Avg visits per page: {stats.avg_revisits:.2f}")
    print(f"   • Exploration efficiency: {stats.exploration_efficiency:.3f} ({stats.exploration_efficiency*100:.1f}%)")
    
    print(f"\n[Target] Event Distribution:")
    for event_type, count in sorted(stats.unique_event_types.items(), key=lambda x: -x[1]):
        pct = count / stats.total_events * 100 if stats.total_events > 0 else 0
        bar = "█" * int(pct / 5) + "░" * (20 - int(pct / 5))
        print(f"   • {event_type:20s}: {count:3d} ({pct:5.1f}%) {bar}")
    
    print("\n" + "=" * 60)
    
    # Assessment
    print("\n[Tip] Coverage Assessment:")
    if stats.exploration_efficiency > 0.5:
        print("   [OK] High exploration efficiency - discovering many new pages")
    elif stats.exploration_efficiency > 0.2:
        print("   [WARN] Moderate efficiency - some redundant exploration")
    else:
        print("   [ERROR] Low efficiency - mostly revisiting existing pages")
        
    if stats.avg_revisits < 2:
        print("   [WARN] Low revisit rate - might miss dynamic content")
    elif stats.avg_revisits > 5:
        print("   [WARN] High revisit rate - might be stuck in loops")
    else:
        print("   [OK] Balanced revisit rate")
        
    print("=" * 60)


def analyze_all_runs(base_output_dir: Path) -> List[Dict]:
    """Analyze coverage of all runs"""
    results = []
    
    for run_dir in base_output_dir.glob("test_*"):
        if not run_dir.is_dir():
            continue
            
        app_name = run_dir.name.replace("test_", "").rsplit("_", 1)[0]
        stats = analyze_coverage(run_dir)
        
        if stats:
            results.append({
                "app_name": app_name,
                "run_dir": str(run_dir),
                "stats": stats
            })
            print_coverage_report(stats, app_name)
            
    return results


if __name__ == "__main__":
    import sys
    
    if len(sys.argv) > 1:
        target_dir = Path(sys.argv[1])
    else:
        # Default: analyze most recent run
        target_dir = Path(__file__).parent.parent.parent / "output"
        
    if target_dir.is_dir():
        if (target_dir / "haptest.log").exists():
            # Single run directory
            stats = analyze_coverage(target_dir)
            if stats:
                app_name = target_dir.name.replace("test_", "").rsplit("_", 1)[0]
                print_coverage_report(stats, app_name)
        else:
            # Parent directory of multiple runs
            analyze_all_runs(target_dir)
    else:
        print(f"Directory not found: {target_dir}")
