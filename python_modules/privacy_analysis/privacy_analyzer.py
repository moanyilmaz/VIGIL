"""
Privacy Analyzer - Coordinate LLM analysis and report generation
"""
import json
import time
import os
from pathlib import Path
from typing import List, Dict, Optional
from loguru import logger
import sys
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

sys.path.insert(0, str(Path(__file__).parent.parent))
from config import CORRELATION_DIR, PRIVACY_ANALYSIS_DIR
from privacy_analysis.llm_query import PrivacyLLM


class PrivacyAnalyzer:
    """Privacy Analyzer"""
    
    def __init__(self, delay_seconds: float = 1.0, session_timestamp: str = None, 
                 device_info=None, package_name: str = None):
        """
        Initialize analyzer
        
        Args:
            delay_seconds: Delay between LLM calls (seconds), prevents rate limiting
            session_timestamp: Session timestamp (optional, format: YYYYMMDD_HHMMSS)
            device_info: DeviceInfoExtractor instance (for static matching optimization)
            package_name: App package name (for session output directory)
        """
        self.llm = PrivacyLLM()
        self.delay = delay_seconds
        self.session_timestamp = session_timestamp or datetime.now().strftime("%Y%m%d_%H%M%S")
        self.package_name = package_name
        self.results = []
        self.ptg_context = None  # PTG page context (shared across session)
        self.ptg = None  # PTG graph object (for per-page queries)
        self.session_output_dir: Optional[Path] = None
        
        if package_name:
            self._init_session_output_dir()
        
        # Set device info extractor (for static matching)
        if device_info:
            self.set_device_info_extractor(device_info)
    
    def set_device_info_extractor(self, extractor):
        """
        Set device info extractor for static matching optimization
        
        Args:
            extractor: DeviceInfoExtractor instance
        """
        self.llm.set_device_info_extractor(extractor)
        if extractor.device_info:
            logger.info(f"[Device] Device info configured for static matching: {extractor.device_info.brand} {extractor.device_info.model}")
    
    def _init_session_output_dir(self):
        if not self.package_name:
            return
        session_dir_name = f"{self.package_name}_{self.session_timestamp}"
        self.session_output_dir = PRIVACY_ANALYSIS_DIR / "sessions" / session_dir_name
        self.session_output_dir.mkdir(parents=True, exist_ok=True)
        self.llm.set_session_output_dir(self.session_output_dir)
        logger.info(f"[Output] Session output directory: {self.session_output_dir}")
    
    def set_package_name(self, package_name: str):
        self.package_name = package_name
        self._init_session_output_dir()
        
    def load_ptg(self, haptest_output_dir: Path, enrich_labels: bool = True) -> bool:
        """
        Load PTG (Page Transition Graph) file
        
        Args:
            haptest_output_dir: HapTest output directory
            enrich_labels: Whether to use VisionLLM to generate semantic labels
            
        Returns:
            Whether loading succeeded
        """
        try:
            from correlation.ptg_parser import (
                PTGParser, 
                get_page_context_for_prompt,
                enrich_ptg_with_semantic_labels
            )
            
            parser = PTGParser()
            ptg_file = parser.find_ptg_file(haptest_output_dir)
            
            if not ptg_file:
                logger.warning(f"PTG file not found in: {haptest_output_dir}")
                return False
            
            ptg = parser.parse_file(ptg_file)
            if ptg:
                # Use VisionLLM to generate semantic labels for pages
                if enrich_labels:
                    cache_file = ptg_file.parent / "ptg_labels_cache.json"
                    logger.info("[Label] Enriching PTG with semantic labels...")
                    ptg = enrich_ptg_with_semantic_labels(ptg, cache_file=cache_file)
                
                self.ptg = ptg
                self.ptg_context = get_page_context_for_prompt(ptg)
                logger.info(f"[Stats] PTG loaded: {ptg.get_node_count()} pages, {ptg.get_edge_count()} transitions")
                return True
            
        except Exception as e:
            logger.warning(f"Failed to load PTG: {e}")
            import traceback
            traceback.print_exc()
        
        return False
    
    def _preprocess_screenshots_parallel(self, correlations: List[Dict], max_workers: int = 4) -> Dict[str, Dict]:
        """
        Preprocess all screenshots in parallel, generate screenshot analysis cache
        
        VisionLLM singleton pattern ensures all calls share the same instance and cache,
        parallel preprocessing here further accelerates the screenshot analysis phase.
        
        Args:
            correlations: Correlation data list
            max_workers: Maximum parallel worker threads
            
        Returns:
            Screenshot path -> analysis result mapping dictionary
        """
        # Collect all unique screenshot paths
        screenshot_paths = set()
        for correlation in correlations:
            screenshot_path = correlation.get('event', {}).get('screenshotPath')
            if screenshot_path and os.path.exists(screenshot_path):
                screenshot_paths.add(screenshot_path)
        
        if not screenshot_paths:
            logger.info("[Screenshot] No screenshots to preprocess")
            return {}
        
        logger.info(f"[Screenshot] Pre-processing {len(screenshot_paths)} unique screenshots in parallel (max_workers={max_workers})...")
        
        # Get VisionLLM singleton
        try:
            from privacy_analysis.vision_llm import get_vision_llm
            vision_llm = get_vision_llm()
        except Exception as e:
            logger.warning(f"Failed to initialize VisionLLM for preprocessing: {e}")
            return {}
        
        # Define single screenshot processing function
        def process_screenshot(path: str) -> tuple:
            """Process single screenshot, return (path, result)"""
            try:
                result = vision_llm.analyze_screenshot(path)
                if result.get('success'):
                    return (path, result)
                else:
                    return (path, None)
            except Exception as e:
                logger.warning(f"Screenshot preprocessing failed for {path}: {e}")
                return (path, None)
        
        # Parallel processing
        results = {}
        processed = 0
        cache_hits = 0
        
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            # Submit all tasks
            future_to_path = {
                executor.submit(process_screenshot, path): path 
                for path in screenshot_paths
            }
            
            # Collect results
            for future in as_completed(future_to_path):
                path, result = future.result()
                processed += 1
                if result:
                    results[path] = result
                    # Check if cache hit (by checking from_cache flag)
                    if result.get('from_cache'):
                        cache_hits += 1
                
                # Progress output (every 10 or on completion)
                if processed % 10 == 0 or processed == len(screenshot_paths):
                    logger.info(f"[Screenshot] Screenshot preprocessing: {processed}/{len(screenshot_paths)} done")
        
        # Output cache statistics
        stats = vision_llm.get_cache_stats() if hasattr(vision_llm, 'get_cache_stats') else {}
        logger.info(f"[Screenshot] Screenshot preprocessing complete: {len(results)} analyzed, {processed - len(results)} failed")
        if stats:
            logger.info(f"[Stats] VisionLLM cache stats: {stats.get('screenshot_cache_size', 0)} cached, "
                       f"{stats.get('cache_hits', 0)} hits, {stats.get('cache_misses', 0)} misses")
        
        return results
    
    def _analyze_single_event(self, correlation: Dict, index: int, total: int) -> Dict:
        """
        Analyze single event (for parallel calls)
        
        Args:
            correlation: Correlation data
            index: Event index (for logging)
            total: Total events count (for logging)
            
        Returns:
            Analysis result dictionary
        """
        event_id = correlation['event'].get('eventId', f'unknown_{index}')
        event_type = correlation['event'].get('eventType', 'unknown')
        request_count = correlation.get('request_count', 0)
        
        try:
            # Get current event's page context (based on screenshot path)
            event_ptg_context = self.ptg_context
            if self.ptg:
                screenshot_path = correlation.get('event', {}).get('screenshotPath')
                if screenshot_path:
                    from correlation.ptg_parser import get_page_context_for_prompt
                    event_ptg_context = get_page_context_for_prompt(self.ptg, screenshot_path)
            
            # LLM analysis (pass PTG context)
            # Screenshots are pre-processed, VisionLLM will hit cache
            llm_result = self.llm.analyze(correlation, ptg_context=event_ptg_context)
            
            # Assemble result
            result = {
                "event_id": event_id,
                "event_type": event_type,
                "page_name": correlation['event'].get('pageName', ''),
                "timestamp": correlation['event']['timestamp'],
                "request_count": request_count,
                "privacy_instances": llm_result.get('privacy_instances', []),
                "details": llm_result.get('details', []),
                "summary": llm_result.get('summary', ''),
                "error": llm_result.get('error'),
                "skipped_llm": llm_result.get('skipped_llm', False),
                "skipped": llm_result.get('skipped', False),
                "_index": index  # For sorting
            }
            
            return result
            
        except Exception as e:
            logger.error(f"Event {event_id} analysis failed: {e}")
            return {
                "event_id": event_id,
                "event_type": event_type,
                "page_name": correlation['event'].get('pageName', ''),
                "timestamp": correlation['event'].get('timestamp', 0),
                "request_count": request_count,
                "privacy_instances": [],
                "details": [],
                "summary": "",
                "error": str(e),
                "_index": index
            }
    
    def _analyze_events_parallel(self, correlations: List[Dict], max_workers: int = 16) -> List[Dict]:
        """
        Analyze all events in parallel
        
        Uses thread pool for parallel event analysis, significantly improves processing speed.
        Note: LLM API may have rate limits, but due to static matching optimization,
        actual LLM calls are greatly reduced.
        
        Args:
            correlations: Correlation data list
            max_workers: Maximum parallel worker threads
            
        Returns:
            Analysis results list in original order
        """
        if not correlations:
            return []
        
        total = len(correlations)
        logger.info(f"[Refresh] Analyzing {total} events in parallel (max_workers={max_workers})...")
        
        results = []
        processed = 0
        privacy_found = 0
        
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            # Submit all tasks, passing index for sorting
            future_to_index = {
                executor.submit(self._analyze_single_event, corr, i, total): i
                for i, corr in enumerate(correlations, 1)
            }
            
            # Collect results
            for future in as_completed(future_to_index):
                result = future.result()
                results.append(result)
                processed += 1
                
                # Count events with privacy data found
                if result.get('privacy_instances'):
                    privacy_found += 1
                
                # Progress output (every 10 or on completion)
                if processed % 10 == 0 or processed == total:
                    logger.info(f"[Search] Event analysis progress: {processed}/{total} done, {privacy_found} with privacy data")
        
        # Sort by original order
        results.sort(key=lambda x: x.get('_index', 0))
        
        # Remove temporary index field and output details
        for result in results:
            result.pop('_index', None)
            event_id = result.get('event_id', 'unknown')
            if result.get('privacy_instances'):
                logger.success(f"  [OK] Event {event_id}: {', '.join(result['privacy_instances'])}")
        
        logger.info(f"[Search] Event analysis complete: {processed} events, {privacy_found} with privacy data")
        
        return results
    
    def _group_correlations_by_step(self, correlations: List[Dict]) -> Dict[str, Dict]:
        step_groups = {}
        
        for corr in correlations:
            event = corr.get('event', {})
            event_id = event.get('eventId', '')
            
            if event_id.startswith('step_'):
                parts = event_id.split('_', 2)
                if len(parts) >= 2:
                    step_num = parts[1]
                    step_id = f"step_{step_num}"
                else:
                    step_id = event_id
            else:
                step_id = 'other'
            
            if step_id not in step_groups:
                step_groups[step_id] = {
                    'step_id': step_id,
                    'step_name': event.get('pageName', step_id),
                    'correlations': []
                }
            
            step_groups[step_id]['correlations'].append(corr)
            
            if event.get('pageName') and step_groups[step_id]['step_name'] == step_id:
                step_groups[step_id]['step_name'] = event.get('pageName')
        
        return step_groups

    def _analyze_single_step(self, step_info: Dict, index: int, total: int) -> Dict:
        step_id = step_info['step_id']
        step_name = step_info['step_name']
        correlations = step_info['correlations']
        
        try:
            event_ptg_context = self.ptg_context
            if self.ptg and correlations:
                screenshot_path = correlations[0].get('event', {}).get('screenshotPath')
                if screenshot_path:
                    from correlation.ptg_parser import get_page_context_for_prompt
                    event_ptg_context = get_page_context_for_prompt(self.ptg, screenshot_path)
            
            result = self.llm.analyze_step(
                step_id=step_id,
                step_name=step_name,
                correlations=correlations,
                ptg_context=event_ptg_context
            )
            
            result['_index'] = index
            return result
            
        except Exception as e:
            logger.error(f"Step {step_id} analysis failed: {e}")
            return {
                "step_id": step_id,
                "step_name": step_name,
                "privacy_instances": [],
                "details": [],
                "collected_data": [],
                "summary": {"total_data_types": 0, "purposes_identified": [], "brief": f"Analysis failed: {str(e)}"},
                "error": str(e),
                "traffic_count": len(correlations),
                "_index": index
            }

    def _analyze_steps_parallel(self, step_groups: Dict[str, Dict], max_workers: int = 8) -> List[Dict]:
        if not step_groups:
            return []
        
        step_list = sorted(step_groups.values(), key=lambda x: x['step_id'])
        total = len(step_list)
        logger.info(f"[Step] Analyzing {total} steps in parallel (max_workers={max_workers})...")
        
        results = []
        processed = 0
        privacy_found = 0
        
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_index = {
                executor.submit(self._analyze_single_step, step_info, i, total): i
                for i, step_info in enumerate(step_list, 1)
            }
            
            for future in as_completed(future_to_index):
                result = future.result()
                results.append(result)
                processed += 1
                
                if result.get('privacy_instances'):
                    privacy_found += 1
                
                if processed % 5 == 0 or processed == total:
                    logger.info(f"[Step] Step analysis progress: {processed}/{total} done, {privacy_found} with privacy data")
        
        results.sort(key=lambda x: x.get('_index', 0))
        
        for result in results:
            result.pop('_index', None)
            step_id = result.get('step_id', 'unknown')
            traffic_count = result.get('traffic_count', 0)
            if result.get('privacy_instances'):
                logger.success(f"  [OK] {step_id} ({traffic_count} traffic): {', '.join(result['privacy_instances'])}")
        
        logger.info(f"[Step] Step analysis complete: {processed} steps, {privacy_found} with privacy data")
        
        return results

    def analyze_file_by_step(self, correlation_file: Path, haptest_output_dir: Optional[Path] = None) -> List[Dict]:
        if not correlation_file.exists():
            logger.error(f"Correlation file not found: {correlation_file}")
            return []
        
        if haptest_output_dir:
            self.load_ptg(haptest_output_dir)
        
        try:
            data = json.loads(correlation_file.read_text(encoding='utf-8'))
        except Exception as e:
            logger.error(f"Failed to load correlation file: {e}")
            return []
        
        correlations = data.get('correlations', [])
        metadata = data.get('metadata', {})
        
        if not self.package_name and metadata.get('package_name'):
            self.set_package_name(metadata.get('package_name'))
        
        step_groups = self._group_correlations_by_step(correlations)
        
        logger.info("=" * 60)
        logger.info("Privacy Analysis Started (Step-Based)")
        logger.info("=" * 60)
        logger.info(f"Correlation file: {correlation_file.name}")
        logger.info(f"Total correlations: {len(correlations)}")
        logger.info(f"Grouped into {len(step_groups)} steps")
        logger.info(f"Total requests: {metadata.get('total_requests', 0)}")
        if self.session_output_dir:
            logger.info(f"Output directory: {self.session_output_dir}")
        logger.info("=" * 60)
        
        logger.info("\n[Start] Phase 1: Parallel screenshot preprocessing...")
        preprocess_start = time.time()
        screenshot_results = self._preprocess_screenshots_parallel(correlations, max_workers=16)
        preprocess_time = time.time() - preprocess_start
        logger.info(f"[Time] Screenshot preprocessing took {preprocess_time:.1f}s")
        
        logger.info("\n[Step] Phase 2: Step-based analysis...")
        analysis_start = time.time()
        
        self.results = self._analyze_steps_parallel(step_groups, max_workers=8)
        
        analysis_time = time.time() - analysis_start
        total_time = time.time() - preprocess_start
        
        skipped_steps = sum(1 for r in self.results if r.get('skipped_llm') or r.get('skipped'))
        llm_calls = len(self.results) - skipped_steps
        
        logger.info("\n" + "=" * 60)
        logger.info("[Stats] Analysis Performance Summary")
        logger.info("=" * 60)
        logger.info(f"  Total correlations: {len(correlations)}")
        logger.info(f"  Total steps: {len(step_groups)}")
        logger.info(f"  Steps skipped (static match/no data): {skipped_steps}")
        logger.info(f"  LLM calls made: {llm_calls}")
        logger.info(f"  Screenshot preprocessing time: {preprocess_time:.1f}s")
        logger.info(f"  Step analysis time: {analysis_time:.1f}s")
        logger.info(f"  Total time: {total_time:.1f}s")
        logger.info("=" * 60)
        
        logger.info(f"\n[OK] Analysis complete: {len(self.results)} steps processed")
        return self.results
        
    def analyze_file(self, correlation_file: Path, haptest_output_dir: Optional[Path] = None) -> List[Dict]:
        """
        Analyze all events in correlation file
        
        Args:
            correlation_file: Correlation data file
            haptest_output_dir: HapTest output directory (optional, for loading PTG)
            
        Returns:
            Analysis results list
        """
        if not correlation_file.exists():
            logger.error(f"Correlation file not found: {correlation_file}")
            return []
        
        # Try to load PTG
        if haptest_output_dir:
            self.load_ptg(haptest_output_dir)
        
        try:
            data = json.loads(correlation_file.read_text(encoding='utf-8'))
        except Exception as e:
            logger.error(f"Failed to load correlation file: {e}")
            return []
        
        correlations = data.get('correlations', [])
        metadata = data.get('metadata', {})
        
        logger.info("=" * 60)
        logger.info("Privacy Analysis Started")
        logger.info("=" * 60)
        logger.info(f"Correlation file: {correlation_file.name}")
        logger.info(f"Total correlations: {len(correlations)}")
        logger.info(f"Total requests: {metadata.get('total_requests', 0)}")
        if self.ptg_context:
            logger.info(f"PTG context: {self.ptg_context.get('app_structure', 'loaded')}")
        logger.info("=" * 60)
        
        # ============= Parallel Preprocessing Phase =============
        # Pre-analyze all screenshots in parallel, utilizing VisionLLM cache
        # This way screenshot results are already cached for subsequent analysis
        logger.info("\n[Start] Phase 1: Parallel screenshot preprocessing...")
        preprocess_start = time.time()
        screenshot_results = self._preprocess_screenshots_parallel(correlations, max_workers=16)
        preprocess_time = time.time() - preprocess_start
        logger.info(f"[Time] Screenshot preprocessing took {preprocess_time:.1f}s")
        
        # ============= Parallel Event Analysis Phase =============
        logger.info("\n[Search] Phase 2: Parallel event analysis...")
        analysis_start = time.time()
        
        # Use parallel analysis
        self.results = self._analyze_events_parallel(correlations, max_workers=16)
        
        analysis_time = time.time() - analysis_start
        total_time = time.time() - preprocess_start
        
        # Count skipped and analyzed events
        skipped_events = sum(1 for r in self.results if r.get('skipped_llm') or r.get('skipped'))
        llm_calls = len(self.results) - skipped_events
        
        # Output statistics
        logger.info("\n" + "=" * 60)
        logger.info("[Stats] Analysis Performance Summary")
        logger.info("=" * 60)
        logger.info(f"  Total events: {len(correlations)}")
        logger.info(f"  Events skipped (static match/no data): {skipped_events}")
        logger.info(f"  LLM calls made: {llm_calls}")
        logger.info(f"  Screenshot preprocessing time: {preprocess_time:.1f}s")
        logger.info(f"  Event analysis time: {analysis_time:.1f}s")
        logger.info(f"  Total time: {total_time:.1f}s")
        logger.info("=" * 60)
        
        logger.info(f"\n[OK] Analysis complete: {len(self.results)} events processed")
        return self.results
        
    def generate_report(self, package_name: str) -> Dict:
        """
        Generate privacy manifest report (Privacy Manifest Report)
        
        Args:
            package_name: App package name
            
        Returns:
            Report dictionary
        """
        logger.info("\nGenerating privacy manifest report...")
        
        # Statistics data
        total_data_types = 0
        data_type_counts = {}
        purpose_counts = {}
        all_collected_data = []
        
        for result in self.results:
            # Count privacy data types
            total_data_types += len(result.get('privacy_instances', []))
            
            for ptype in result.get('privacy_instances', []):
                data_type_counts[ptype] = data_type_counts.get(ptype, 0) + 1
            
            # Count collection purposes
            for detail in result.get('details', []):
                purpose = detail.get('purpose', 'Unknown')
                purpose_counts[purpose] = purpose_counts.get(purpose, 0) + 1
                
                # Collect all data items for manifest generation
                # Support both event-based and step-based results
                all_collected_data.append({
                    "event_id": result.get('event_id') or result.get('step_id', 'unknown'),
                    "event_type": result.get('event_type') or result.get('step_name', 'step'),
                    "page_name": result.get('page_name', ''),
                    "data_type": detail.get('data_type', detail.get('type', 'Unknown')),
                    "value_sample": detail.get('value_sample', detail.get('value', '')),
                    "collection_point": detail.get('collection_point', detail.get('location', '')),
                    "purpose": purpose,
                    "purpose_detail": detail.get('purpose_detail', detail.get('explanation', '')),
                    "data_recipient": detail.get('data_recipient', 'Unknown'),
                    "confidence": detail.get('confidence', 'medium')
                })
        
        # Sort by count
        sorted_data_types = sorted(
            data_type_counts.items(),
            key=lambda x: x[1],
            reverse=True
        )
        sorted_purposes = sorted(
            purpose_counts.items(),
            key=lambda x: x[1],
            reverse=True
        )
        
        # Generate privacy manifest summary (deduplicate and merge similar data)
        privacy_manifest = {}
        for item in all_collected_data:
            dtype = item['data_type']
            purpose = item['purpose']
            key = (dtype, purpose)
            if key not in privacy_manifest:
                privacy_manifest[key] = {
                    "data_type": dtype,
                    "purpose": purpose,
                    "purpose_details": set(),
                    "collection_points": set(),
                    "occurrence_count": 0
                }
            privacy_manifest[key]["purpose_details"].add(item.get('purpose_detail', ''))
            privacy_manifest[key]["collection_points"].add(item.get('collection_point', ''))
            privacy_manifest[key]["occurrence_count"] += 1
        
        # Convert to list format
        manifest_items = []
        for (dtype, purpose), info in privacy_manifest.items():
            manifest_items.append({
                "data_type": dtype,
                "purpose": purpose,
                "purpose_details": list(info["purpose_details"] - {''}),
                "collection_points": list(info["collection_points"] - {''}),
                "occurrence_count": info["occurrence_count"]
            })
        manifest_items.sort(key=lambda x: x["occurrence_count"], reverse=True)
        
        # Generate report
        report = {
            "metadata": {
                "package_name": package_name,
                "analysis_time": datetime.now().isoformat(),
                "total_events_analyzed": len(self.results),
                "events_with_data_collection": len([r for r in self.results if r.get('privacy_instances')]),
                "total_data_collection_instances": total_data_types
            },
            "privacy_manifest": {
                "description": "Summary of personal data collected by this app and purposes",
                "data_types_collected": [t[0] for t in sorted_data_types],
                "purposes_identified": [p[0] for p in sorted_purposes],
                "manifest_items": manifest_items
            },
            "statistics": {
                "data_type_distribution": dict(sorted_data_types),
                "purpose_distribution": dict(sorted_purposes)
            },
            "detailed_results": self.results
        }
        
        # Save report (with timestamp)
        if self.session_timestamp:
            output_file = PRIVACY_ANALYSIS_DIR / f"{package_name}-{self.session_timestamp}-privacy_manifest.json"
        else:
            output_file = PRIVACY_ANALYSIS_DIR / f"{package_name}-privacy_manifest.json"
        output_file.write_text(
            json.dumps(report, ensure_ascii=False, indent=2),
            encoding='utf-8'
        )
        
        # Print summary
        logger.info("\n" + "=" * 60)
        logger.info("Privacy Manifest Report Summary")
        logger.info("=" * 60)
        logger.info(f"[Package] Package: {package_name}")
        logger.info(f"[Stats] Events analyzed: {report['metadata']['total_events_analyzed']}")
        logger.info(f"[Search] Events with data collection: {report['metadata']['events_with_data_collection']}")
        logger.info(f"� Total data collection instances: {total_data_types}")
        
        if sorted_data_types:
            logger.info(f"\n[Device] Data Types Collected:")
            for dtype, count in sorted_data_types[:8]:
                logger.info(f"  • {dtype}: {count} occurrences")
        
        if sorted_purposes:
            logger.info(f"\n[Target] Collection Purposes:")
            for purpose, count in sorted_purposes[:5]:
                logger.info(f"  • {purpose}: {count} instances")
        
        logger.info(f"\n[File] Privacy manifest saved: {output_file}")
        logger.info("=" * 60)
        
        return report


def main():
    """Command line entry point"""
    import argparse
    
    parser = argparse.ArgumentParser(description='Privacy Data Analysis')
    parser.add_argument('package_name', help='App package name')
    parser.add_argument('correlation_file', help='Correlation data file')
    parser.add_argument('--ptg-dir', help='HapTest output directory (containing ptg.dot file)')
    parser.add_argument('-d', '--delay', type=float, default=1.0,
                       help='Delay between LLM calls (seconds), default 1.0')
    
    args = parser.parse_args()
    
    # Configure logger
    logger.add(
        sys.stdout,
        format="<green>{time:HH:mm:ss}</green> | <level>{level: <8}</level> | <level>{message}</level>",
        level="INFO"
    )
    
    # Validate input file
    if args.correlation_file:
        correlation_file = Path(args.correlation_file)
    else:
        correlation_file = CORRELATION_DIR / f"{args.package_name}-correlation.json"
    
    if not correlation_file.exists():
        logger.error(f"Correlation file not found: {correlation_file}")
        logger.info("Please run data correlation first:")
        logger.info(f"  python -m correlation.correlator <haptest_dir> {args.package_name}")
        sys.exit(1)
    
    # Execute analysis
    try:
        analyzer = PrivacyAnalyzer(delay_seconds=args.delay)
        
        # Determine HapTest output directory
        ptg_dir = Path(args.ptg_dir) if args.ptg_dir else None
        
        analyzer.analyze_file(correlation_file, haptest_output_dir=ptg_dir)
        analyzer.generate_report(args.package_name)
    except Exception as e:
        logger.error(f"Analysis failed: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
