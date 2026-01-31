# Python module initialization file
"""
HarmonyOS App Privacy Detection System - Python Module
"""

__version__ = "1.0.0"
__author__ = "HapTest Team"
__description__ = "Automated Privacy Data Transmission Detection for HarmonyOS Apps"

# Export main components
from .config import (
    PROJECT_ROOT,
    OUTPUT_DIR,
    TRAFFIC_OUTPUT_DIR,
    TRAFFIC_FILTERED_DIR,
    PRIVACY_CATEGORIES
)

from .traffic_capture.httpdump import HarmonyTrafficCapture
from .traffic_capture.capture_manager import TrafficCaptureManager, capture_app_traffic
from .traffic_capture.traffic_filter import filter_all_traffic, filter_single_app

__all__ = [
    'PROJECT_ROOT',
    'OUTPUT_DIR',
    'TRAFFIC_OUTPUT_DIR',
    'TRAFFIC_FILTERED_DIR',
    'PRIVACY_CATEGORIES',
    'HarmonyTrafficCapture',
    'TrafficCaptureManager',
    'capture_app_traffic',
    'filter_all_traffic',
    'filter_single_app',
]
