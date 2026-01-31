# VIGIL: Visual Intent-Guided Inconsistency Locator for HarmonyOS apps

## Project Overview

VIGIL is an automated system for detecting and analyzing privacy data collection behaviors in HarmonyOS mobile applications. It combines UI automation, network traffic interception, and AI-powered analysis to identify what personal data apps collect during runtime.

## Research Motivation

With increasing privacy regulations (GDPR, CCPA, China's Personal Information Protection Law), understanding how mobile apps collect user data is critical. Traditional approaches rely on:
- **Static analysis**: Limited by code obfuscation and dynamic loading
- **Manual testing**: Time-consuming and inconsistent
- **Network monitoring**: Missing context of user actions

VIGIL addresses these limitations through **dynamic analysis with UI-traffic correlation**.

---

## Technical Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                            VIGIL Pipeline                           │
└─────────────────────────────────────────────────────────────────────┘
                                    │
    ┌───────────────────────────────┼───────────────────────────────┐
    ▼                               ▼                               ▼
┌─────────────┐            ┌─────────────────┐            ┌─────────────┐
│  AutoGLM    │            │   mitmproxy     │            │   HDC       │
│  AI Agent   │            │   Traffic Proxy │            │   Device    │
│             │            │                 │            │   Control   │
│ - UI Auto   │            │ - HTTPS Decrypt │            │ - Info Get  │
│ - Vision AI │            │ - Request Log   │            │ - Screenshot│
│ - Natural   │            │ - Response Cap  │            │ - App Ctrl  │
│   Language  │            │                 │            │             │
└─────────────┘            └─────────────────┘            └─────────────┘
       │                           │                            │
       └───────────────────────────┼────────────────────────────┘
                                   ▼
                    ┌──────────────────────────┐
                    │   Traffic-UI Correlator  │
                    │                          │
                    │ - Timestamp matching     │
                    │ - Event sequence binding │
                    │ - Plaintext extraction   │
                    └──────────────────────────┘
                                   │
                                   ▼
                    ┌──────────────────────────┐
                    │    Privacy Analyzer      │
                    │                          │
                    │ Phase 1: Static Keywords │
                    │ Phase 2: LLM Inference   │
                    │ Phase 3: Device Matching │
                    └──────────────────────────┘
                                   │
                                   ▼
                    ┌──────────────────────────┐
                    │   Privacy Manifest       │
                    │                          │
                    │ - Data types collected   │
                    │ - Collection URLs        │
                    │ - Associated UI actions  │
                    │ - Purposes (inferred)    │
                    └──────────────────────────┘
```

---

## Core Components

### 1. UI Automation (AutoGLM Integration)

**Component**: `autoglm_privacy/controller.py`

Uses [Open-AutoGLM](https://github.com/THUDM/AutoGLM), a vision-language AI agent that:
- Understands natural language task instructions
- Perceives screen content via screenshots
- Executes UI actions (tap, swipe, type)
- Reports thinking process and actions taken

**Key Innovation**: Natural language task specification instead of scripted UI paths.

```python
# Example task definition
{
    "name": "check_pptv_privacy",
    "package_name": "com.pplive.hwapp",
    "steps": [
        {"instruction": "打开PP视频应用", "wait_seconds": 5.0},
        {"instruction": "点击右下角的'我的'标签", "wait_seconds": 3.0},
        {"instruction": "点击设置按钮", "wait_seconds": 3.0}
    ]
}
```

### 2. Traffic Capture & Filtering

**Components**: 
- `python_modules/traffic_capture/httpdump.py` - mitmproxy addon (VigilTrafficCapture)
- `python_modules/traffic_capture/traffic_filter.py` - System traffic filtering
- `python_modules/traffic_capture/content_decoder.py` - Encoding decoder

**Capabilities**:
- HTTPS traffic decryption via mitmproxy
- Automatic decoding of: gzip, base64, hex, URL encoding
- System traffic blacklist (OS updates, telemetry, etc.)
- Plaintext data extraction from requests/responses
- **Warmup Blacklist**: Intelligent filtering of app initialization traffic

**Warmup Blacklist Feature** (New):

Before executing task steps, VIGIL runs a "warmup" phase:
1. Launch app and capture traffic silently for 60 seconds
2. Build a blacklist of initialization URLs and request signatures
3. During task execution, filter out these baseline requests

**Three-tier Matching Algorithm**:
| Rule | Method | Example |
|------|--------|---------|
| 1 | Exact URL match | `http://api.com/init?v=1` |
| 2 | Base URL match | `http://api.com/init` (ignores query) |
| 3 | URL prefix + content signature | Same query params with different URL paths |

This ensures only **task-relevant traffic** is analyzed, reducing noise from app startup behavior.

**Blacklist Categories**:
- HarmonyOS system domains (`*.hicloud.com`, `*.dbankcloud.com`)
- Connectivity checks (`connectivitycheck.*.huawei.com`)
- Analytics SDKs (when not target of analysis)
- CDN and static resources

### 3. Traffic-UI Correlation

**Component**: `python_modules/correlation/correlator.py`

**Algorithm**:
1. Record UI event timestamps from AutoGLM
2. Capture network request timestamps from mitmproxy
3. Match requests to events using time window (default: 5 seconds)
4. Build correlation map: `{UI_Event} → [Network_Requests]`

**Output Structure**:
```python
{
    "ui_event": "点击登录按钮",
    "timestamp": "2026-01-29T16:37:45",
    "requests": [
        {
            "url": "https://api.example.com/login",
            "method": "POST",
            "plaintext_data": {
                "body": {"username": "test", "password": "***"},
                "query": {},
                "headers": {"Authorization": "Bearer xxx"}
            }
        }
    ]
}
```

### 4. Privacy Analysis (Hybrid Approach)

**Component**: `python_modules/privacy_analysis/llm_query.py`

**Three-Phase Detection**:

| Phase | Method | Cost | Accuracy | Use Case |
|-------|--------|------|----------|----------|
| 1 | Static Keywords | Free | High for common patterns | phone, email, imei, etc. |
| 2 | LLM Inference | API cost | High for complex cases | Semantic analysis |
| 3 | Device Matching | Free | Very High | Brand, model, OS version |

**Privacy Categories Detected**:
- Personal Identifiers: phone, email, name, ID card
- Device Info: IMEI, IMSI, MAC, Android ID, OAID
- Location: GPS, cell tower, WiFi positioning
- Behavioral: browsing history, search queries, app usage
- Financial: payment info, transaction records
- Biometric: fingerprint, face recognition data

### 5. Device Information Extraction

**Component**: `python_modules/device/device_info_extractor.py`

Extracts real device info via HDC commands for precise matching:
- Device brand, model, manufacturer
- OS version, build number
- Network info (WiFi SSID, IP)
- Hardware identifiers (when accessible)

---

## Key Technical Innovations

### 1. UI-Traffic Temporal Correlation
Unlike pure network monitoring, VIGIL knows **what user action triggered each request**. This enables:
- Identifying data collection at specific app screens
- Detecting "silent" data collection (no visible UI feedback)
- Building user journey → data flow mappings

### 2. Warmup Blacklist with Content Signature Matching
VIGIL's warmup phase captures app initialization traffic to build an intelligent blacklist:
- **URL-based filtering**: Exact and base URL matching
- **Content signature matching**: Requests with same query parameters but different URL paths are identified as duplicates
- **Result**: Only task-triggered traffic is analyzed, eliminating startup noise

### 3. Hybrid Detection Pipeline
Combining static pattern matching with LLM analysis:
- **Fast path**: Known patterns detected instantly (regex/keywords)
- **Slow path**: Ambiguous data analyzed by LLM
- **Result**: Balance between speed and accuracy

### 4. Multi-Modal Analysis
- Network traffic (structured data)
- Screenshots (visual context)
- Device info (ground truth for matching)

### 5. HarmonyOS-Specific Adaptations
- HDC (HarmonyOS Device Connector) integration
- HarmonyOS system traffic blacklist
- Distributed device handling (tablet/phone collaboration scenarios)

---

## Experimental Results

### Test Case: PP视频 (PPTV) App

| Metric | Result |
|--------|--------|
| Task Steps | 4 |
| Traffic Requests Captured | 20 |
| Events with Data Collection | 18/20 (90%) |
| Privacy Instances Detected | 72 |

**Data Types Found**:
- Device: Model, OS Version, DeviceID, UUID
- Account: Phone Number, Username, Auth Token
- Behavioral: App version, Screen resolution

---

## Current Limitations

### Technical Limitations
1. **Certificate Pinning**: Apps using cert pinning bypass mitmproxy
2. **Proxy Detection**: Some apps detect and refuse proxy connections
3. **Encrypted Payloads**: End-to-end encrypted data within HTTPS
4. **Native Code**: JNI/native library network calls may bypass proxy

### Analysis Limitations
1. **LLM Hallucination**: False positives in privacy detection
2. **Context Loss**: Cannot determine data collection purpose definitively
3. **Incomplete Coverage**: Only analyzes exercised code paths

### Platform Limitations
1. **HarmonyOS Only**: Current HDC integration is HarmonyOS-specific
2. **Root Not Required**: But limits access to some system info
3. **Single Device**: No distributed testing across device ecosystem

---

## Future Research Directions

### Short-term Improvements
1. **Certificate Pinning Bypass**: Frida-based SSL unpinning
2. **Proxy Evasion Detection**: Detect and report when apps avoid proxy
3. **Batch Testing**: Automated testing of multiple apps

### Medium-term Research
1. **Static-Dynamic Hybrid**: Combine with APK decompilation
2. **Privacy Policy Compliance**: Auto-compare detected vs. declared data
3. **Consent Flow Analysis**: Detect dark patterns in permission requests

### Long-term Vision
1. **Cross-Platform**: Extend to Android/iOS
2. **Continuous Monitoring**: Long-running privacy behavior tracking
3. **Privacy Score**: Automated privacy risk scoring system

---

## Usage

### Prerequisites
- Python 3.10+
- mitmproxy installed
- HarmonyOS device with developer mode enabled
- AutoGLM API key (ZhipuAI)

### Run Command
```bash
cd E:\Projects\PrivacyGuard
python -m autoglm_privacy.controller \
    --config task_test.json \
    --ip <DEVICE_IP> \
    --apikey <AUTOGLM_API_KEY> \
    --warmup 60
```

### Command Line Arguments
| Argument | Required | Default | Description |
|----------|----------|---------|-------------|
| `--config` | Yes | - | Path to task definition JSON file |
| `--ip` | Yes | - | Computer IP address for proxy connection |
| `--apikey` | Yes | - | ZhipuAI API key for AutoGLM |
| `--warmup` | No | 60 | Warmup duration in seconds (captures baseline traffic) |
| `--port` | No | 8080 | Proxy port for mitmproxy |

### Configuration Files
- `config/llm_config.json` - LLM API settings
- `config/system_traffic_blacklist.txt` - Domains to ignore
- `task_test.json` - Task definition

---

## Project Structure

```
VIGIL/
├── autoglm_privacy/           # Main controller module
│   ├── controller.py          # Pipeline orchestrator (720+ lines)
│   ├── config.py              # Path configuration
│   └── __init__.py
├── python_modules/            # Core analysis modules
│   ├── traffic_capture/       # Network interception
│   │   ├── httpdump.py        # mitmproxy addon
│   │   ├── traffic_filter.py  # System traffic filter
│   │   ├── content_decoder.py # Encoding decoder
│   │   └── multimodal_extractor.py
│   ├── privacy_analysis/      # Privacy detection
│   │   ├── privacy_analyzer.py
│   │   ├── llm_query.py       # LLM + static matching
│   │   └── vision_llm.py      # Screenshot analysis
│   ├── device/                # Device info extraction
│   │   └── device_info_extractor.py
│   ├── correlation/           # Traffic-UI correlation
│   │   ├── correlator.py
│   │   └── ptg_parser.py
│   └── utils/
│       └── hdc_utils.py       # HarmonyOS device commands
├── Open-AutoGLM/              # UI automation agent
├── config/                    # Configuration files
├── output/                    # Analysis results
└── docs/                      # Documentation
```

---

## Citation

If you use VIGIL in your research, please cite:

```bibtex
@software{vigil2026,
  title = {VIGIL: Visual Intent-Guided Inconsistency Locator for HarmonyOS Applications},
  year = {2026},
  description = {Dynamic privacy analysis through UI automation and traffic correlation}
}
```

---

## License

[To be determined]

## Acknowledgments

- [Open-AutoGLM](https://github.com/THUDM/AutoGLM) - Vision-language UI automation
- [mitmproxy](https://mitmproxy.org/) - HTTPS traffic interception
- OpenRouter/Gemini - LLM analysis backend
