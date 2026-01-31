"""
Configuration for VIGIL (Visual Intent-Guided Inconsistency Locator)
"""
import os
import json
from pathlib import Path
from dataclasses import dataclass, field, asdict
from typing import List, Optional

PROJECT_ROOT = Path(__file__).parent.parent
AUTOGLM_ROOT = PROJECT_ROOT / "Open-AutoGLM"
PYTHON_MODULES_ROOT = PROJECT_ROOT / "python_modules"

OUTPUT_DIR = PROJECT_ROOT / "output"
AUTOGLM_OUTPUT_DIR = OUTPUT_DIR / "autoglm_privacy"

AUTOGLM_OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

MITM_PROXY_PORT = 8080

DEFAULT_AUTOGLM_CONFIG = {
    "base_url": "https://open.bigmodel.cn/api/paas/v4",
    "model": "autoglm-phone",
    "api_key": "",
    "device_type": "hdc",
    "max_steps": 50,
    "lang": "cn"
}


@dataclass
class OperationStep:
    """Single operation step in a task path"""
    instruction: str
    wait_seconds: float = 3.0
    description: str = ""
    

@dataclass
class TaskPath:
    """Defines a sequence of operations to execute"""
    name: str
    package_name: str
    steps: List[OperationStep] = field(default_factory=list)
    description: str = ""
    
    def to_dict(self) -> dict:
        return asdict(self)
    
    @classmethod
    def from_dict(cls, data: dict) -> "TaskPath":
        steps = [OperationStep(**s) if isinstance(s, dict) else s for s in data.get("steps", [])]
        return cls(
            name=data["name"],
            package_name=data["package_name"],
            steps=steps,
            description=data.get("description", "")
        )


EXAMPLE_TASK_PATHS = {
    "privacy_policy": TaskPath(
        name="privacy_policy",
        package_name="com.example.app",
        description="Navigate to privacy policy page",
        steps=[
            OperationStep(
                instruction="打开应用，找到并点击'设置'或'我的'",
                wait_seconds=3.0,
                description="进入设置页面"
            ),
            OperationStep(
                instruction="找到并点击'隐私政策'或'隐私设置'或'关于'",
                wait_seconds=3.0,
                description="进入隐私政策页面"
            ),
            OperationStep(
                instruction="滑动页面查看隐私政策内容",
                wait_seconds=5.0,
                description="浏览隐私政策"
            )
        ]
    ),
    "login_flow": TaskPath(
        name="login_flow",
        package_name="com.example.app",
        description="Test login flow and data collection",
        steps=[
            OperationStep(
                instruction="打开应用，找到登录入口",
                wait_seconds=3.0,
                description="找到登录页面"
            ),
            OperationStep(
                instruction="查看登录页面的各种登录方式",
                wait_seconds=3.0,
                description="检查登录选项"
            )
        ]
    )
}


def load_task_path(config_file: Path) -> Optional[TaskPath]:
    """Load task path from JSON config file"""
    if not config_file.exists():
        return None
    try:
        with open(config_file, 'r', encoding='utf-8') as f:
            data = json.load(f)
        return TaskPath.from_dict(data)
    except Exception as e:
        print(f"Failed to load task path: {e}")
        return None


def save_task_path(task_path: TaskPath, config_file: Path):
    """Save task path to JSON config file"""
    with open(config_file, 'w', encoding='utf-8') as f:
        json.dump(task_path.to_dict(), f, ensure_ascii=False, indent=2)


def create_example_config(output_file: Path):
    """Create example task path config file"""
    example = TaskPath(
        name="check_privacy_policy",
        package_name="com.xiaohongshu.app",
        description="检查小红书的隐私政策页面",
        steps=[
            OperationStep(
                instruction="打开小红书应用",
                wait_seconds=5.0,
                description="启动应用"
            ),
            OperationStep(
                instruction="点击底部的'我'标签进入个人中心",
                wait_seconds=3.0,
                description="进入个人中心"
            ),
            OperationStep(
                instruction="点击右上角的设置图标",
                wait_seconds=3.0,
                description="进入设置"
            ),
            OperationStep(
                instruction="向下滑动找到'隐私政策'并点击",
                wait_seconds=5.0,
                description="查看隐私政策"
            )
        ]
    )
    save_task_path(example, output_file)
    print(f"Example config saved to: {output_file}")
