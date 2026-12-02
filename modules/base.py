"""
SPECTER Base Module
Every module inherits this interface.
run() must return: {"count": int, "unit": str, ...extra data}
"""

import subprocess
import json
import shutil
from abc import ABC, abstractmethod
from typing import Optional, Dict, Any, List

from config.settings import Config
from core.graph import KnowledgeGraph


class BaseModule(ABC):

    name:        str = "base"
    phase:       str = "passive"
    description: str = ""

    def run(self, target: str, config: Config, graph: KnowledgeGraph) -> Dict[str, Any]:
        raise NotImplementedError

    # ─── Helpers ──────────────────────────────────────────────────────────────

    def tool_available(self, tool: str) -> bool:
        return shutil.which(tool) is not None

    def run_tool(
        self,
        cmd: List[str],
        timeout: int = 120,
        capture_stderr: bool = False,
    ) -> Optional[str]:
        """Run an external tool and return stdout as string."""
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            return result.stdout
        except subprocess.TimeoutExpired:
            return None
        except FileNotFoundError:
            return None
        except Exception:
            return None

    def run_tool_lines(
        self,
        cmd: List[str],
        timeout: int = 120,
    ) -> List[str]:
        """Run an external tool and return stdout as a list of non-empty lines."""
        output = self.run_tool(cmd, timeout=timeout)
        if not output:
            return []
        return [line.strip() for line in output.splitlines() if line.strip()]

    def run_tool_json(
        self,
        cmd: List[str],
        timeout: int = 120,
    ) -> Optional[Any]:
        """Run an external tool and parse its JSON output."""
        output = self.run_tool(cmd, timeout=timeout)
        if not output:
            return None
        try:
            return json.loads(output)
        except json.JSONDecodeError:
            # Try parsing as JSONL (one JSON object per line)
            results = []
            for line in output.splitlines():
                try:
                    results.append(json.loads(line))
                except Exception:
                    pass
            return results if results else None

    def http_get(
        self,
        url: str,
        headers: dict = None,
        timeout: int = 15,
        params: dict = None,
    ) -> Optional[Any]:
        """Make an HTTP GET request and return the response."""
        try:
            import requests
            resp = requests.get(
                url,
                headers=headers or {},
                timeout=timeout,
                params=params or {},
                verify=True,
            )
            resp.raise_for_status()
            return resp
        except Exception:
            return None

    def http_get_json(self, url: str, headers: dict = None, timeout: int = 15, params: dict = None):
        """HTTP GET + JSON parse."""
        resp = self.http_get(url, headers=headers, timeout=timeout, params=params)
        if resp is None:
            return None
        try:
            return resp.json()
        except Exception:
            return None
