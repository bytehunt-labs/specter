"""
SPECTER Module: js_analysis
JS bundle intelligence — endpoints, secrets, API routes, source maps.
One of the most underused recon techniques. We do it right.
"""

import re
import json
from typing import List, Set, Dict, Any
from urllib.parse import urljoin, urlparse
from modules.base import BaseModule
from core.graph import KnowledgeGraph, NodeType, EdgeType
from config.settings import Config


# ─── Patterns ─────────────────────────────────────────────────────────────────

# API endpoint patterns in JS
ENDPOINT_PATTERNS = [
    r'["\'`](/api/v\d+/[^"\'`\s]+)["\']',
    r'["\'`](/api/[^"\'`\s]+)["\']',
    r'["\'`](https?://[^"\'`\s]+/api/[^"\'`\s]+)["\']',
    r'(?:fetch|axios\.get|axios\.post|http\.get|http\.post)\s*\(\s*["\']([^"\']+)["\']',
    r'(?:endpoint|baseURL|BASE_URL|apiUrl|API_URL)\s*[:=]\s*["\']([^"\']+)["\']',
    r'(?:url|path)\s*:\s*["\']([/][^"\']+)["\']',
]

# Secret patterns (856+ in production tools — we cover the most critical)
SECRET_PATTERNS = {
    "AWS Access Key":        r'AKIA[0-9A-Z]{16}',
    "AWS Secret Key":        r'["\']?aws.{0,10}secret["\']?\s*[:=]\s*["\']([A-Za-z0-9/+=]{40})["\']',
    "GitHub Token":          r'gh[pousr]_[A-Za-z0-9]{36,}',
    "Google API Key":        r'AIza[0-9A-Za-z\-_]{35}',
    "Firebase URL":          r'https://[a-z0-9-]+\.firebaseio\.com',
    "Firebase API Key":      r'"apiKey"\s*:\s*"(AIza[0-9A-Za-z\-_]{35})"',
    "Stripe Secret Key":     r'sk_live_[0-9a-zA-Z]{24,}',
    "Stripe Publishable Key":r'pk_live_[0-9a-zA-Z]{24,}',
    "Slack Token":           r'xox[baprs]-[0-9A-Za-z\-]{10,}',
    "SendGrid Key":          r'SG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}',
    "Twilio SID":            r'AC[a-z0-9]{32}',
    "JWT Token":             r'eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+',
    "Generic API Key":       r'(?:api[_\-]?key|apikey|api_secret)\s*[:=]\s*["\']([A-Za-z0-9\-_]{20,})["\']',
    "Generic Password":      r'(?:password|passwd|pwd)\s*[:=]\s*["\']([^"\']{8,})["\']',
    "Private Key":           r'-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----',
    "Mapbox Token":          r'pk\.eyJ[A-Za-z0-9\-_]+',
    "Cloudinary URL":        r'cloudinary://[a-z0-9]+:[A-Za-z0-9]+@[a-z0-9]+',
    "Heroku API Key":        r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}',
    "Database URL":          r'(?:mongodb|postgres|mysql|redis|postgresql)://[^\s"\']+',
    "Internal Domain":       r'(?:staging|dev|internal|corp|vpn|intranet)\.[a-z0-9\-\.]+\.[a-z]{2,}',
}

# Source map indicators
SOURCE_MAP_PATTERNS = [
    r'//# sourceMappingURL=([^\s]+)',
    r'//@ sourceMappingURL=([^\s]+)',
]


class Module(BaseModule):
    name        = "js_analysis"
    phase       = "active"
    description = "JS bundle analysis — endpoints, secrets, API routes, source maps"

    def run(self, target: str, config: Config, graph: KnowledgeGraph) -> dict:
        js_urls = self._collect_js_urls(target, graph)

        all_endpoints: Set[str]  = set()
        all_secrets:   List[dict] = []
        all_sourcemaps: Set[str] = set()
        processed = 0

        for js_url in list(js_urls)[:100]:  # Cap at 100 JS files per scan
            content = self._fetch_js(js_url, config.timeout)
            if not content:
                continue

            processed += 1

            # Mine endpoints
            endpoints = self._extract_endpoints(content, js_url)
            all_endpoints.update(endpoints)

            # Mine secrets
            secrets = self._extract_secrets(content, js_url)
            all_secrets.extend(secrets)

            # Find source maps
            maps = self._find_source_maps(content, js_url)
            all_sourcemaps.update(maps)

        # ── Feed graph ────────────────────────────────────────────────────────
        for endpoint in all_endpoints:
            endpoint_node = graph.get_or_create_node(
                type=NodeType.ENDPOINT,
                value=endpoint,
                source="js_analysis",
            )

        for secret in all_secrets:
            secret_node = graph.get_or_create_node(
                type=NodeType.SECRET,
                value=f"{secret['type']}: {secret['value'][:20]}...",
                source="js_analysis",
                metadata={
                    "type":    secret["type"],
                    "value":   secret["value"][:64],  # truncate for safety
                    "js_file": secret["source"],
                },
                tags=["potential_secret", "review_required"],
            )

        # Fetch and analyze source maps (goldmine for internal file structure)
        for map_url in list(all_sourcemaps)[:10]:
            self._analyze_source_map(map_url, target, graph, config.timeout)

        return {
            "count":      len(all_endpoints) + len(all_secrets),
            "unit":       "JS findings",
            "js_files":   processed,
            "endpoints":  len(all_endpoints),
            "secrets":    len(all_secrets),
            "sourcemaps": len(all_sourcemaps),
        }

    def _collect_js_urls(self, target: str, graph: KnowledgeGraph) -> Set[str]:
        """Collect JS URLs from graph (populated by katana/gau/waybackurls)."""
        js_urls: Set[str] = set()
        for node in graph.nodes_of_type(NodeType.ENDPOINT):
            url = node.value
            if url.endswith(".js") or ".js?" in url:
                js_urls.add(url)
        # Also check subdomain nodes for base URLs
        for node in graph.nodes_of_type(NodeType.SUBDOMAIN):
            if "live" in node.tags:
                scheme = "https"
                js_urls.add(f"{scheme}://{node.value}/")
        return js_urls

    def _fetch_js(self, url: str, timeout: int) -> str:
        """Fetch JS content."""
        resp = self.http_get(url, timeout=timeout)
        if resp and resp.status_code == 200:
            ct = resp.headers.get("Content-Type", "")
            if "javascript" in ct or url.endswith(".js") or ".js?" in url:
                return resp.text[:500_000]  # Cap at 500KB
        return ""

    def _extract_endpoints(self, content: str, source_url: str) -> Set[str]:
        """Extract API endpoints from JS content."""
        endpoints: Set[str] = set()
        base = self._base_url(source_url)

        for pattern in ENDPOINT_PATTERNS:
            matches = re.findall(pattern, content, re.IGNORECASE)
            for match in matches:
                match = match.strip()
                if len(match) > 3 and len(match) < 200:
                    # Resolve relative paths
                    if match.startswith("/"):
                        endpoints.add(urljoin(base, match))
                    elif match.startswith("http"):
                        endpoints.add(match)

        return endpoints

    def _extract_secrets(self, content: str, source: str) -> List[dict]:
        """Scan JS content for secret patterns."""
        found = []
        for secret_type, pattern in SECRET_PATTERNS.items():
            matches = re.findall(pattern, content)
            for match in matches:
                value = match if isinstance(match, str) else match[0] if match else ""
                if value and len(value) > 8:
                    # Basic false positive filter
                    if self._is_likely_secret(secret_type, value):
                        found.append({
                            "type":   secret_type,
                            "value":  value,
                            "source": source,
                        })
        return found

    def _is_likely_secret(self, secret_type: str, value: str) -> bool:
        """Filter common false positives."""
        # Skip placeholder values
        fp_values = {
            "your_api_key", "api_key_here", "insert_key", "example",
            "placeholder", "xxxxxxxx", "00000000", "test", "demo",
            "undefined", "null", "none", "false", "true",
        }
        if value.lower() in fp_values:
            return False
        # Skip values that are too uniform (all same char)
        if len(set(value)) < 4:
            return False
        return True

    def _find_source_maps(self, content: str, source_url: str) -> Set[str]:
        """Find source map URLs in JS content."""
        maps: Set[str] = set()
        base = self._base_url(source_url)
        for pattern in SOURCE_MAP_PATTERNS:
            matches = re.findall(pattern, content)
            for match in matches:
                if match.startswith("http"):
                    maps.add(match)
                else:
                    maps.add(urljoin(base, match))
        return maps

    def _analyze_source_map(self, map_url: str, target: str,
                             graph: KnowledgeGraph, timeout: int):
        """Analyze a source map — reveals internal file structure and paths."""
        resp = self.http_get(map_url, timeout=timeout)
        if not resp:
            return
        try:
            data = resp.json()
        except Exception:
            return

        sources = data.get("sources", [])
        for source in sources:
            # Source paths often reveal internal directory structure
            if source and ("node_modules" not in source):
                endpoint_node = graph.get_or_create_node(
                    type=NodeType.ENDPOINT,
                    value=source,
                    source="source_map",
                    tags=["source_map_path", "internal_path"],
                )

    def _base_url(self, url: str) -> str:
        try:
            parsed = urlparse(url)
            return f"{parsed.scheme}://{parsed.netloc}"
        except Exception:
            return url


def run(target: str, config: Config, graph: KnowledgeGraph) -> dict:
    return Module().run(target, config, graph)
