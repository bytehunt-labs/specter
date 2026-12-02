"""
SPECTER Module: gau
GetAllUrls — historical URLs from Wayback Machine, CommonCrawl, OTX, URLScan.
Surfaces forgotten endpoints, old API versions, and backup files.
"""

from modules.base import BaseModule
from core.graph import KnowledgeGraph, NodeType
from config.settings import Config

INTERESTING_EXTENSIONS = {
    ".json", ".xml", ".yaml", ".yml", ".config", ".conf", ".cfg",
    ".bak", ".backup", ".old", ".sql", ".db", ".env", ".log",
    ".swp", ".git", ".svn", ".key", ".pem", ".p12", ".crt",
}

INTERESTING_PATHS = {
    "/api/", "/admin/", "/internal/", "/staging/", "/dev/",
    "/debug/", "/test/", "/backup/", "/.git/", "/swagger/",
    "/graphql", "/actuator", "/.env", "/config/", "/secret",
    "/health", "/metrics", "/status", "/.well-known/",
}


class Module(BaseModule):
    name        = "gau"
    phase       = "passive"
    description = "Historical URLs from Wayback, CommonCrawl, OTX, URLScan"

    def run(self, target: str, config: Config, graph: KnowledgeGraph) -> dict:
        if not self.tool_available("gau"):
            return {"count": 0, "unit": "URLs", "error": "gau not installed"}

        cmd = [
            "gau",
            "--threads",   str(min(config.threads, 10)),
            "--timeout",   str(config.timeout),
            "--providers", "wayback,commoncrawl,otx,urlscan",
            "--subs",           # include subdomains
            target,
        ]

        lines = self.run_tool_lines(cmd, timeout=300)
        urls  = [l for l in lines if l.startswith("http")]

        interesting = []
        subdomains_found = set()

        for url in urls:
            try:
                from urllib.parse import urlparse
                parsed = urlparse(url)
                hostname = parsed.netloc.lower()
                path     = parsed.path.lower()

                # Feed subdomains
                if hostname.endswith(f".{target}") or hostname == target:
                    subdomains_found.add(hostname)
                    graph.get_or_create_node(
                        type=NodeType.SUBDOMAIN,
                        value=hostname,
                        source="gau",
                    )

                # Feed all as endpoints
                endpoint_node = graph.get_or_create_node(
                    type=NodeType.ENDPOINT,
                    value=url,
                    source="gau",
                )

                # Tag interesting ones
                is_interesting = (
                    any(url.lower().endswith(ext) for ext in INTERESTING_EXTENSIONS) or
                    any(pattern in path for pattern in INTERESTING_PATHS)
                )
                if is_interesting:
                    endpoint_node.add_tag("interesting")
                    interesting.append(url)

            except Exception:
                continue

        return {
            "count":        len(urls),
            "unit":         "URLs",
            "subdomains":   len(subdomains_found),
            "interesting":  len(interesting),
        }


def run(target: str, config: Config, graph: KnowledgeGraph) -> dict:
    return Module().run(target, config, graph)
