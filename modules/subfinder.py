"""
SPECTER Module: subfinder
Passive subdomain enumeration from 30+ OSINT sources.
"""

from modules.base import BaseModule
from core.graph import KnowledgeGraph, NodeType, ConfidenceLevel
from config.settings import Config


class Module(BaseModule):
    name        = "subfinder"
    phase       = "passive"
    description = "Passive subdomain enumeration from 30+ OSINT sources"

    def run(self, target: str, config: Config, graph: KnowledgeGraph) -> dict:
        if not self.tool_available("subfinder"):
            return {"count": 0, "unit": "subdomains", "error": "subfinder not installed"}

        cmd = [
            "subfinder",
            "-d",    target,
            "-all",           # use all sources
            "-silent",
            "-t",    str(config.threads),
            "-timeout", str(config.timeout),
        ]

        # Add API keys if available
        if config.shodan_key:
            cmd += ["-key", f"shodan={config.shodan_key}"]
        if config.virustotal_key:
            cmd += ["-key", f"virustotal={config.virustotal_key}"]
        if config.securitytrails_key:
            cmd += ["-key", f"securitytrails={config.securitytrails_key}"]
        if config.certspotter_key:
            cmd += ["-key", f"certspotter={config.certspotter_key}"]

        lines = self.run_tool_lines(cmd, timeout=300)
        subdomains = [l for l in lines if "." in l and not l.startswith("#")]

        for sub in subdomains:
            sub = sub.strip().lower()
            if not sub:
                continue
            graph.get_or_create_node(
                type=NodeType.SUBDOMAIN,
                value=sub,
                source="subfinder",
            )

        return {
            "count":      len(subdomains),
            "unit":       "subdomains",
            "subdomains": subdomains,
        }


def run(target: str, config: Config, graph: KnowledgeGraph) -> dict:
    return Module().run(target, config, graph)
