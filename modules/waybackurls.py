"""SPECTER Module: waybackurls — Wayback Machine URL extraction"""
from modules.base import BaseModule
from core.graph import KnowledgeGraph, NodeType
from config.settings import Config


class Module(BaseModule):
    name = "waybackurls"

    def run(self, target: str, config: Config, graph: KnowledgeGraph) -> dict:
        if not self.tool_available("waybackurls"):
            return {"count": 0, "unit": "URLs"}
        lines = self.run_tool_lines(
            ["bash", "-c", f"echo {target} | waybackurls"],
            timeout=180,
        )
        urls = [l for l in lines if l.startswith("http")]
        for url in urls:
            graph.get_or_create_node(type=NodeType.ENDPOINT, value=url, source="waybackurls")
        return {"count": len(urls), "unit": "URLs"}


def run(target: str, config: Config, graph: KnowledgeGraph) -> dict:
    return Module().run(target, config, graph)
