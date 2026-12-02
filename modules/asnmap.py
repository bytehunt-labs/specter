"""SPECTER Module: asnmap — ASN to full org IP range discovery"""
from modules.base import BaseModule
from core.graph import KnowledgeGraph, NodeType
from config.settings import Config


class Module(BaseModule):
    name = "asnmap"

    def run(self, target: str, config: Config, graph: KnowledgeGraph) -> dict:
        if not self.tool_available("asnmap"):
            return {"count": 0, "unit": "CIDR ranges"}
        lines = self.run_tool_lines(
            ["asnmap", "-d", target, "-silent"],
            timeout=120,
        )
        cidrs = [l for l in lines if "/" in l]
        for cidr in cidrs:
            graph.get_or_create_node(
                type=NodeType.CIDR, value=cidr, source="asnmap"
            )
        return {"count": len(cidrs), "unit": "CIDR ranges"}


def run(target: str, config: Config, graph: KnowledgeGraph) -> dict:
    return Module().run(target, config, graph)
