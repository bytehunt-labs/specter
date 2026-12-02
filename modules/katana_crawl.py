"""SPECTER Module: katana_crawl — JS-aware crawler for endpoint and URL discovery"""
import tempfile, os
from modules.base import BaseModule
from core.graph import KnowledgeGraph, NodeType
from config.settings import Config


class Module(BaseModule):
    name = "katana_crawl"

    def run(self, target: str, config: Config, graph: KnowledgeGraph) -> dict:
        if not self.tool_available("katana"):
            return {"count": 0, "unit": "endpoints"}

        # Crawl live hosts
        live = [n.value for n in graph.nodes_of_type(NodeType.SUBDOMAIN) if "live" in n.tags]
        targets = live[:30] if live else [target]  # cap to avoid overload

        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write("\n".join(f"https://{t}" for t in targets))
            in_file = f.name

        cmd = [
            "katana",
            "-l",          in_file,
            "-js-crawl",           # parse JS files
            "-jsluice",            # extract endpoints from JS
            "-silent",
            "-depth",      "3",
            "-concurrency", str(min(config.threads, 20)),
            "-timeout",    str(config.timeout),
            "-no-color",
        ]

        lines = self.run_tool_lines(cmd, timeout=600)
        endpoints = [l for l in lines if l.startswith("http")]

        for ep in endpoints:
            graph.get_or_create_node(type=NodeType.ENDPOINT, value=ep, source="katana")

        try:
            os.unlink(in_file)
        except Exception:
            pass

        return {"count": len(endpoints), "unit": "endpoints"}


def run(target: str, config: Config, graph: KnowledgeGraph) -> dict:
    return Module().run(target, config, graph)
