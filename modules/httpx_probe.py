"""SPECTER Module: httpx_probe — HTTP probing, tech fingerprinting, status codes"""
import json, tempfile, os
from modules.base import BaseModule
from core.graph import KnowledgeGraph, NodeType, EdgeType
from config.settings import Config


class Module(BaseModule):
    name = "httpx_probe"

    def run(self, target: str, config: Config, graph: KnowledgeGraph) -> dict:
        if not self.tool_available("httpx"):
            return {"count": 0, "unit": "live hosts"}

        subdomains = graph.export_node_list(NodeType.SUBDOMAIN)
        if not subdomains:
            return {"count": 0, "unit": "live hosts"}

        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write("\n".join(subdomains))
            in_file = f.name

        cmd = [
            "httpx",
            "-l",          in_file,
            "-json",
            "-silent",
            "-title",
            "-tech-detect",
            "-status-code",
            "-content-length",
            "-server",
            "-follow-redirects",
            "-threads",    str(config.threads),
            "-timeout",    str(config.timeout),
        ]

        output = self.run_tool(cmd, timeout=600)
        live = 0
        techs_found = 0

        if output:
            for line in output.splitlines():
                try:
                    entry = json.loads(line)
                    url         = entry.get("url", "")
                    host        = entry.get("input", "")
                    status      = entry.get("status_code", 0)
                    title       = entry.get("title", "")
                    server      = entry.get("webserver", "")
                    techs       = entry.get("tech", [])
                    content_len = entry.get("content_length", 0)

                    if not url or status == 0:
                        continue

                    live += 1

                    # Update subdomain node
                    sub_node = graph.get_node(f"subdomain:{host}")
                    if not sub_node:
                        sub_node = graph.get_or_create_node(
                            type=NodeType.SUBDOMAIN, value=host, source="httpx"
                        )
                    sub_node.add_source("httpx")
                    sub_node.add_tag("live")
                    sub_node.metadata.update({
                        "status_code":    status,
                        "title":          title,
                        "server":         server,
                        "content_length": content_len,
                        "url":            url,
                    })

                    # Flag interesting status codes
                    if status in (401, 403):
                        sub_node.add_tag("auth_required")
                    elif status == 200:
                        sub_node.add_tag("open")
                    elif status in (301, 302):
                        sub_node.add_tag("redirect")

                    # Technologies
                    for tech in techs:
                        tech_node = graph.get_or_create_node(
                            type=NodeType.TECHNOLOGY, value=tech, source="httpx",
                            metadata={"host": host},
                        )
                        graph.add_edge(sub_node.id, tech_node.id, EdgeType.USES_TECHNOLOGY)
                        techs_found += 1

                except Exception:
                    continue

        try:
            os.unlink(in_file)
        except Exception:
            pass

        return {"count": live, "unit": "live hosts", "technologies": techs_found}


def run(target: str, config: Config, graph: KnowledgeGraph) -> dict:
    return Module().run(target, config, graph)
