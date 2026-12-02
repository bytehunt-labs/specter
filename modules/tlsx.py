"""SPECTER Module: tlsx — TLS certificate grabbing from live IPs"""
import json, tempfile, os
from modules.base import BaseModule
from core.graph import KnowledgeGraph, NodeType, EdgeType
from config.settings import Config


class Module(BaseModule):
    name = "tlsx"

    def run(self, target: str, config: Config, graph: KnowledgeGraph) -> dict:
        if not self.tool_available("tlsx"):
            return {"count": 0, "unit": "certs"}

        ips = graph.export_node_list(NodeType.IP)
        if not ips:
            return {"count": 0, "unit": "certs"}

        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write("\n".join(ips[:200]))
            in_file = f.name

        cmd = ["tlsx", "-l", in_file, "-json", "-silent", "-san", "-cn"]
        output = self.run_tool(cmd, timeout=300)
        certs = 0
        new_subs = 0

        if output:
            for line in output.splitlines():
                try:
                    entry = json.loads(line)
                    certs += 1
                    # Extract SANs — often reveal internal/hidden subdomains
                    for san in entry.get("san", []):
                        san = san.strip().lower().lstrip("*.")
                        if target in san:
                            graph.get_or_create_node(
                                type=NodeType.SUBDOMAIN, value=san, source="tlsx"
                            )
                            new_subs += 1
                    # Common name
                    cn = entry.get("subject_cn", "").strip().lower().lstrip("*.")
                    if cn and target in cn:
                        graph.get_or_create_node(
                            type=NodeType.SUBDOMAIN, value=cn, source="tlsx"
                        )
                except Exception:
                    continue

        try:
            os.unlink(in_file)
        except Exception:
            pass

        return {"count": certs, "unit": "certs", "new_subdomains": new_subs}


def run(target: str, config: Config, graph: KnowledgeGraph) -> dict:
    return Module().run(target, config, graph)
