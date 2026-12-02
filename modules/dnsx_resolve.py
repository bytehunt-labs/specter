"""SPECTER Module: dnsx_resolve — mass DNS resolution of all discovered subdomains"""
import tempfile, os
from modules.base import BaseModule
from core.graph import KnowledgeGraph, NodeType, EdgeType
from config.settings import Config


class Module(BaseModule):
    name = "dnsx_resolve"

    def run(self, target: str, config: Config, graph: KnowledgeGraph) -> dict:
        if not self.tool_available("dnsx"):
            return {"count": 0, "unit": "resolved"}

        # Write current subdomains to temp file
        subdomains = graph.export_node_list(NodeType.SUBDOMAIN)
        if not subdomains:
            return {"count": 0, "unit": "resolved"}

        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write("\n".join(subdomains))
            in_file = f.name

        cmd = [
            "dnsx",
            "-l",       in_file,
            "-a",               # A records
            "-cname",           # CNAME records
            "-resp",            # show response
            "-json",
            "-silent",
            "-t",       str(config.threads),
            "-timeout", str(config.timeout),
        ]

        output = self.run_tool(cmd, timeout=600)
        resolved = 0
        cnames   = 0

        if output:
            import json
            for line in output.splitlines():
                try:
                    entry = json.loads(line.strip())
                    host   = entry.get("host", "")
                    a_recs = entry.get("a", [])
                    cname  = entry.get("cname", [])

                    # Update subdomain node
                    sub_node = graph.get_node(f"subdomain:{host}")
                    if not sub_node:
                        sub_node = graph.get_or_create_node(
                            type=NodeType.SUBDOMAIN, value=host, source="dnsx"
                        )
                    sub_node.add_source("dnsx")
                    sub_node.add_tag("dns_verified")

                    # Create IP nodes and edges
                    for ip in a_recs:
                        ip_node = graph.get_or_create_node(
                            type=NodeType.IP, value=ip, source="dnsx"
                        )
                        graph.add_edge(sub_node.id, ip_node.id, EdgeType.RESOLVES_TO)
                        sub_node.metadata["ip"] = ip
                        resolved += 1

                    # CNAME edges
                    for cn in cname:
                        cn_node = graph.get_or_create_node(
                            type=NodeType.SUBDOMAIN, value=cn.rstrip("."), source="dnsx"
                        )
                        graph.add_edge(sub_node.id, cn_node.id, EdgeType.CNAME_TO)
                        # Check for dangling CNAME
                        if not a_recs:
                            cn_node.add_tag("unresolved")
                        cnames += 1

                except Exception:
                    continue

        try:
            os.unlink(in_file)
        except Exception:
            pass

        return {"count": resolved, "unit": "resolved hosts", "cnames": cnames}


def run(target: str, config: Config, graph: KnowledgeGraph) -> dict:
    return Module().run(target, config, graph)
