"""SPECTER Module: naabu_scan — fast port scanning with CDN exclusion"""
import json, tempfile, os
from modules.base import BaseModule
from core.graph import KnowledgeGraph, NodeType, EdgeType
from config.settings import Config

TOP_PORTS = "80,443,8080,8443,8000,8888,3000,3001,4000,4443,5000,6443,9090,9200,9300,27017,5432,3306,6379,11211,2375,2376"


class Module(BaseModule):
    name = "naabu_scan"

    def run(self, target: str, config: Config, graph: KnowledgeGraph) -> dict:
        if not self.tool_available("naabu"):
            return {"count": 0, "unit": "open ports"}

        ips = graph.export_node_list(NodeType.IP)
        if not ips:
            return {"count": 0, "unit": "open ports"}

        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write("\n".join(ips[:500]))
            in_file = f.name

        cmd = [
            "naabu",
            "-l",         in_file,
            "-p",         TOP_PORTS,
            "-json",
            "-silent",
            "-exclude-cdn",
            "-c",         str(config.threads),
            "-timeout",   str(config.timeout * 1000),
        ]

        output = self.run_tool(cmd, timeout=600)
        open_ports = 0

        if output:
            for line in output.splitlines():
                try:
                    entry = json.loads(line)
                    ip   = entry.get("ip", "")
                    port = str(entry.get("port", ""))
                    if ip and port:
                        ip_node = graph.get_node(f"ip:{ip}")
                        if not ip_node:
                            ip_node = graph.get_or_create_node(
                                type=NodeType.IP, value=ip, source="naabu"
                            )
                        port_node = graph.get_or_create_node(
                            type=NodeType.PORT, value=port, source="naabu",
                            metadata={"ip": ip},
                        )
                        graph.add_edge(ip_node.id, port_node.id, EdgeType.HAS_PORT)
                        open_ports += 1
                except Exception:
                    continue

        try:
            os.unlink(in_file)
        except Exception:
            pass

        return {"count": open_ports, "unit": "open ports"}


def run(target: str, config: Config, graph: KnowledgeGraph) -> dict:
    return Module().run(target, config, graph)
