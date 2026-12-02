"""SPECTER Module: theharvester — emails, names, subdomains from OSINT sources"""
import json, tempfile, os
from modules.base import BaseModule
from core.graph import KnowledgeGraph, NodeType
from config.settings import Config


class Module(BaseModule):
    name = "theharvester"

    def run(self, target: str, config: Config, graph: KnowledgeGraph) -> dict:
        tool = "theHarvester" if self.tool_available("theHarvester") else "theharvester"
        if not self.tool_available(tool):
            return {"count": 0, "unit": "OSINT findings"}

        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
            out_file = tf.name

        cmd = [
            tool,
            "-d", target,
            "-b", "anubis,crtsh,dnsdumpster,hackertarget,rapiddns,sublist3r,urlscan",
            "-f", out_file.replace(".json", ""),
            "-l", "500",
        ]
        self.run_tool(cmd, timeout=300)

        emails, subdomains = [], []
        try:
            with open(out_file) as f:
                data = json.load(f)
            for email in data.get("emails", []):
                graph.get_or_create_node(type=NodeType.EMAIL, value=email, source="theharvester")
                emails.append(email)
            for host in data.get("hosts", []):
                sub = host.strip().lower()
                if sub.endswith(target):
                    graph.get_or_create_node(type=NodeType.SUBDOMAIN, value=sub, source="theharvester")
                    subdomains.append(sub)
        except Exception:
            pass
        finally:
            for f in [out_file, out_file.replace(".json", ".xml")]:
                try:
                    os.unlink(f)
                except Exception:
                    pass

        total = len(emails) + len(subdomains)
        return {"count": total, "unit": "OSINT findings", "emails": len(emails), "subdomains": len(subdomains)}


def run(target: str, config: Config, graph: KnowledgeGraph) -> dict:
    return Module().run(target, config, graph)
