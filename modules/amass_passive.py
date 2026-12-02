"""
SPECTER Module: amass_passive
Deep passive DNS + ASN + org enumeration via OWASP Amass.
Uniquely strong at ASN-level discovery — finds the full org IP space.
"""

import json
from modules.base import BaseModule
from core.graph import KnowledgeGraph, NodeType
from config.settings import Config


class Module(BaseModule):
    name        = "amass_passive"
    phase       = "passive"
    description = "Deep passive DNS + ASN + org enumeration"

    def run(self, target: str, config: Config, graph: KnowledgeGraph) -> dict:
        if not self.tool_available("amass"):
            return {"count": 0, "unit": "subdomains", "error": "amass not installed"}

        cmd = [
            "amass", "enum",
            "-passive",
            "-d",       target,
            "-json",    "/tmp/specter_amass.json",
            "-timeout", str(max(config.timeout, 60)),
        ]

        self.run_tool(cmd, timeout=600)

        subdomains = []
        asns       = []

        try:
            with open("/tmp/specter_amass.json") as f:
                for line in f:
                    try:
                        entry = json.loads(line.strip())
                        name = entry.get("name", "")
                        if name and name.endswith(target):
                            graph.get_or_create_node(
                                type=NodeType.SUBDOMAIN,
                                value=name.lower(),
                                source="amass_passive",
                            )
                            subdomains.append(name)

                        # ASN data — unique to Amass
                        for addr in entry.get("addresses", []):
                            asn  = addr.get("asn")
                            cidr = addr.get("cidr")
                            desc = addr.get("desc", "")
                            ip   = addr.get("ip", "")
                            if asn:
                                graph.get_or_create_node(
                                    type=NodeType.ASN,
                                    value=str(asn),
                                    source="amass_passive",
                                    metadata={"org": desc, "cidr": cidr},
                                )
                                asns.append(str(asn))
                            if ip:
                                graph.get_or_create_node(
                                    type=NodeType.IP,
                                    value=ip,
                                    source="amass_passive",
                                    metadata={"asn": asn, "asn_org": desc, "cidr": cidr},
                                )
                    except Exception:
                        continue
        except FileNotFoundError:
            pass

        return {
            "count":      len(subdomains),
            "unit":       "subdomains",
            "subdomains": subdomains,
            "asns":       list(set(asns)),
        }


def run(target: str, config: Config, graph: KnowledgeGraph) -> dict:
    return Module().run(target, config, graph)
