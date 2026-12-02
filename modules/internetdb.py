"""
SPECTER Module: internetdb
Shodan InternetDB — free, unauthenticated IP metadata.
Returns open ports, CVEs, hostnames, tags for any IPv4.
No API key required.
"""

import socket
from typing import List, Set
from modules.base import BaseModule
from core.graph import KnowledgeGraph, NodeType, EdgeType
from config.settings import Config


INTERNETDB_URL = "https://internetdb.shodan.io/{ip}"


class Module(BaseModule):
    name        = "internetdb"
    phase       = "passive"
    description = "Shodan InternetDB — free IP metadata (ports, CVEs, hostnames)"

    def run(self, target: str, config: Config, graph: KnowledgeGraph) -> dict:
        # Collect IPs to query:
        # 1. Any IPs already in the graph
        # 2. Try resolving the root domain directly
        ips_to_query: Set[str] = set()

        # Resolve the root domain
        try:
            root_ip = socket.gethostbyname(target)
            ips_to_query.add(root_ip)
        except Exception:
            pass

        # IPs already in graph
        for node in graph.nodes_of_type(NodeType.IP):
            ips_to_query.add(node.value)

        # Limit to avoid rate abuse (InternetDB is free, be respectful)
        ips_to_query = list(ips_to_query)[:50]

        total_ports = 0
        total_cves  = 0
        enriched    = 0

        for ip in ips_to_query:
            data = self.http_get_json(
                INTERNETDB_URL.format(ip=ip),
                timeout=10,
            )
            if not data or "detail" in data:
                continue

            enriched += 1
            ports     = data.get("ports", [])
            cpes      = data.get("cpes", [])
            hostnames = data.get("hostnames", [])
            tags      = data.get("tags", [])
            vulns     = data.get("vulns", [])

            total_ports += len(ports)
            total_cves  += len(vulns)

            # Update or create IP node
            ip_node = graph.get_or_create_node(
                type=NodeType.IP,
                value=ip,
                source="internetdb",
                metadata={
                    "ports":     ports,
                    "cpes":      cpes,
                    "hostnames": hostnames,
                    "tags":      tags,
                    "vulns":     vulns,
                },
            )
            ip_node.add_tag("internetdb_enriched")

            # Create port nodes and edges
            for port in ports:
                port_node = graph.get_or_create_node(
                    type=NodeType.PORT,
                    value=str(port),
                    source="internetdb",
                    metadata={"ip": ip},
                )
                graph.add_edge(ip_node.id, port_node.id, EdgeType.HAS_PORT)

            # Create technology nodes from CPEs
            for cpe in cpes:
                tech = self._cpe_to_tech(cpe)
                if tech:
                    tech_node = graph.get_or_create_node(
                        type=NodeType.TECHNOLOGY,
                        value=tech,
                        source="internetdb",
                        metadata={"cpe": cpe, "ip": ip},
                    )
                    graph.add_edge(ip_node.id, tech_node.id, EdgeType.USES_TECHNOLOGY)

            # Cross-reference hostnames to subdomains
            for hostname in hostnames:
                if hostname.endswith(f".{target}") or hostname == target:
                    sub_node = graph.get_or_create_node(
                        type=NodeType.SUBDOMAIN,
                        value=hostname,
                        source="internetdb",
                    )
                    graph.add_edge(sub_node.id, ip_node.id, EdgeType.RESOLVES_TO)

            # Tag CVEs on the IP node
            for vuln in vulns:
                ip_node.metadata.setdefault("cves", []).append(vuln)
                if "CRITICAL" in vuln or vuln.startswith("CVE-2017") or vuln.startswith("CVE-2018"):
                    ip_node.add_tag("high_severity_cve")

        return {
            "count":   enriched,
            "unit":    "IPs enriched",
            "ports":   total_ports,
            "cves":    total_cves,
        }

    def _cpe_to_tech(self, cpe: str) -> str:
        """Extract a human-readable technology name from a CPE string."""
        # e.g. cpe:/a:apache:http_server:2.4.51 → Apache HTTP Server 2.4.51
        try:
            parts = cpe.replace("cpe:/a:", "").replace("cpe:2.3:a:", "").split(":")
            if len(parts) >= 2:
                vendor  = parts[0].replace("_", " ").title()
                product = parts[1].replace("_", " ").title()
                version = parts[2] if len(parts) > 2 else ""
                return f"{product} {version}".strip() if version else product
        except Exception:
            pass
        return ""


def run(target: str, config: Config, graph: KnowledgeGraph) -> dict:
    return Module().run(target, config, graph)
