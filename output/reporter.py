"""
SPECTER Reporter
Writes structured output — JSON graph, Markdown report, plain text lists.
Designed for human review AND machine consumption by future modules.
"""

import json
from datetime import datetime
from pathlib import Path
from typing import Optional

from rich.console import Console
from core.graph import KnowledgeGraph, NodeType
from config.settings import Config


class Reporter:

    def __init__(self, config: Config, graph: KnowledgeGraph, console: Console):
        self.config  = config
        self.graph   = graph
        self.console = console

    def write_all(self, out_dir: Path):
        formats = self.config.formats
        if "json" in formats:
            self._write_json(out_dir)
        if "md" in formats:
            self._write_markdown(out_dir)
        if "graph" in formats:
            self._write_graph(out_dir)
        # Always write plain text lists (useful for piping into other tools)
        self._write_text_lists(out_dir)

    # ─── JSON ─────────────────────────────────────────────────────────────────

    def _write_json(self, out_dir: Path):
        data = {
            "meta": {
                **self.config.to_dict(),
                "generated_at": datetime.utcnow().isoformat() + "Z",
                "specter_version": "1.0.0",
            },
            "graph":    self.graph.to_dict(),
            "summary":  self.graph.get_attack_surface_summary(),
        }
        path = out_dir / "specter-report.json"
        path.write_text(json.dumps(data, indent=2, default=str))

    # ─── Markdown ─────────────────────────────────────────────────────────────

    def _write_markdown(self, out_dir: Path):
        target  = self.config.target
        summary = self.graph.get_attack_surface_summary()
        now     = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")

        lines = [
            f"# SPECTER Reconnaissance Report",
            f"",
            f"**Target:** `{target}`  ",
            f"**Scan ID:** `{self.config.scan_id}`  ",
            f"**Mode:** `{self.config.mode.upper()}`  ",
            f"**Generated:** {now}",
            f"",
            f"> ⚠️ This report contains sensitive reconnaissance data.",
            f"> Handle according to your engagement rules of engagement.",
            f"",
            f"---",
            f"",
            f"## Attack Surface Summary",
            f"",
            f"| Metric | Count |",
            f"|--------|-------|",
            f"| Subdomains | {summary['subdomains']} |",
            f"| IP Addresses | {summary['ips']} |",
            f"| Open Ports | {summary['open_ports']} |",
            f"| Technologies | {summary['technologies']} |",
            f"| Endpoints / URLs | {summary['endpoints']} |",
            f"| Emails | {summary['emails']} |",
            f"| Secrets Found | {summary['secrets']} |",
            f"| Cloud Buckets | {summary['buckets']} |",
            f"| GitHub Repos | {summary['repos']} |",
            f"| Certificates | {summary['certificates']} |",
            f"| Graph Nodes | {summary['total_nodes']} |",
            f"| Graph Edges | {summary['total_edges']} |",
            f"| High Confidence Findings | {summary['high_confidence']} |",
            f"",
        ]

        # Subdomains
        subdomains = self.graph.nodes_of_type(NodeType.SUBDOMAIN)
        if subdomains:
            lines += [
                f"## Subdomains ({len(subdomains)})",
                f"",
            ]
            for node in sorted(subdomains, key=lambda n: n.confidence.value, reverse=True):
                live  = "🟢" if "live" in node.tags else "⚪"
                hc    = "★" if node.confidence.value in ("high", "confirmed") else " "
                lines.append(f"- {live} {hc} `{node.value}` — {node.confidence.value} ({', '.join(node.sources[:3])})")
            lines.append("")

        # Technologies
        technologies = self.graph.nodes_of_type(NodeType.TECHNOLOGY)
        if technologies:
            lines += [f"## Technologies ({len(technologies)})", f""]
            sec_products = [t for t in technologies if "security_product" in t.tags]
            regular_tech = [t for t in technologies if "security_product" not in t.tags]
            if sec_products:
                lines.append("### Security Products (scanner-invisible)")
                for t in sec_products:
                    lines.append(f"- `{t.value}` — *source: {', '.join(t.sources[:2])}*")
                lines.append("")
            if regular_tech:
                lines.append("### Tech Stack")
                for t in sorted(regular_tech, key=lambda n: n.value):
                    lines.append(f"- `{t.value}`")
                lines.append("")

        # Secrets
        secrets = self.graph.nodes_of_type(NodeType.SECRET)
        if secrets:
            lines += [
                f"## ⚑ Secrets Detected ({len(secrets)})",
                f"",
                f"> **Review immediately.** These may be live credentials.",
                f"",
            ]
            for s in secrets:
                lines.append(
                    f"- **{s.metadata.get('type', 'Unknown')}** — "
                    f"`{s.metadata.get('value', '')[:40]}...` "
                    f"*(source: {s.metadata.get('js_file', 'unknown')})*"
                )
            lines.append("")

        # Emails
        emails = self.graph.nodes_of_type(NodeType.EMAIL)
        if emails:
            lines += [f"## Emails / People ({len(emails)})", f""]
            for e in emails:
                lines.append(f"- `{e.value}`")
            lines.append("")

        # Open Ports
        ports = self.graph.nodes_of_type(NodeType.PORT)
        if ports:
            lines += [f"## Open Ports ({len(ports)})", f""]
            for p in sorted(ports, key=lambda n: int(n.value) if n.value.isdigit() else 0):
                ip = p.metadata.get("ip", "")
                lines.append(f"- Port `{p.value}` on `{ip}`")
            lines.append("")

        # Shared IP clusters
        shared = self.graph.find_subdomains_sharing_ip()
        if shared:
            lines += [f"## Shared IP Clusters", f""]
            for ip, subs in list(shared.items())[:10]:
                lines.append(f"**{ip}** ({len(subs)} subdomains):")
                for sub in subs[:8]:
                    lines.append(f"  - `{sub}`")
            lines.append("")

        # Dangling CNAMEs
        dangling = self.graph.find_dangling_cnames()
        if dangling:
            lines += [
                f"## ⚑ Potential Subdomain Takeovers ({len(dangling)})",
                f"",
            ]
            for d in dangling:
                lines.append(f"- `{d.value}` — CNAME points to unresolved target")
            lines.append("")

        # GitHub Repos
        repos = self.graph.nodes_of_type(NodeType.REPO)
        if repos:
            lines += [f"## GitHub Repositories ({len(repos)})", f""]
            for r in repos:
                url = r.metadata.get("url", "")
                lang = r.metadata.get("language", "")
                lines.append(f"- [{r.value}]({url})" + (f" — {lang}" if lang else ""))
            lines.append("")

        lines += [
            f"---",
            f"",
            f"*Generated by SPECTER v1.0.0 — Authorized use only.*",
        ]

        path = out_dir / "specter-report.md"
        path.write_text("\n".join(lines))

    # ─── Graph export ─────────────────────────────────────────────────────────

    def _write_graph(self, out_dir: Path):
        """Export graph in JSON format for visualization or Neo4j import."""
        path = out_dir / "specter-graph.json"
        path.write_text(self.graph.to_json())

    # ─── Plain text lists ─────────────────────────────────────────────────────

    def _write_text_lists(self, out_dir: Path):
        """Write plain text files for piping into other tools."""
        lists_dir = out_dir / "lists"
        lists_dir.mkdir(exist_ok=True)

        # subdomains.txt
        subs = self.graph.export_node_list(NodeType.SUBDOMAIN)
        (lists_dir / "subdomains.txt").write_text("\n".join(sorted(subs)))

        # live-hosts.txt
        live = [n.value for n in self.graph.nodes_of_type(NodeType.SUBDOMAIN)
                if "live" in n.tags]
        (lists_dir / "live-hosts.txt").write_text("\n".join(sorted(live)))

        # ips.txt
        ips = self.graph.export_node_list(NodeType.IP)
        (lists_dir / "ips.txt").write_text("\n".join(sorted(ips)))

        # endpoints.txt
        endpoints = self.graph.export_node_list(NodeType.ENDPOINT)
        (lists_dir / "endpoints.txt").write_text("\n".join(sorted(endpoints)))

        # emails.txt
        emails = self.graph.export_node_list(NodeType.EMAIL)
        (lists_dir / "emails.txt").write_text("\n".join(sorted(emails)))

        # technologies.txt
        techs = self.graph.export_node_list(NodeType.TECHNOLOGY)
        (lists_dir / "technologies.txt").write_text("\n".join(sorted(techs)))
