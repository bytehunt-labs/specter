"""
SPECTER Module: certspotter
Certificate Transparency — CertSpotter primary, crt.sh Postgres fallback.
crt.sh has been returning 502 errors through most of 2026.
"""

import re
from typing import Set
from modules.base import BaseModule
from core.graph import KnowledgeGraph, NodeType
from config.settings import Config


CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"
CRT_SH_URL      = "https://crt.sh/"


class Module(BaseModule):
    name        = "certspotter"
    phase       = "passive"
    description = "Certificate Transparency — CertSpotter primary, crt.sh fallback"

    def run(self, target: str, config: Config, graph: KnowledgeGraph) -> dict:
        subdomains: Set[str] = set()
        cert_data = []

        # ── CertSpotter (primary) ─────────────────────────────────────────────
        cs_results = self._query_certspotter(target, config)
        for entry in cs_results:
            for name in entry.get("dns_names", []):
                cleaned = self._clean_hostname(name, target)
                if cleaned:
                    subdomains.add(cleaned)
                    cert_data.append({
                        "value":   cleaned,
                        "issuer":  entry.get("issuer", {}).get("friendly_name", ""),
                        "not_before": entry.get("not_before", ""),
                        "not_after":  entry.get("not_after", ""),
                    })

        # ── crt.sh fallback (if CertSpotter returned nothing) ─────────────────
        if not subdomains:
            crt_results = self._query_crtsh(target)
            for name in crt_results:
                cleaned = self._clean_hostname(name, target)
                if cleaned:
                    subdomains.add(cleaned)

        # ── Feed graph ────────────────────────────────────────────────────────
        for sub in subdomains:
            node = graph.get_or_create_node(
                type=NodeType.SUBDOMAIN,
                value=sub,
                source="certspotter",
            )

        # Feed certificates as their own nodes
        for cert in cert_data:
            cert_node = graph.get_or_create_node(
                type=NodeType.CERTIFICATE,
                value=cert["value"],
                source="certspotter",
                metadata={
                    "issuer":     cert["issuer"],
                    "not_before": cert["not_before"],
                    "not_after":  cert["not_after"],
                },
            )

        return {
            "count":      len(subdomains),
            "unit":       "subdomains (CT)",
            "subdomains": list(subdomains),
            "certs":      len(cert_data),
        }

    def _query_certspotter(self, target: str, config: Config) -> list:
        headers = {}
        if config.certspotter_key:
            headers["Authorization"] = f"Bearer {config.certspotter_key}"

        params = {
            "domain":             target,
            "include_subdomains": "true",
            "expand":             "dns_names",
        }

        data = self.http_get_json(CERTSPOTTER_URL, headers=headers, params=params, timeout=30)
        if isinstance(data, list):
            return data
        return []

    def _query_crtsh(self, target: str) -> list:
        """Query crt.sh JSON API (unreliable in 2026 — use as fallback)."""
        params = {"q": f"%.{target}", "output": "json"}
        data = self.http_get_json(CRT_SH_URL, params=params, timeout=20)
        if not isinstance(data, list):
            return []

        names = []
        for entry in data:
            name_value = entry.get("name_value", "")
            for name in name_value.splitlines():
                names.append(name.strip())
        return names

    def _clean_hostname(self, name: str, target: str) -> str:
        """Clean and validate a hostname from CT logs."""
        name = name.strip().lower()
        # Remove wildcard prefix
        name = re.sub(r"^\*\.", "", name)
        # Must end with target domain
        if not (name == target or name.endswith(f".{target}")):
            return ""
        # Basic validity check
        if not re.match(r"^[a-z0-9][a-z0-9.\-]*$", name):
            return ""
        return name


def run(target: str, config: Config, graph: KnowledgeGraph) -> dict:
    return Module().run(target, config, graph)
