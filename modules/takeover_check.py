"""
SPECTER Module: takeover_check
Subdomain takeover fingerprint detection.
Checks CNAME targets against known takeover fingerprints.
"""

import re
from modules.base import BaseModule
from core.graph import KnowledgeGraph, NodeType, EdgeType
from config.settings import Config

# Known takeover fingerprints — service → response pattern
TAKEOVER_FINGERPRINTS = {
    "GitHub Pages":          "There isn't a GitHub Pages site here",
    "Heroku":                "No such app",
    "Shopify":               "Sorry, this shop is currently unavailable",
    "Fastly":                "Fastly error: unknown domain",
    "Ghost":                 "The thing you were looking for is no longer here",
    "Surge.sh":              "project not found",
    "Bitbucket":             "Repository not found",
    "Unbounce":              "The requested URL was not found on this server",
    "Tumblr":                "There's nothing here",
    "WordPress.com":         "Do you want to register",
    "Zendesk":               "Help Center Closed",
    "Desk.com":              "Sorry, We Couldn't Find That Page",
    "Fly.io":                "404 Not Found",
    "Azure":                 "This web app is stopped",
    "AWS S3":                "NoSuchBucket",
    "AWS CloudFront":        "ERROR: The request could not be satisfied",
    "Cargo":                 "404 Not Found",
    "Readme.io":             "Project doesnt exist",
    "JetBrains Space":       "is not a registered IntelliJ Space organization",
    "Netlify":               "Not found - Request ID",
    "Vercel":                "The deployment could not be found",
}


class Module(BaseModule):
    name = "takeover_check"

    def run(self, target: str, config: Config, graph: KnowledgeGraph) -> dict:
        # Find dangling CNAMEs from the graph
        dangling = graph.find_dangling_cnames()
        vulnerable = []

        for node in dangling:
            # Try fetching the subdomain and checking for takeover fingerprints
            resp = self.http_get(f"https://{node.value}", timeout=10)
            if not resp:
                resp = self.http_get(f"http://{node.value}", timeout=10)
            if not resp:
                continue

            body = resp.text if resp else ""
            for service, fingerprint in TAKEOVER_FINGERPRINTS.items():
                if fingerprint.lower() in body.lower():
                    node.add_tag("takeover_candidate")
                    node.add_tag("high_severity")
                    node.metadata["takeover_service"] = service
                    node.metadata["takeover_fingerprint"] = fingerprint
                    vulnerable.append({
                        "subdomain": node.value,
                        "service":   service,
                    })
                    break

        # Also scan all subdomains against fingerprints (even non-dangling)
        for sub_node in graph.nodes_of_type(NodeType.SUBDOMAIN):
            if "live" not in sub_node.tags:
                continue
            resp = self.http_get(f"https://{sub_node.value}", timeout=8)
            if not resp:
                continue
            for service, fingerprint in TAKEOVER_FINGERPRINTS.items():
                if fingerprint.lower() in resp.text.lower():
                    sub_node.add_tag("takeover_candidate")
                    sub_node.metadata["takeover_service"] = service
                    if sub_node.value not in [v["subdomain"] for v in vulnerable]:
                        vulnerable.append({"subdomain": sub_node.value, "service": service})
                    break

        return {
            "count":     len(vulnerable),
            "unit":      "takeover candidates",
            "findings":  vulnerable,
        }


def run(target: str, config: Config, graph: KnowledgeGraph) -> dict:
    return Module().run(target, config, graph)
