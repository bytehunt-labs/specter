"""
SPECTER Module: dork_generator
Generates targeted Google, GitHub, and Shodan dorks for the target.
Saves them to a file for the operator to run manually or via dork_executor.
"""

from pathlib import Path
from modules.base import BaseModule
from core.graph import KnowledgeGraph, NodeType
from config.settings import Config


def build_dorks(target: str) -> dict:
    """Build all dork categories for a target."""
    return {
        "google": [
            # Subdomains / infrastructure
            f'site:{target} -www',
            f'site:{target} inurl:admin',
            f'site:{target} inurl:login',
            f'site:{target} inurl:api',
            f'site:{target} inurl:dev OR inurl:staging OR inurl:test',
            f'site:{target} inurl:dashboard',
            f'site:{target} inurl:config',
            f'site:{target} inurl:.env',
            f'site:{target} inurl:.git',
            # File leaks
            f'site:{target} ext:pdf OR ext:doc OR ext:docx',
            f'site:{target} ext:sql OR ext:bak OR ext:backup',
            f'site:{target} ext:json OR ext:yaml OR ext:yml',
            f'site:{target} ext:log',
            f'site:{target} ext:xml inurl:config',
            # Sensitive content
            f'site:{target} "index of /"',
            f'site:{target} "parent directory"',
            f'site:{target} intitle:"phpinfo()"',
            f'site:{target} intitle:"Kibana" OR intitle:"Grafana" OR intitle:"Jenkins"',
            f'site:{target} intitle:"swagger ui"',
            f'site:{target} "API documentation"',
            f'site:{target} "internal" OR "confidential" filetype:pdf',
            # Error messages (tech fingerprint)
            f'site:{target} "Warning: mysql_" OR "ORA-" OR "Microsoft OLE DB"',
            f'site:{target} "stack trace" OR "exception" OR "error 500"',
            # Login panels
            f'site:{target} inurl:"/admin/login"',
            f'site:{target} inurl:"/wp-admin"',
            f'site:{target} inurl:"/portal"',
            f'site:{target} inurl:"/console"',
        ],
        "github": [
            f'"{target}" password',
            f'"{target}" secret',
            f'"{target}" api_key OR apikey',
            f'"{target}" token',
            f'"{target}" aws_access_key',
            f'"{target}" .env',
            f'"{target}" connectionstring',
            f'"{target}" jdbc:',
            f'"{target}" BEGIN RSA PRIVATE KEY',
            f'"{target}" PRIVATE KEY',
            f'"{target}" internal',
            f'"{target}" staging',
            f'org:{target.split(".")[0]} secret',
            f'org:{target.split(".")[0]} token',
            f'org:{target.split(".")[0]} filename:.env',
            f'org:{target.split(".")[0]} filename:config.yml',
            f'org:{target.split(".")[0]} filename:docker-compose',
        ],
        "shodan": [
            f'hostname:{target}',
            f'ssl.cert.subject.cn:"{target}"',
            f'ssl:"{target}"',
            f'http.title:"{target.split(".")[0].title()}"',
            f'org:"{target.split(".")[0].title()}"',
        ],
        "censys": [
            f'parsed.names: {target}',
            f'parsed.subject.organization: "{target.split(".")[0]}"',
            f'services.tls.certificates.leaf_data.names: {target}',
        ],
    }


class Module(BaseModule):
    name        = "dork_generator"
    phase       = "passive"
    description = "Generate targeted dorks for Google, GitHub, Shodan, Censys"

    def run(self, target: str, config: Config, graph: KnowledgeGraph) -> dict:
        dorks = build_dorks(target)
        total = sum(len(v) for v in dorks.values())

        # Write dorks file for operator
        out_path = Path(config.out_dir) / "dorks.txt"
        lines = []
        for category, queries in dorks.items():
            lines.append(f"\n{'='*60}")
            lines.append(f"  {category.upper()} DORKS")
            lines.append(f"{'='*60}\n")
            for q in queries:
                lines.append(q)

        try:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text("\n".join(lines))
        except Exception:
            pass

        # Store in root node metadata for AI reasoning
        root_node = graph.get_node(f"domain:{target}")
        if root_node:
            root_node.metadata["dorks"] = dorks

        return {
            "count": total,
            "unit":  "dorks generated",
            "file":  str(out_path),
        }


def run(target: str, config: Config, graph: KnowledgeGraph) -> dict:
    return Module().run(target, config, graph)
