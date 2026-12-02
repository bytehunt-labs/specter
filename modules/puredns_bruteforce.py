"""SPECTER Module: puredns_bruteforce — wildcard-aware DNS bruteforce"""
from pathlib import Path
from modules.base import BaseModule
from core.graph import KnowledgeGraph, NodeType
from config.settings import Config


class Module(BaseModule):
    name = "puredns_bruteforce"

    def run(self, target: str, config: Config, graph: KnowledgeGraph) -> dict:
        if not self.tool_available("puredns"):
            return {"count": 0, "unit": "subdomains"}

        wordlist   = str(Path(config.dns_wordlist).expanduser())
        resolvers  = str(Path(config.resolvers_file).expanduser())

        if not Path(wordlist).exists():
            return {"count": 0, "unit": "subdomains", "error": f"wordlist not found: {wordlist}"}

        cmd = ["puredns", "bruteforce", wordlist, target, "--quiet"]
        if Path(resolvers).exists():
            cmd += ["--resolvers", resolvers]

        lines = self.run_tool_lines(cmd, timeout=1800)  # up to 30min for large wordlists
        subs  = [l for l in lines if l.endswith(target) or f".{target}" in l]

        for sub in subs:
            graph.get_or_create_node(
                type=NodeType.SUBDOMAIN,
                value=sub.lower(),
                source="puredns",
                tags=["dns_verified"],
            )

        return {"count": len(subs), "unit": "subdomains (bruteforce)"}


def run(target: str, config: Config, graph: KnowledgeGraph) -> dict:
    return Module().run(target, config, graph)
