"""SPECTER Module: alterx_permute — smart subdomain permutation + resolution"""
import tempfile, os
from modules.base import BaseModule
from core.graph import KnowledgeGraph, NodeType
from config.settings import Config


class Module(BaseModule):
    name = "alterx_permute"

    def run(self, target: str, config: Config, graph: KnowledgeGraph) -> dict:
        if not self.tool_available("alterx"):
            return {"count": 0, "unit": "permutations"}

        # Feed known subdomains to alterx for permutation
        known_subs = graph.export_node_list(NodeType.SUBDOMAIN)
        if not known_subs:
            return {"count": 0, "unit": "permutations"}

        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write("\n".join(known_subs[:500]))  # cap at 500 for perf
            in_file = f.name

        cmd = ["alterx", "-l", in_file, "-silent", "-enrich"]
        lines = self.run_tool_lines(cmd, timeout=300)
        permutations = [l for l in lines if f".{target}" in l or l == target]

        # Resolve permutations with dnsx if available
        resolved = []
        if permutations and self.tool_available("dnsx"):
            with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f2:
                f2.write("\n".join(permutations))
                perm_file = f2.name

            resolve_out = self.run_tool_lines(
                ["dnsx", "-l", perm_file, "-a", "-silent"],
                timeout=300,
            )
            resolved = [l for l in resolve_out if l]
            for sub in resolved:
                graph.get_or_create_node(
                    type=NodeType.SUBDOMAIN,
                    value=sub.lower(),
                    source="alterx",
                    tags=["dns_verified", "permutation"],
                )
            try:
                os.unlink(perm_file)
            except Exception:
                pass
        else:
            for sub in permutations:
                graph.get_or_create_node(
                    type=NodeType.SUBDOMAIN, value=sub.lower(), source="alterx"
                )

        try:
            os.unlink(in_file)
        except Exception:
            pass

        return {
            "count":        len(resolved) or len(permutations),
            "unit":         "permutations",
            "permutations": len(permutations),
            "resolved":     len(resolved),
        }


def run(target: str, config: Config, graph: KnowledgeGraph) -> dict:
    return Module().run(target, config, graph)
