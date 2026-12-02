"""SPECTER Module: trufflehog — verified secret scanning across GitHub org"""
import json
from modules.base import BaseModule
from core.graph import KnowledgeGraph, NodeType
from config.settings import Config


class Module(BaseModule):
    name = "trufflehog"

    def run(self, target: str, config: Config, graph: KnowledgeGraph) -> dict:
        if not self.tool_available("trufflehog"):
            return {"count": 0, "unit": "verified secrets"}

        org = target.split(".")[0]
        cmd = [
            "trufflehog", "github",
            "--org",        org,
            "--json",
            "--only-verified",   # only confirmed live credentials
            "--concurrency", str(min(config.threads, 10)),
        ]
        if config.github_token:
            cmd += ["--token", config.github_token]

        output = self.run_tool(cmd, timeout=600)
        secrets = []

        if output:
            for line in output.splitlines():
                try:
                    entry = json.loads(line)
                    dtype    = entry.get("DetectorName", "Unknown")
                    raw      = entry.get("Raw", "")[:64]
                    src_meta = entry.get("SourceMetadata", {}).get("Data", {}).get("Github", {})
                    repo     = src_meta.get("repository", "")
                    file_    = src_meta.get("file", "")

                    node = graph.get_or_create_node(
                        type=NodeType.SECRET,
                        value=f"{dtype}: {raw[:20]}...",
                        source="trufflehog",
                        metadata={
                            "type":     dtype,
                            "value":    raw,
                            "repo":     repo,
                            "file":     file_,
                            "verified": True,
                        },
                        tags=["verified_secret", "critical", "review_required"],
                    )
                    secrets.append({"type": dtype, "repo": repo, "file": file_})
                except Exception:
                    continue

        return {
            "count":   len(secrets),
            "unit":    "verified secrets",
            "secrets": secrets,
        }


def run(target: str, config: Config, graph: KnowledgeGraph) -> dict:
    return Module().run(target, config, graph)
