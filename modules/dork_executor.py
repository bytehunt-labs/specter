"""
SPECTER Module: dork_executor
Executes generated GitHub dorks via the GitHub Search API.
Google dorks are written to file — Google blocks automated search.
"""
import re
from modules.base import BaseModule
from core.graph import KnowledgeGraph, NodeType
from config.settings import Config
from modules.dork_generator import build_dorks


class Module(BaseModule):
    name = "dork_executor"

    def run(self, target: str, config: Config, graph: KnowledgeGraph) -> dict:
        dorks   = build_dorks(target)
        headers = {"Accept": "application/vnd.github+json"}
        if config.github_token:
            headers["Authorization"] = f"Bearer {config.github_token}"

        found = []
        # Execute GitHub dorks only (automated)
        for query in dorks.get("github", [])[:10]:  # rate limit safe
            resp = self.http_get_json(
                "https://api.github.com/search/code",
                headers=headers,
                params={"q": query, "per_page": "10"},
                timeout=15,
            )
            if not isinstance(resp, dict):
                continue
            for item in resp.get("items", []):
                url  = item.get("html_url", "")
                repo = item.get("repository", {}).get("full_name", "")
                if url:
                    graph.get_or_create_node(
                        type=NodeType.ENDPOINT, value=url, source="dork_executor",
                        metadata={"query": query, "repo": repo},
                        tags=["dork_hit", "review_required"],
                    )
                    found.append(url)

        return {"count": len(found), "unit": "dork hits"}


def run(target: str, config: Config, graph: KnowledgeGraph) -> dict:
    return Module().run(target, config, graph)
