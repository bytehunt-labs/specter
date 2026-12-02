"""
SPECTER Module: api_hunter
Discovers exposed API documentation: Postman workspaces, Swagger/OpenAPI specs.
Completely underused recon vector — often exposes internal API surfaces.
"""

from modules.base import BaseModule
from core.graph import KnowledgeGraph, NodeType
from config.settings import Config

SWAGGER_PATHS = [
    "/swagger/index.html", "/swagger-ui.html", "/swagger-ui/", "/swagger.json",
    "/swagger.yaml", "/openapi.json", "/openapi.yaml", "/api-docs",
    "/api-docs/swagger.json", "/v1/api-docs", "/v2/api-docs", "/v3/api-docs",
    "/docs/", "/redoc", "/graphql", "/graphiql", "/.well-known/openapi",
    "/api/swagger.json", "/api/swagger", "/api/v1/swagger.json",
]


class Module(BaseModule):
    name = "api_hunter"

    def run(self, target: str, config: Config, graph: KnowledgeGraph) -> dict:
        found = []

        # Check live hosts for Swagger/OpenAPI endpoints
        live_hosts = [
            n.value for n in graph.nodes_of_type(NodeType.SUBDOMAIN)
            if "live" in n.tags
        ]
        for host in live_hosts[:20]:
            for path in SWAGGER_PATHS:
                for scheme in ("https", "http"):
                    url = f"{scheme}://{host}{path}"
                    resp = self.http_get(url, timeout=8)
                    if resp and resp.status_code == 200:
                        ct = resp.headers.get("Content-Type", "")
                        if any(x in ct for x in ("json", "yaml", "html", "javascript")):
                            node = graph.get_or_create_node(
                                type=NodeType.ENDPOINT,
                                value=url,
                                source="api_hunter",
                                tags=["api_docs", "interesting"],
                            )
                            found.append(url)
                            break

        # Postman workspace search (public workspaces leak prod API collections)
        postman_results = self._search_postman(target)
        for ws in postman_results:
            graph.get_or_create_node(
                type=NodeType.ENDPOINT,
                value=ws["url"],
                source="postman",
                metadata=ws,
                tags=["postman_leak", "interesting"],
            )
            found.append(ws["url"])

        return {"count": len(found), "unit": "API surfaces"}

    def _search_postman(self, target: str) -> list:
        """Search Postman public API for workspace leaks."""
        keyword = target.split(".")[0]
        resp = self.http_get_json(
            "https://www.postman.com/_api/ws/proxy",
            params={
                "reqres":  "SearchResultsListPage",
                "query":   keyword,
                "queryContext": '{"shouldFollowAlgorithm":true}',
            },
            timeout=15,
        )
        results = []
        if isinstance(resp, dict):
            for item in resp.get("data", {}).get("globalSearch", {}).get("spaces", []):
                name = item.get("name", "")
                slug = item.get("slug", "")
                if keyword.lower() in name.lower() or keyword.lower() in slug.lower():
                    results.append({
                        "url":  f"https://www.postman.com/workspaces/{slug}",
                        "name": name,
                    })
        return results


def run(target: str, config: Config, graph: KnowledgeGraph) -> dict:
    return Module().run(target, config, graph)
