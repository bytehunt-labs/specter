"""SPECTER Module: cloud_enum — S3, Azure Blob, GCS bucket enumeration"""
from modules.base import BaseModule
from core.graph import KnowledgeGraph, NodeType
from config.settings import Config


class Module(BaseModule):
    name = "cloud_enum"

    def run(self, target: str, config: Config, graph: KnowledgeGraph) -> dict:
        base = target.replace(".", "-").split(".")[0]
        keywords = [base, target.split(".")[0]]

        # Native bucket guessing (always runs)
        found = self._check_buckets(keywords)

        # cloud_enum tool (if installed)
        if self.tool_available("cloud_enum"):
            for kw in keywords:
                lines = self.run_tool_lines(
                    ["cloud_enum", "-k", kw, "--disable-azure", "--disable-gcp"],
                    timeout=120,
                )
                for line in lines:
                    if "OPEN" in line or "open" in line or "public" in line:
                        found.append({"url": line.strip(), "status": "open"})

        for bucket in found:
            url = bucket.get("url", "")
            node = graph.get_or_create_node(
                type=NodeType.BUCKET, value=url, source="cloud_enum",
                metadata=bucket,
            )
            if bucket.get("status") in ("open", "public"):
                node.add_tag("open")
                node.add_tag("public")

        return {"count": len(found), "unit": "buckets found"}

    def _check_buckets(self, keywords):
        """Natively check common bucket naming patterns."""
        found = []
        patterns = [
            "https://{kw}.s3.amazonaws.com",
            "https://s3.amazonaws.com/{kw}",
            "https://{kw}-backup.s3.amazonaws.com",
            "https://{kw}-dev.s3.amazonaws.com",
            "https://{kw}-staging.s3.amazonaws.com",
            "https://{kw}-assets.s3.amazonaws.com",
            "https://{kw}-static.s3.amazonaws.com",
            "https://{kw}-media.s3.amazonaws.com",
            "https://{kw}-uploads.s3.amazonaws.com",
        ]
        for kw in keywords:
            for pattern in patterns:
                url = pattern.format(kw=kw)
                resp = self.http_get(url, timeout=8)
                if resp is None:
                    continue
                if resp.status_code == 200:
                    found.append({"url": url, "status": "open", "source": "native"})
                elif resp.status_code == 403:
                    found.append({"url": url, "status": "exists_private", "source": "native"})
        return found


def run(target: str, config: Config, graph: KnowledgeGraph) -> dict:
    return Module().run(target, config, graph)
