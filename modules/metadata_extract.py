"""
SPECTER Module: metadata_extract
Extracts metadata from public documents (PDF, DOCX) —
reveals internal usernames, software versions, directory paths.
"""
import re
from modules.base import BaseModule
from core.graph import KnowledgeGraph, NodeType
from config.settings import Config


class Module(BaseModule):
    name = "metadata_extract"

    def run(self, target: str, config: Config, graph: KnowledgeGraph) -> dict:
        # Collect PDF/DOCX endpoints from the graph
        doc_endpoints = [
            n.value for n in graph.nodes_of_type(NodeType.ENDPOINT)
            if any(n.value.lower().endswith(ext) for ext in (".pdf", ".docx", ".doc", ".xlsx"))
        ]

        extracted = []
        for url in doc_endpoints[:20]:
            meta = self._extract_pdf_meta(url, config.timeout)
            if meta:
                extracted.append(meta)
                # Feed emails and usernames as people nodes
                for email in meta.get("emails", []):
                    graph.get_or_create_node(
                        type=NodeType.EMAIL, value=email, source="metadata_extract"
                    )
                for person in meta.get("authors", []):
                    graph.get_or_create_node(
                        type=NodeType.PERSON, value=person, source="metadata_extract",
                        metadata={"source_doc": url},
                    )

        return {"count": len(extracted), "unit": "documents processed"}

    def _extract_pdf_meta(self, url: str, timeout: int) -> dict:
        """Download and extract metadata from a PDF."""
        resp = self.http_get(url, timeout=timeout)
        if not resp:
            return {}
        try:
            import io
            # Try pypdf
            try:
                from pypdf import PdfReader
                reader  = PdfReader(io.BytesIO(resp.content))
                meta    = reader.metadata or {}
                authors = []
                emails  = []
                for key in ["/Author", "/Creator", "/Producer"]:
                    val = meta.get(key, "")
                    if val:
                        authors.append(str(val))
                        # Mine emails from metadata values
                        for email in re.findall(r'[\w.\-+]+@[\w.\-]+', str(val)):
                            emails.append(email)
                return {"url": url, "authors": authors, "emails": emails, "meta": dict(meta)}
            except ImportError:
                pass
        except Exception:
            pass
        return {}


def run(target: str, config: Config, graph: KnowledgeGraph) -> dict:
    return Module().run(target, config, graph)
