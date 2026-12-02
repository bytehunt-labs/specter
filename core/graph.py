"""
SPECTER Knowledge Graph
Every finding is a node. Every relationship is an edge.
This is what separates SPECTER from every other recon tool.
"""

import json
import time
from typing import Optional, Dict, List, Any
from dataclasses import dataclass, field, asdict
from enum import Enum


class NodeType(str, Enum):
    DOMAIN      = "domain"
    SUBDOMAIN   = "subdomain"
    IP          = "ip"
    ASN         = "asn"
    CIDR        = "cidr"
    PORT        = "port"
    SERVICE     = "service"
    TECHNOLOGY  = "technology"
    ENDPOINT    = "endpoint"
    EMAIL       = "email"
    PERSON      = "person"
    ORG         = "org"
    REPO        = "repo"
    SECRET      = "secret"
    BUCKET      = "bucket"
    CERTIFICATE = "certificate"
    DOMAIN_ZONE = "domain_zone"
    FINDING     = "finding"


class EdgeType(str, Enum):
    HAS_SUBDOMAIN    = "has_subdomain"
    RESOLVES_TO      = "resolves_to"
    HOSTED_ON        = "hosted_on"
    BELONGS_TO_ASN   = "belongs_to_asn"
    HAS_PORT         = "has_port"
    RUNS_SERVICE     = "runs_service"
    USES_TECHNOLOGY  = "uses_technology"
    HAS_ENDPOINT     = "has_endpoint"
    HAS_EMAIL        = "has_email"
    WORKED_AT        = "worked_at"
    OWNS_REPO        = "owns_repo"
    LEAKED_SECRET    = "leaked_secret"
    HAS_BUCKET       = "has_bucket"
    HAS_CERTIFICATE  = "has_certificate"
    RELATED_TO       = "related_to"
    SHARES_IP        = "shares_ip"
    CNAME_TO         = "cname_to"


class ConfidenceLevel(str, Enum):
    UNVERIFIED  = "unverified"   # 1 source
    LOW         = "low"          # 2 sources
    MEDIUM      = "medium"       # 3 sources or DNS-verified
    HIGH        = "high"         # 3+ sources + DNS verified
    CONFIRMED   = "confirmed"    # live response or hard evidence


@dataclass
class Node:
    id:          str
    type:        NodeType
    value:       str
    metadata:    Dict[str, Any] = field(default_factory=dict)
    sources:     List[str]      = field(default_factory=list)
    confidence:  ConfidenceLevel = ConfidenceLevel.UNVERIFIED
    first_seen:  float          = field(default_factory=time.time)
    last_seen:   float          = field(default_factory=time.time)
    tags:        List[str]      = field(default_factory=list)

    def add_source(self, source: str):
        if source not in self.sources:
            self.sources.append(source)
        self._update_confidence()
        self.last_seen = time.time()

    def _update_confidence(self):
        n = len(self.sources)
        dns_verified = "dns_verified" in self.tags
        live_response = "live" in self.tags

        if live_response:
            self.confidence = ConfidenceLevel.CONFIRMED
        elif dns_verified and n >= 3:
            self.confidence = ConfidenceLevel.HIGH
        elif dns_verified or n >= 3:
            self.confidence = ConfidenceLevel.MEDIUM
        elif n == 2:
            self.confidence = ConfidenceLevel.LOW
        else:
            self.confidence = ConfidenceLevel.UNVERIFIED

    def add_tag(self, tag: str):
        if tag not in self.tags:
            self.tags.append(tag)
        self._update_confidence()

    def to_dict(self) -> dict:
        d = asdict(self)
        d["type"]       = self.type.value
        d["confidence"] = self.confidence.value
        return d


@dataclass
class Edge:
    source_id:  str
    target_id:  str
    type:       EdgeType
    metadata:   Dict[str, Any] = field(default_factory=dict)
    created_at: float          = field(default_factory=time.time)

    @property
    def id(self) -> str:
        return f"{self.source_id}::{self.type.value}::{self.target_id}"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["type"] = self.type.value
        d["id"]   = self.id
        return d


class KnowledgeGraph:
    """
    The SPECTER Knowledge Graph.
    Every finding is a node. Every relationship is an edge.
    Supports querying, traversal, and export.
    """

    def __init__(self, root_target: str):
        self.root_target = root_target
        self.nodes:  Dict[str, Node] = {}
        self.edges:  Dict[str, Edge] = {}
        self._edge_index: Dict[str, List[str]] = {}  # node_id → list of edge ids

        # Seed the graph with the root target
        self.add_node(
            id=f"domain:{root_target}",
            type=NodeType.DOMAIN,
            value=root_target,
            sources=["seed"],
            tags=["root"],
        )

    # ─── Node operations ──────────────────────────────────────────────────────

    def add_node(
        self,
        id:         str,
        type:       NodeType,
        value:      str,
        metadata:   dict = None,
        sources:    List[str] = None,
        tags:       List[str] = None,
    ) -> Node:
        """Add or update a node. If it exists, merge sources and tags."""
        if id in self.nodes:
            node = self.nodes[id]
            for s in (sources or []):
                node.add_source(s)
            for t in (tags or []):
                node.add_tag(t)
            if metadata:
                node.metadata.update(metadata)
            return node

        node = Node(
            id=id,
            type=type,
            value=value,
            metadata=metadata or {},
            sources=sources or [],
            tags=tags or [],
        )
        node._update_confidence()
        self.nodes[id] = node
        return node

    def get_node(self, id: str) -> Optional[Node]:
        return self.nodes.get(id)

    def get_or_create_node(
        self,
        type:     NodeType,
        value:    str,
        source:   str,
        metadata: dict = None,
        tags:     List[str] = None,
    ) -> Node:
        """Get a node by type+value, creating it if it doesn't exist."""
        node_id = f"{type.value}:{value}"
        return self.add_node(
            id=node_id,
            type=type,
            value=value,
            metadata=metadata,
            sources=[source],
            tags=tags,
        )

    # ─── Edge operations ──────────────────────────────────────────────────────

    def add_edge(
        self,
        source_id:  str,
        target_id:  str,
        type:       EdgeType,
        metadata:   dict = None,
    ) -> Optional[Edge]:
        """Add a directed edge between two nodes."""
        if source_id not in self.nodes or target_id not in self.nodes:
            return None

        edge = Edge(
            source_id=source_id,
            target_id=target_id,
            type=type,
            metadata=metadata or {},
        )
        edge_id = edge.id

        if edge_id not in self.edges:
            self.edges[edge_id] = edge
            # Update index
            self._edge_index.setdefault(source_id, []).append(edge_id)
            self._edge_index.setdefault(target_id, []).append(edge_id)

        return self.edges[edge_id]

    # ─── Query helpers ────────────────────────────────────────────────────────

    def nodes_of_type(self, type: NodeType) -> List[Node]:
        return [n for n in self.nodes.values() if n.type == type]

    def edges_of_type(self, type: EdgeType) -> List[Edge]:
        return [e for e in self.edges.values() if e.type == type]

    def neighbors(self, node_id: str, edge_type: EdgeType = None) -> List[Node]:
        """Get all neighboring nodes (outgoing + incoming edges)."""
        edge_ids = self._edge_index.get(node_id, [])
        result = []
        for eid in edge_ids:
            edge = self.edges.get(eid)
            if not edge:
                continue
            if edge_type and edge.type != edge_type:
                continue
            neighbor_id = edge.target_id if edge.source_id == node_id else edge.source_id
            neighbor = self.nodes.get(neighbor_id)
            if neighbor:
                result.append(neighbor)
        return result

    def high_confidence_nodes(self, type: NodeType = None) -> List[Node]:
        """Return nodes with HIGH or CONFIRMED confidence."""
        hc_levels = {ConfidenceLevel.HIGH, ConfidenceLevel.CONFIRMED}
        nodes = self.nodes.values()
        if type:
            nodes = [n for n in nodes if n.type == type]
        return [n for n in nodes if n.confidence in hc_levels]

    def find_subdomains_sharing_ip(self) -> Dict[str, List[str]]:
        """Find subdomains that share an IP — potential lateral move surface."""
        ip_to_subdomains: Dict[str, List[str]] = {}
        for edge in self.edges_of_type(EdgeType.RESOLVES_TO):
            ip_node = self.nodes.get(edge.target_id)
            src_node = self.nodes.get(edge.source_id)
            if ip_node and ip_node.type == NodeType.IP and src_node:
                ip_to_subdomains.setdefault(ip_node.value, []).append(src_node.value)
        return {ip: subs for ip, subs in ip_to_subdomains.items() if len(subs) > 1}

    def find_dangling_cnames(self) -> List[Node]:
        """Find CNAME nodes that point to unresolved targets."""
        dangling = []
        for edge in self.edges_of_type(EdgeType.CNAME_TO):
            target_node = self.nodes.get(edge.target_id)
            if target_node and "unresolved" in target_node.tags:
                src = self.nodes.get(edge.source_id)
                if src:
                    dangling.append(src)
        return dangling

    def get_attack_surface_summary(self) -> dict:
        """High-level attack surface summary."""
        return {
            "total_nodes":        len(self.nodes),
            "total_edges":        len(self.edges),
            "subdomains":         len(self.nodes_of_type(NodeType.SUBDOMAIN)),
            "ips":                len(self.nodes_of_type(NodeType.IP)),
            "open_ports":         len(self.nodes_of_type(NodeType.PORT)),
            "technologies":       len(self.nodes_of_type(NodeType.TECHNOLOGY)),
            "endpoints":          len(self.nodes_of_type(NodeType.ENDPOINT)),
            "emails":             len(self.nodes_of_type(NodeType.EMAIL)),
            "secrets":            len(self.nodes_of_type(NodeType.SECRET)),
            "buckets":            len(self.nodes_of_type(NodeType.BUCKET)),
            "repos":              len(self.nodes_of_type(NodeType.REPO)),
            "certificates":       len(self.nodes_of_type(NodeType.CERTIFICATE)),
            "high_confidence":    len(self.high_confidence_nodes()),
            "shared_ips":         len(self.find_subdomains_sharing_ip()),
            "dangling_cnames":    len(self.find_dangling_cnames()),
        }

    # ─── Export ───────────────────────────────────────────────────────────────

    def to_dict(self) -> dict:
        """Full graph serialization."""
        return {
            "root":  self.root_target,
            "nodes": [n.to_dict() for n in self.nodes.values()],
            "edges": [e.to_dict() for e in self.edges.values()],
            "summary": self.get_attack_surface_summary(),
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, default=str)

    def export_node_list(self, type: NodeType) -> List[str]:
        """Export just the values of a given node type."""
        return [n.value for n in self.nodes_of_type(type)]

    def stats(self) -> dict:
        """Quick stats for display."""
        return {
            "nodes": len(self.nodes),
            "edges": len(self.edges),
        }
