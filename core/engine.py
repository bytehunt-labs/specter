"""
SPECTER Engine
Orchestrates all scan phases, runs modules, feeds the Knowledge Graph.
"""

import time
import threading
from typing import Dict, List, Any
from concurrent.futures import ThreadPoolExecutor, as_completed

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeElapsedColumn, TaskProgressColumn
from rich.table import Table
from rich import box

from config.settings import Config
from core.graph import KnowledgeGraph, NodeType, EdgeType


class SpectreEngine:
    """
    The SPECTER orchestration engine.
    Loads modules by phase, runs them concurrently where safe,
    and feeds every result into the Knowledge Graph.
    """

    def __init__(self, config: Config, graph: KnowledgeGraph, console: Console):
        self.config  = config
        self.graph   = graph
        self.console = console
        self._results: Dict[str, Any] = {}
        self._lock = threading.Lock()

    def _log(self, msg: str, style: str = "specter.dim"):
        self.console.print(f"  [{style}]{msg}[/{style}]")

    def _ok(self, msg: str):
        self.console.print(f"  [specter.ok]✓[/specter.ok] [specter.dim]{msg}[/specter.dim]")

    def _warn(self, msg: str):
        self.console.print(f"  [specter.warn]⚠[/specter.warn] [specter.dim]{msg}[/specter.dim]")

    def _err(self, msg: str):
        self.console.print(f"  [specter.err]✗[/specter.err] [specter.dim]{msg}[/specter.dim]")

    def _result(self, label: str, count: int, unit: str = "results"):
        style = "specter.ok" if count > 0 else "specter.dim"
        self.console.print(
            f"  [specter.accent]→[/specter.accent] "
            f"[bold white]{label}[/bold white]: "
            f"[{style}]{count} {unit}[/{style}]"
        )

    # ─── Phase dispatch ───────────────────────────────────────────────────────

    def run_phase(self, phase: str):
        """Dispatch a scan phase."""
        dispatch = {
            "passive":     self._phase_passive,
            "dns":         self._phase_dns,
            "active":      self._phase_active,
            "deep":        self._phase_deep,
            "analysis":    self._phase_analysis,
            "ai_reasoning":self._phase_ai_reasoning,
        }
        fn = dispatch.get(phase)
        if fn:
            fn()

    # ─── PHASE 1: Passive OSINT ───────────────────────────────────────────────

    def _phase_passive(self):
        target = self.config.target

        # Subfinder
        self._run_module("subfinder",        target)
        # Amass passive
        self._run_module("amass_passive",    target)
        # Certificate Transparency (CertSpotter primary, crt.sh fallback)
        self._run_module("certspotter",      target)
        # GAU — historical URLs
        self._run_module("gau",              target)
        # Wayback Machine URLs
        self._run_module("waybackurls",      target)
        # ASN / IP range mapping
        self._run_module("asnmap",           target)
        # Shodan InternetDB (free, no key)
        self._run_module("internetdb",       target)
        # theHarvester — emails, names
        self._run_module("theharvester",     target)
        # GitHub public recon
        if not self.config.no_github:
            self._run_module("github_recon", target)
        # Google Dorks generation (passive — builds queries, doesn't execute automatically)
        self._run_module("dork_generator",   target)

    # ─── PHASE 2: DNS Intelligence ────────────────────────────────────────────

    def _phase_dns(self):
        target = self.config.target

        # Resolve all discovered subdomains with dnsx
        self._run_module("dnsx_resolve",     target)
        # Wildcard detection + brute force with puredns
        if not self.config.no_bruteforce:
            self._run_module("puredns_bruteforce", target)
        # Permutation generation + resolution with alterx
        self._run_module("alterx_permute",   target)
        # TLSX — certificate grabbing from live IPs
        self._run_module("tlsx",             target)

    # ─── PHASE 3: Active Probing ──────────────────────────────────────────────

    def _phase_active(self):
        target = self.config.target

        # HTTP probe all live hosts
        self._run_module("httpx_probe",      target)
        # Port scanning with naabu
        self._run_module("naabu_scan",       target)
        # Katana JS-aware crawler
        self._run_module("katana_crawl",     target)
        # JS endpoint + secret extraction
        self._run_module("js_analysis",      target)
        # Subdomain takeover check
        self._run_module("takeover_check",   target)
        # Cloud bucket enumeration
        if not self.config.no_cloud:
            self._run_module("cloud_enum",   target)
        # Postman / Swagger / OpenAPI hunter
        self._run_module("api_hunter",       target)

    # ─── PHASE 4: Deep Intelligence ───────────────────────────────────────────

    def _phase_deep(self):
        target = self.config.target

        # TruffleHog — verified secret scanning across GitHub org
        if not self.config.no_github:
            self._run_module("trufflehog",   target)
        # Google Dorks — execute generated dorks
        self._run_module("dork_executor",    target)
        # Job posting tech stack inference
        self._run_module("job_intel",        target)
        # Document metadata extraction (metagoofil)
        self._run_module("metadata_extract", target)

    # ─── PHASE 5: Graph Analysis ──────────────────────────────────────────────

    def _phase_analysis(self):
        """Build relationships, score confidence, detect patterns."""
        self._log("Correlating findings across sources...")
        self._correlate_sources()

        self._log("Building relationship edges in knowledge graph...")
        self._build_edges()

        self._log("Scoring confidence levels...")
        self._score_confidence()

        self._log("Detecting attack surface patterns...")
        patterns = self._detect_patterns()

        self._log("Analyzing tech stack signals...")
        self._analyze_tech_signals()

        summary = self.graph.get_attack_surface_summary()
        self._result("Graph nodes",   summary["total_nodes"], "nodes")
        self._result("Graph edges",   summary["total_edges"], "edges")
        self._result("High confidence", summary["high_confidence"], "nodes")
        self._result("Shared IPs",    summary["shared_ips"],   "clusters")
        self._result("Dangling CNAMEs", summary["dangling_cnames"], "found")

        if patterns:
            self.console.print()
            self.console.print("  [bold cyan]Patterns detected:[/bold cyan]")
            for p in patterns:
                self.console.print(f"  [specter.warn]◈[/specter.warn] [specter.dim]{p}[/specter.dim]")

    # ─── PHASE 6: AI Reasoning ────────────────────────────────────────────────

    def _phase_ai_reasoning(self):
        """Generate AI-powered target intelligence profile."""
        from intelligence.ai_layer import AIReasoningLayer
        ai = AIReasoningLayer(self.config, self.graph, self.console)
        profile = ai.generate_profile()
        with self._lock:
            self._results["ai_profile"] = profile
        self._ok("AI reasoning profile generated")

    # ─── Module runner ────────────────────────────────────────────────────────

    def _run_module(self, module_name: str, target: str):
        """Load and run a single module, feeding results to the graph."""
        try:
            module = self._load_module(module_name)
            if module is None:
                return

            self.console.print(
                f"  [specter.accent]▸[/specter.accent] "
                f"[bold white]{module_name.replace('_', ' ').title()}[/bold white]",
                end=""
            )

            start = time.time()
            with Progress(
                SpinnerColumn(spinner_name="dots", style="cyan"),
                TextColumn("[specter.dim]{task.description}[/specter.dim]"),
                TimeElapsedColumn(),
                console=self.console,
                transient=True,
            ) as progress:
                task = progress.add_task(f"running {module_name}...", total=None)
                results = module.run(target, self.config, self.graph)
                progress.stop()

            elapsed = time.time() - start
            count   = results.get("count", 0) if results else 0
            unit    = results.get("unit", "results") if results else "results"

            self.console.print(
                f"  [specter.accent]✓[/specter.accent] "
                f"[bold white]{module_name.replace('_', ' ').title()}[/bold white]  "
                f"[specter.ok]{count} {unit}[/specter.ok]  "
                f"[specter.dim]({elapsed:.1f}s)[/specter.dim]"
            )

            with self._lock:
                if results:
                    self._results[module_name] = results

        except ModuleNotFoundError:
            self.console.print(
                f"  [specter.warn]⚠[/specter.warn] "
                f"[specter.dim]{module_name} — module not found, skipping[/specter.dim]"
            )
        except Exception as e:
            self.console.print(
                f"  [specter.err]✗[/specter.err] "
                f"[specter.dim]{module_name} failed: {e}[/specter.dim]"
            )

    def _load_module(self, name: str):
        """Dynamically import a module by name."""
        import importlib
        try:
            mod = importlib.import_module(f"modules.{name}")
            return mod
        except ImportError:
            return None

    # ─── Analysis helpers ─────────────────────────────────────────────────────

    def _correlate_sources(self):
        """Cross-reference findings from different modules to boost confidence."""
        # For each subdomain node, check how many sources reported it
        for node in self.graph.nodes_of_type(NodeType.SUBDOMAIN):
            if len(node.sources) >= 3:
                node.add_tag("multi_source")

    def _build_edges(self):
        """Build relationship edges from collected metadata."""
        # Connect subdomains to their parent domain
        root_id = f"domain:{self.config.target}"
        for node in self.graph.nodes_of_type(NodeType.SUBDOMAIN):
            self.graph.add_edge(root_id, node.id, EdgeType.HAS_SUBDOMAIN)

        # Connect IPs to their subdomains (via dns metadata)
        for node in self.graph.nodes_of_type(NodeType.SUBDOMAIN):
            ip = node.metadata.get("ip")
            if ip:
                ip_node = self.graph.get_or_create_node(
                    type=NodeType.IP,
                    value=ip,
                    source="dns_resolution",
                )
                self.graph.add_edge(node.id, ip_node.id, EdgeType.RESOLVES_TO)

        # Connect IPs to their ASNs
        for node in self.graph.nodes_of_type(NodeType.IP):
            asn = node.metadata.get("asn")
            if asn:
                asn_node = self.graph.get_or_create_node(
                    type=NodeType.ASN,
                    value=str(asn),
                    source="asnmap",
                    metadata={"org": node.metadata.get("asn_org", "")},
                )
                self.graph.add_edge(node.id, asn_node.id, EdgeType.BELONGS_TO_ASN)

    def _score_confidence(self):
        """Final confidence scoring pass across all nodes."""
        for node in self.graph.nodes.values():
            node._update_confidence()

    def _detect_patterns(self) -> List[str]:
        """Detect interesting patterns in the graph — the inferential layer."""
        patterns = []

        # Pattern: cert burst (many certs issued in short window = infra migration)
        cert_nodes = self.graph.nodes_of_type(NodeType.CERTIFICATE)
        if len(cert_nodes) > 20:
            recent = [c for c in cert_nodes if
                      c.metadata.get("issued_days_ago", 999) < 180]
            if len(recent) > 10:
                patterns.append(
                    f"Certificate burst detected: {len(recent)} certs issued in last 6 months "
                    f"— possible infrastructure migration window"
                )

        # Pattern: exposed staging subdomains
        staging_keywords = ["staging", "stage", "dev", "test", "qa", "uat", "sandbox", "demo"]
        staging_subs = [
            n for n in self.graph.nodes_of_type(NodeType.SUBDOMAIN)
            if any(kw in n.value for kw in staging_keywords)
        ]
        if staging_subs:
            patterns.append(
                f"Exposed non-production subdomains: {len(staging_subs)} found "
                f"({', '.join(n.value for n in staging_subs[:3])}{'...' if len(staging_subs) > 3 else ''})"
            )

        # Pattern: shared IPs (lateral move surface)
        shared = self.graph.find_subdomains_sharing_ip()
        if shared:
            top_ip = max(shared, key=lambda ip: len(shared[ip]))
            patterns.append(
                f"Shared IP cluster: {len(shared[top_ip])} subdomains on {top_ip} "
                f"— single IP compromise reaches multiple services"
            )

        # Pattern: dangling CNAMEs
        dangling = self.graph.find_dangling_cnames()
        if dangling:
            patterns.append(
                f"Dangling CNAME targets: {len(dangling)} subdomains "
                f"— potential subdomain takeover candidates"
            )

        # Pattern: secrets found
        secrets = self.graph.nodes_of_type(NodeType.SECRET)
        if secrets:
            patterns.append(
                f"⚑ Secrets detected: {len(secrets)} potential credentials/keys found "
                f"— immediate review required"
            )

        # Pattern: open cloud buckets
        buckets = [b for b in self.graph.nodes_of_type(NodeType.BUCKET)
                   if "public" in b.tags or "open" in b.tags]
        if buckets:
            patterns.append(
                f"⚑ Open cloud buckets: {len(buckets)} publicly accessible "
                f"— data exposure risk"
            )

        return patterns

    def _analyze_tech_signals(self):
        """Analyze technology stack for security-relevant signals."""
        tech_nodes = self.graph.nodes_of_type(NodeType.TECHNOLOGY)
        tech_values = [t.value.lower() for t in tech_nodes]

        signals = []

        # Outdated / risky technologies
        risky = {
            "php/5": "PHP 5 — EOL, many known vulnerabilities",
            "apache/2.2": "Apache 2.2 — EOL",
            "iis/6":  "IIS 6 — extremely outdated",
            "struts":  "Apache Struts — historically high-severity RCE history",
            "jenkins": "Jenkins — common misconfig exposure",
            "jira":    "Jira — frequent SSRF/disclosure issues",
            "wordpress": "WordPress — large attack surface, check plugin versions",
            "drupal":    "Drupal — Drupalgeddon risk if not patched",
        }
        for tech_key, signal in risky.items():
            if any(tech_key in t for t in tech_values):
                for n in tech_nodes:
                    if tech_key in n.value.lower():
                        n.add_tag("risky_tech")
                signals.append(signal)

        with self._lock:
            self._results["tech_signals"] = signals

    # ─── Summary ──────────────────────────────────────────────────────────────

    def get_findings_summary(self) -> dict:
        """Return counts for the summary table."""
        summary = self.graph.get_attack_surface_summary()
        return {
            "subdomains":        summary["subdomains"],
            "subdomains_hc":     len(self.graph.high_confidence_nodes(NodeType.SUBDOMAIN)),
            "live_hosts":        len([n for n in self.graph.nodes_of_type(NodeType.SUBDOMAIN)
                                      if "live" in n.tags]),
            "live_hosts_hc":     len([n for n in self.graph.high_confidence_nodes(NodeType.SUBDOMAIN)
                                      if "live" in n.tags]),
            "open_ports":        summary["open_ports"],
            "open_ports_hc":     len(self.graph.high_confidence_nodes(NodeType.PORT)),
            "technologies":      summary["technologies"],
            "technologies_hc":   len(self.graph.high_confidence_nodes(NodeType.TECHNOLOGY)),
            "endpoints":         summary["endpoints"],
            "endpoints_hc":      len(self.graph.high_confidence_nodes(NodeType.ENDPOINT)),
            "js_secrets":        summary["secrets"],
            "js_secrets_hc":     len(self.graph.high_confidence_nodes(NodeType.SECRET)),
            "github_findings":   self._results.get("github_recon", {}).get("count", 0),
            "github_findings_hc":self._results.get("github_recon", {}).get("verified", 0),
            "cloud_buckets":     summary["buckets"],
            "cloud_buckets_hc":  len([b for b in self.graph.nodes_of_type(NodeType.BUCKET)
                                      if "open" in b.tags]),
            "emails":            summary["emails"],
            "emails_hc":         len(self.graph.high_confidence_nodes(NodeType.EMAIL)),
            "graph_nodes":       summary["total_nodes"],
            "graph_edges":       summary["total_edges"],
        }
