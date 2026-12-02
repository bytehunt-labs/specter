"""
SPECTER AI Reasoning Layer
Analyzes the knowledge graph and generates a target intelligence profile.
The inferential layer — connects signals to meaning.
Supports Anthropic API or local Ollama.
"""

import json
from typing import Optional
from rich.console import Console
from rich.panel import Panel
from rich.markdown import Markdown

from core.graph import KnowledgeGraph, NodeType
from config.settings import Config


PROFILE_PROMPT = """You are an elite penetration tester performing authorized reconnaissance.
You have assembled the following intelligence about the target. 
Analyze it and produce a structured Target Intelligence Profile.

TARGET: {target}
SCAN MODE: {mode}

=== INTELLIGENCE DATA ===
{intel_json}

=== YOUR TASK ===
Produce a Target Intelligence Profile with these sections:

1. ATTACK SURFACE OVERVIEW
   Summarize the size and shape of the target's external attack surface.

2. TECHNOLOGY LANDSCAPE
   What technologies are confirmed? What is inferred? What security products are present?

3. INFRASTRUCTURE SIGNALS
   Patterns in the data — migrations, staging exposure, shared infrastructure risks.

4. HIGH-VALUE TARGETS
   The 3-5 assets/endpoints that warrant the deepest investigation and why.

5. LIKELY WEAKNESSES
   Based on the technology stack and exposure patterns, what vulnerability classes
   are most likely? Be specific to what was found, not generic.

6. RECOMMENDED NEXT STEPS
   Prioritized list of specific actions for the pentest engagement.

7. INTELLIGENCE GAPS
   What information could not be gathered? What would change the picture?

Be specific to the actual findings. No generic statements. 
Reference actual subdomains, technologies, and patterns found.
Write like an expert writing for another expert.
"""


class AIReasoningLayer:

    def __init__(self, config: Config, graph: KnowledgeGraph, console: Console):
        self.config  = config
        self.graph   = graph
        self.console = console

    def generate_profile(self) -> Optional[str]:
        """Generate the AI intelligence profile."""
        intel = self._build_intel_summary()
        intel_json = json.dumps(intel, indent=2, default=str)

        prompt = PROFILE_PROMPT.format(
            target=self.config.target,
            mode=self.config.mode,
            intel_json=intel_json,
        )

        profile = None
        if self.config.ai_backend == "anthropic":
            profile = self._call_anthropic(prompt)
        elif self.config.ai_backend == "ollama":
            profile = self._call_ollama(prompt)

        if profile:
            self.console.print()
            self.console.print(Panel(
                Markdown(profile),
                title="[bold cyan]AI TARGET INTELLIGENCE PROFILE[/bold cyan]",
                border_style="cyan",
                padding=(1, 2),
            ))

        return profile

    def _build_intel_summary(self) -> dict:
        """Build a compact intelligence summary from the graph."""
        summary = self.graph.get_attack_surface_summary()

        # Collect key findings for the AI
        subdomains   = [n.value for n in self.graph.nodes_of_type(NodeType.SUBDOMAIN)][:50]
        live_hosts   = [n.value for n in self.graph.nodes_of_type(NodeType.SUBDOMAIN)
                        if "live" in n.tags][:30]
        technologies = [n.value for n in self.graph.nodes_of_type(NodeType.TECHNOLOGY)]
        security_products = [
            n.value for n in self.graph.nodes_of_type(NodeType.TECHNOLOGY)
            if "security_product" in n.tags
        ]
        job_intel_techs = [
            n.value for n in self.graph.nodes_of_type(NodeType.TECHNOLOGY)
            if "job_posting_intel" in n.tags
        ]
        exposed_ports = [
            {"port": n.value, "ip": n.metadata.get("ip", "")}
            for n in self.graph.nodes_of_type(NodeType.PORT)
        ][:30]
        secrets_found = [
            {"type": n.metadata.get("type", ""), "source": n.metadata.get("js_file", "")}
            for n in self.graph.nodes_of_type(NodeType.SECRET)
        ]
        buckets       = [n.value for n in self.graph.nodes_of_type(NodeType.BUCKET)]
        emails        = [n.value for n in self.graph.nodes_of_type(NodeType.EMAIL)][:20]
        repos         = [n.value for n in self.graph.nodes_of_type(NodeType.REPO)][:20]
        shared_ips    = self.graph.find_subdomains_sharing_ip()
        dangling      = [n.value for n in self.graph.find_dangling_cnames()]

        # Pull transition signals from root node metadata
        transition_signals = []
        root_node = self.graph.get_node(f"domain:{self.config.target}")
        if root_node:
            transition_signals = root_node.metadata.get("transition_signals", [])

        return {
            "attack_surface": summary,
            "subdomains":        subdomains,
            "live_hosts":        live_hosts,
            "technologies":      technologies,
            "security_products": security_products,
            "job_intel_techs":   job_intel_techs,
            "exposed_ports":     exposed_ports,
            "secrets_found":     secrets_found,
            "cloud_buckets":     buckets,
            "emails_found":      emails,
            "repos_found":       repos,
            "shared_ip_clusters": {ip: subs for ip, subs in list(shared_ips.items())[:5]},
            "dangling_cnames":   dangling,
            "transition_signals":transition_signals,
        }

    def _call_anthropic(self, prompt: str) -> Optional[str]:
        """Call Anthropic API for AI reasoning."""
        try:
            import anthropic
            api_key = self.config.anthropic_key
            if not api_key:
                self.console.print(
                    "  [specter.warn]⚠ ANTHROPIC_API_KEY not set — AI layer skipped[/specter.warn]"
                )
                return None

            client = anthropic.Anthropic(api_key=api_key)
            message = client.messages.create(
                model="claude-sonnet-4-6",
                max_tokens=4096,
                messages=[{"role": "user", "content": prompt}]
            )
            return message.content[0].text
        except ImportError:
            self.console.print(
                "  [specter.warn]⚠ anthropic package not installed: pip install anthropic[/specter.warn]"
            )
            return None
        except Exception as e:
            self.console.print(f"  [specter.err]✗ Anthropic API error: {e}[/specter.err]")
            return None

    def _call_ollama(self, prompt: str) -> Optional[str]:
        """Call local Ollama instance for AI reasoning."""
        try:
            import requests
            resp = requests.post(
                f"{self.config.ollama_host}/api/generate",
                json={
                    "model":  self.config.ollama_model,
                    "prompt": prompt,
                    "stream": False,
                },
                timeout=120,
            )
            resp.raise_for_status()
            return resp.json().get("response", "")
        except Exception as e:
            self.console.print(f"  [specter.err]✗ Ollama error: {e}[/specter.err]")
            return None
