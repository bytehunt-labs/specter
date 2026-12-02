"""
SPECTER Module: github_recon
GitHub org intelligence — repos, contributor emails, workflow infra signals,
job posting cross-reference, secrets surface mapping.
No authentication needed for public data (token increases rate limits).
"""

import re
from typing import List, Set, Dict, Any
from modules.base import BaseModule
from core.graph import KnowledgeGraph, NodeType, EdgeType
from config.settings import Config


GITHUB_API    = "https://api.github.com"
GITHUB_SEARCH = "https://api.github.com/search"


class Module(BaseModule):
    name        = "github_recon"
    phase       = "passive"
    description = "GitHub org repos, contributor emails, workflow intel, secrets surface"

    def run(self, target: str, config: Config, graph: KnowledgeGraph) -> dict:
        headers = {"Accept": "application/vnd.github+json"}
        if config.github_token:
            headers["Authorization"] = f"Bearer {config.github_token}"

        # Derive org name candidates from target domain
        org_candidates = self._derive_org_names(target)

        all_findings: Dict[str, Any] = {
            "repos":    [],
            "emails":   set(),
            "subdomains": set(),
            "tech_signals": [],
            "workflow_endpoints": set(),
        }

        for org in org_candidates:
            self._recon_org(org, target, headers, config, graph, all_findings)
            if all_findings["repos"]:  # found something — stop trying other candidates
                break

        # ── Code search for target domain references ──────────────────────────
        self._code_search(target, headers, config, graph, all_findings)

        # ── Feed emails to graph ──────────────────────────────────────────────
        for email in all_findings["emails"]:
            graph.get_or_create_node(
                type=NodeType.EMAIL,
                value=email,
                source="github_recon",
            )

        # ── Feed discovered subdomains ────────────────────────────────────────
        for sub in all_findings["subdomains"]:
            graph.get_or_create_node(
                type=NodeType.SUBDOMAIN,
                value=sub,
                source="github_recon",
            )

        total = (
            len(all_findings["repos"]) +
            len(all_findings["emails"]) +
            len(all_findings["subdomains"])
        )

        return {
            "count":    total,
            "unit":     "GitHub findings",
            "repos":    len(all_findings["repos"]),
            "emails":   len(all_findings["emails"]),
            "subdomains": len(all_findings["subdomains"]),
            "verified": 0,  # TruffleHog does the verification
        }

    def _derive_org_names(self, target: str) -> List[str]:
        """Derive likely GitHub org names from a domain."""
        # example.com → ["example", "example-com", "example_com"]
        base = target.split(".")[0]
        no_tld = target.rsplit(".", 1)[0].replace(".", "-")
        return [base, no_tld, target.replace(".", "")]

    def _recon_org(self, org: str, target: str, headers: dict,
                   config: Config, graph: KnowledgeGraph, findings: dict):
        """Recon a specific GitHub org."""
        # Get org repos
        repos_data = self.http_get_json(
            f"{GITHUB_API}/orgs/{org}/repos",
            headers=headers,
            params={"per_page": "100", "type": "public"},
            timeout=20,
        )
        if not isinstance(repos_data, list) or not repos_data:
            return

        for repo in repos_data:
            repo_name = repo.get("full_name", "")
            if not repo_name:
                continue

            findings["repos"].append(repo_name)

            # Create repo node
            repo_node = graph.get_or_create_node(
                type=NodeType.REPO,
                value=repo_name,
                source="github_recon",
                metadata={
                    "description": repo.get("description", ""),
                    "language":    repo.get("language", ""),
                    "stars":       repo.get("stargazers_count", 0),
                    "url":         repo.get("html_url", ""),
                    "updated_at":  repo.get("updated_at", ""),
                },
            )

            # Note languages as technology signals
            lang = repo.get("language")
            if lang:
                tech_node = graph.get_or_create_node(
                    type=NodeType.TECHNOLOGY,
                    value=lang,
                    source="github_recon",
                )
                graph.add_edge(repo_node.id, tech_node.id, EdgeType.USES_TECHNOLOGY)

            # Scan topics for technology signals
            topics = repo.get("topics", [])
            for topic in topics:
                findings["tech_signals"].append(topic)

        # Get org members (emails, names)
        members_data = self.http_get_json(
            f"{GITHUB_API}/orgs/{org}/members",
            headers=headers,
            params={"per_page": "100"},
            timeout=20,
        )
        if isinstance(members_data, list):
            for member in members_data:
                username = member.get("login", "")
                if username:
                    self._get_user_email(username, target, headers, findings, graph)

    def _get_user_email(self, username: str, target: str, headers: dict,
                        findings: dict, graph: KnowledgeGraph):
        """Attempt to find a user's email from their public commit history."""
        commits = self.http_get_json(
            f"{GITHUB_API}/users/{username}/events/public",
            headers=headers,
            params={"per_page": "10"},
            timeout=10,
        )
        if not isinstance(commits, list):
            return

        for event in commits:
            if event.get("type") != "PushEvent":
                continue
            payload = event.get("payload", {})
            for commit in payload.get("commits", []):
                author = commit.get("author", {})
                email  = author.get("email", "")
                if email and "@" in email and not email.endswith("@users.noreply.github.com"):
                    findings["emails"].add(email)
                    # Also check if email domain matches target
                    if target in email:
                        graph.get_or_create_node(
                            type=NodeType.EMAIL,
                            value=email,
                            source="github_recon",
                            tags=["target_domain_email"],
                        )

    def _code_search(self, target: str, headers: dict, config: Config,
                     graph: KnowledgeGraph, findings: dict):
        """Search GitHub code for target domain references — subdomains, endpoints."""
        queries = [
            f'"{target}" language:yaml',      # CI/CD configs with the domain
            f'"{target}" filename:.env',       # .env files
            f'"{target}" filename:config',     # config files
        ]

        for query in queries[:2]:  # Limit to avoid rate limits
            results = self.http_get_json(
                f"{GITHUB_SEARCH}/code",
                headers=headers,
                params={"q": query, "per_page": "30"},
                timeout=15,
            )
            if not isinstance(results, dict):
                continue

            items = results.get("items", [])
            for item in items:
                # Look for subdomains in repo names and descriptions
                repo_full = item.get("repository", {}).get("full_name", "")
                if repo_full:
                    findings["repos"].append(repo_full)
                    repo_node = graph.get_or_create_node(
                        type=NodeType.REPO,
                        value=repo_full,
                        source="github_code_search",
                        metadata={"url": item.get("html_url", "")},
                    )

                # Mine the text_matches for subdomain patterns
                for match in item.get("text_matches", []):
                    fragment = match.get("fragment", "")
                    subs = self._extract_subdomains(fragment, target)
                    findings["subdomains"].update(subs)

    def _extract_subdomains(self, text: str, target: str) -> Set[str]:
        """Extract subdomains from raw text."""
        pattern = rf"([a-z0-9][a-z0-9\-]*\.{re.escape(target)})"
        matches = re.findall(pattern, text.lower())
        return {m for m in matches if len(m) < 253}


def run(target: str, config: Config, graph: KnowledgeGraph) -> dict:
    return Module().run(target, config, graph)
