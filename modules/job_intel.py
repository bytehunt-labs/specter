"""
SPECTER Module: job_intel
Job posting technology stack inference.
Job postings reveal the actual tech stack, security products, and
infrastructure transitions — information that NEVER appears in HTTP headers.
This is a uniquely powerful SPECTER capability.
"""

import re
from typing import List, Dict, Set
from modules.base import BaseModule
from core.graph import KnowledgeGraph, NodeType
from config.settings import Config


# Technology signals mined from job postings
# Maps keywords → normalized tech name + category
TECH_SIGNALS: Dict[str, Dict] = {
    # Cloud Platforms
    "aws":              {"name": "Amazon Web Services", "cat": "cloud"},
    "amazon web services": {"name": "Amazon Web Services", "cat": "cloud"},
    "azure":            {"name": "Microsoft Azure", "cat": "cloud"},
    "gcp":              {"name": "Google Cloud Platform", "cat": "cloud"},
    "google cloud":     {"name": "Google Cloud Platform", "cat": "cloud"},
    "digitalocean":     {"name": "DigitalOcean", "cat": "cloud"},
    "cloudflare":       {"name": "Cloudflare", "cat": "cdn_security"},

    # Security Products (usually invisible to scanners)
    "crowdstrike":      {"name": "CrowdStrike EDR", "cat": "security"},
    "sentinelone":      {"name": "SentinelOne EDR", "cat": "security"},
    "palo alto":        {"name": "Palo Alto NGFW", "cat": "security"},
    "okta":             {"name": "Okta IAM", "cat": "iam"},
    "auth0":            {"name": "Auth0", "cat": "iam"},
    "ping identity":    {"name": "PingIdentity", "cat": "iam"},
    "cyberark":         {"name": "CyberArk PAM", "cat": "security"},
    "hashicorp vault":  {"name": "HashiCorp Vault", "cat": "secrets_mgmt"},
    "vault":            {"name": "HashiCorp Vault", "cat": "secrets_mgmt"},
    "splunk":           {"name": "Splunk SIEM", "cat": "siem"},
    "elastic siem":     {"name": "Elastic SIEM", "cat": "siem"},
    "datadog":          {"name": "Datadog", "cat": "monitoring"},
    "new relic":        {"name": "New Relic", "cat": "monitoring"},
    "veracode":         {"name": "Veracode SAST", "cat": "appsec"},
    "checkmarx":        {"name": "Checkmarx SAST", "cat": "appsec"},
    "snyk":             {"name": "Snyk SCA", "cat": "appsec"},
    "wiz":              {"name": "Wiz CSPM", "cat": "cloud_security"},

    # Infrastructure
    "kubernetes":       {"name": "Kubernetes", "cat": "orchestration"},
    "k8s":              {"name": "Kubernetes", "cat": "orchestration"},
    "docker":           {"name": "Docker", "cat": "containers"},
    "terraform":        {"name": "Terraform IaC", "cat": "iac"},
    "ansible":          {"name": "Ansible", "cat": "iac"},
    "jenkins":          {"name": "Jenkins CI/CD", "cat": "cicd"},
    "github actions":   {"name": "GitHub Actions CI/CD", "cat": "cicd"},
    "gitlab":           {"name": "GitLab CI/CD", "cat": "cicd"},
    "argocd":           {"name": "ArgoCD", "cat": "gitops"},

    # Databases
    "postgresql":       {"name": "PostgreSQL", "cat": "database"},
    "postgres":         {"name": "PostgreSQL", "cat": "database"},
    "mysql":            {"name": "MySQL", "cat": "database"},
    "mongodb":          {"name": "MongoDB", "cat": "database"},
    "redis":            {"name": "Redis", "cat": "database"},
    "elasticsearch":    {"name": "Elasticsearch", "cat": "search"},
    "cassandra":        {"name": "Apache Cassandra", "cat": "database"},
    "snowflake":        {"name": "Snowflake", "cat": "data_warehouse"},

    # Frameworks
    "django":           {"name": "Django", "cat": "framework"},
    "rails":            {"name": "Ruby on Rails", "cat": "framework"},
    "spring":           {"name": "Spring Boot", "cat": "framework"},
    "fastapi":          {"name": "FastAPI", "cat": "framework"},
    "flask":            {"name": "Flask", "cat": "framework"},
    "laravel":          {"name": "Laravel", "cat": "framework"},
    "next.js":          {"name": "Next.js", "cat": "framework"},
    "react":            {"name": "React", "cat": "frontend"},
    "angular":          {"name": "Angular", "cat": "frontend"},
    "vue":              {"name": "Vue.js", "cat": "frontend"},
    "graphql":          {"name": "GraphQL", "cat": "api"},

    # Languages
    "golang":           {"name": "Go", "cat": "language"},
    "rust":             {"name": "Rust", "cat": "language"},
    "java":             {"name": "Java", "cat": "language"},
    "python":           {"name": "Python", "cat": "language"},
    "typescript":       {"name": "TypeScript", "cat": "language"},
    "kotlin":           {"name": "Kotlin", "cat": "language"},
}

# Signals that suggest transition / change (high value intel)
TRANSITION_SIGNALS = [
    "migrating", "migration", "modernizing", "rebuilding", "refactoring",
    "moving to", "transitioning", "replacing", "upgrading", "new platform",
    "legacy system", "re-architecting", "cloud migration",
]

# Job posting search patterns (we use Google dorking + LinkedIn scraping)
JOB_SEARCH_QUERIES = [
    'site:linkedin.com/jobs "{target}" engineer',
    'site:greenhouse.io "{target}"',
    'site:lever.co "{target}"',
    'site:jobs.ashbyhq.com "{target}"',
]


class Module(BaseModule):
    name        = "job_intel"
    phase       = "deep"
    description = "Job posting tech stack inference — reveals hidden tech and transitions"

    def run(self, target: str, config: Config, graph: KnowledgeGraph) -> dict:
        # Collect job posting content
        # Primary: direct HTTP to known job boards
        # Secondary: build dork queries for operator to run manually

        company_name = target.split(".")[0].title()
        all_text = ""

        # Try direct job board APIs / pages
        job_texts = self._scrape_job_postings(target, company_name, config)
        all_text = " ".join(job_texts).lower()

        discovered_tech: Dict[str, Dict] = {}
        transition_signals: List[str]    = []

        # Mine tech signals
        for keyword, tech_info in TECH_SIGNALS.items():
            if keyword.lower() in all_text:
                tech_name = tech_info["name"]
                if tech_name not in discovered_tech:
                    discovered_tech[tech_name] = tech_info
                    discovered_tech[tech_name]["source"] = "job_posting"
                    discovered_tech[tech_name]["keyword"] = keyword

        # Mine transition signals (high value — means infra in flux)
        for signal in TRANSITION_SIGNALS:
            if signal in all_text:
                # Try to find context around the signal
                idx = all_text.find(signal)
                context = all_text[max(0, idx-50):idx+100].strip()
                transition_signals.append(f"'{signal}' — context: ...{context}...")

        # Generate dork queries for the operator to run
        dork_queries = self._generate_job_dorks(target, company_name)

        # ── Feed graph ────────────────────────────────────────────────────────
        for tech_name, tech_info in discovered_tech.items():
            tech_node = graph.get_or_create_node(
                type=NodeType.TECHNOLOGY,
                value=tech_name,
                source="job_intel",
                metadata={
                    "category": tech_info.get("cat", "unknown"),
                    "source":   "job_posting",
                    "keyword":  tech_info.get("keyword", ""),
                },
                tags=["job_posting_intel"],
            )
            # Tag security products specially — they're invisible to scanners
            if tech_info.get("cat") in ("security", "iam", "secrets_mgmt", "siem", "cloud_security"):
                tech_node.add_tag("security_product")
                tech_node.add_tag("scanner_invisible")

        # Store transition signals for AI reasoning layer
        for node in graph.nodes.values():
            if node.value == target:
                node.metadata["transition_signals"] = transition_signals
                node.metadata["job_dorks"]          = dork_queries
                break

        return {
            "count":        len(discovered_tech),
            "unit":         "tech signals",
            "technologies": list(discovered_tech.keys()),
            "transitions":  len(transition_signals),
            "dorks":        dork_queries,
        }

    def _scrape_job_postings(self, target: str, company: str,
                              config: Config) -> List[str]:
        """Attempt to scrape job postings from known job board APIs."""
        texts = []

        # Greenhouse API (many companies use this — public endpoint)
        gh_data = self.http_get_json(
            f"https://boards-api.greenhouse.io/v1/boards/{target.split('.')[0]}/jobs",
            timeout=15,
        )
        if isinstance(gh_data, dict):
            for job in gh_data.get("jobs", [])[:20]:
                title   = job.get("title", "")
                content = job.get("content", "")
                texts.append(f"{title} {content}")

        # Try Lever
        lever_data = self.http_get_json(
            f"https://api.lever.co/v0/postings/{target.split('.')[0]}",
            timeout=15,
        )
        if isinstance(lever_data, list):
            for job in lever_data[:20]:
                title = job.get("text", "")
                desc  = job.get("descriptionPlain", "")
                texts.append(f"{title} {desc}")

        return texts

    def _generate_job_dorks(self, target: str, company: str) -> List[str]:
        """Generate job posting dorks for manual execution."""
        return [
            f'site:linkedin.com/jobs "{company}" (engineer OR developer OR DevOps)',
            f'site:greenhouse.io "{company}"',
            f'site:lever.co "{company}"',
            f'site:jobs.ashbyhq.com "{company}"',
            f'"{target}" (engineer OR developer) resume filetype:pdf',
            f'site:linkedin.com "{company}" CISO OR "security engineer" OR "cloud architect"',
        ]


def run(target: str, config: Config, graph: KnowledgeGraph) -> dict:
    return Module().run(target, config, graph)
