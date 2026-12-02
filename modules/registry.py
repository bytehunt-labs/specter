"""
SPECTER Module Registry
Master list of all modules with phase, type, tool dependency, and availability.
"""

import shutil

def _tool_available(tool: str) -> bool:
    return shutil.which(tool) is not None

def _pkg_available(pkg: str) -> bool:
    try:
        __import__(pkg)
        return True
    except ImportError:
        return False


MODULE_REGISTRY = [
    # ── PASSIVE ───────────────────────────────────────────────────────────────
    {
        "name":        "subfinder",
        "phase":       "passive",
        "type":        "external",
        "tool":        "subfinder",
        "available":   _tool_available("subfinder"),
        "description": "Passive subdomain enumeration from 30+ OSINT sources",
    },
    {
        "name":        "amass_passive",
        "phase":       "passive",
        "type":        "external",
        "tool":        "amass",
        "available":   _tool_available("amass"),
        "description": "Deep passive DNS + ASN + org enumeration",
    },
    {
        "name":        "certspotter",
        "phase":       "passive",
        "type":        "api",
        "tool":        "native (HTTP)",
        "available":   _pkg_available("requests"),
        "description": "Certificate Transparency via CertSpotter API (crt.sh fallback)",
    },
    {
        "name":        "gau",
        "phase":       "passive",
        "type":        "external",
        "tool":        "gau",
        "available":   _tool_available("gau"),
        "description": "Historical URLs from Wayback, CommonCrawl, OTX, URLScan",
    },
    {
        "name":        "waybackurls",
        "phase":       "passive",
        "type":        "external",
        "tool":        "waybackurls",
        "available":   _tool_available("waybackurls"),
        "description": "Wayback Machine historical URL extraction",
    },
    {
        "name":        "asnmap",
        "phase":       "passive",
        "type":        "external",
        "tool":        "asnmap",
        "available":   _tool_available("asnmap"),
        "description": "ASN → IP range discovery for full org IP space mapping",
    },
    {
        "name":        "internetdb",
        "phase":       "passive",
        "type":        "api",
        "tool":        "native (HTTP)",
        "available":   _pkg_available("requests"),
        "description": "Shodan InternetDB — free IP metadata (ports, CVEs, hostnames)",
    },
    {
        "name":        "theharvester",
        "phase":       "passive",
        "type":        "external",
        "tool":        "theHarvester",
        "available":   _tool_available("theHarvester") or _tool_available("theharvester"),
        "description": "Email addresses, names, OSINT from public sources",
    },
    {
        "name":        "github_recon",
        "phase":       "passive",
        "type":        "api",
        "tool":        "native (GitHub API)",
        "available":   _pkg_available("requests"),
        "description": "GitHub org repos, contributor emails, workflow file intel",
    },
    {
        "name":        "dork_generator",
        "phase":       "passive",
        "type":        "native",
        "tool":        "native",
        "available":   True,
        "description": "Generate targeted Google/GitHub dorks for the target",
    },
    # ── DNS ───────────────────────────────────────────────────────────────────
    {
        "name":        "dnsx_resolve",
        "phase":       "dns",
        "type":        "external",
        "tool":        "dnsx",
        "available":   _tool_available("dnsx"),
        "description": "Mass DNS resolution + wildcard detection",
    },
    {
        "name":        "puredns_bruteforce",
        "phase":       "dns",
        "type":        "external",
        "tool":        "puredns",
        "available":   _tool_available("puredns"),
        "description": "Wildcard-aware DNS bruteforce with massdns backend",
    },
    {
        "name":        "alterx_permute",
        "phase":       "dns",
        "type":        "external",
        "tool":        "alterx",
        "available":   _tool_available("alterx"),
        "description": "Smart subdomain permutation and mutation generation",
    },
    {
        "name":        "tlsx",
        "phase":       "dns",
        "type":        "external",
        "tool":        "tlsx",
        "available":   _tool_available("tlsx"),
        "description": "TLS certificate grabbing from live IPs",
    },
    # ── ACTIVE ────────────────────────────────────────────────────────────────
    {
        "name":        "httpx_probe",
        "phase":       "active",
        "type":        "external",
        "tool":        "httpx",
        "available":   _tool_available("httpx"),
        "description": "HTTP probing — status, title, tech fingerprint, server headers",
    },
    {
        "name":        "naabu_scan",
        "phase":       "active",
        "type":        "external",
        "tool":        "naabu",
        "available":   _tool_available("naabu"),
        "description": "Port scanning with CDN exclusion",
    },
    {
        "name":        "katana_crawl",
        "phase":       "active",
        "type":        "external",
        "tool":        "katana",
        "available":   _tool_available("katana"),
        "description": "JS-aware web crawler for endpoints and source map discovery",
    },
    {
        "name":        "js_analysis",
        "phase":       "active",
        "type":        "native",
        "tool":        "native + LinkFinder",
        "available":   True,
        "description": "JS bundle analysis — endpoints, secrets, API routes, source maps",
    },
    {
        "name":        "takeover_check",
        "phase":       "active",
        "type":        "native",
        "tool":        "native",
        "available":   True,
        "description": "Subdomain takeover fingerprint detection",
    },
    {
        "name":        "cloud_enum",
        "phase":       "active",
        "type":        "external",
        "tool":        "cloud_enum",
        "available":   _tool_available("cloud_enum"),
        "description": "S3, Azure Blob, GCS bucket enumeration",
    },
    {
        "name":        "api_hunter",
        "phase":       "active",
        "type":        "native",
        "tool":        "native",
        "available":   True,
        "description": "Postman workspace leaks, Swagger/OpenAPI endpoint discovery",
    },
    # ── DEEP ─────────────────────────────────────────────────────────────────
    {
        "name":        "trufflehog",
        "phase":       "deep",
        "type":        "external",
        "tool":        "trufflehog",
        "available":   _tool_available("trufflehog"),
        "description": "Verified secret scanning across GitHub org (live credential check)",
    },
    {
        "name":        "dork_executor",
        "phase":       "deep",
        "type":        "native",
        "tool":        "native",
        "available":   _pkg_available("requests"),
        "description": "Execute generated dorks against search engines",
    },
    {
        "name":        "job_intel",
        "phase":       "deep",
        "type":        "native",
        "tool":        "native",
        "available":   _pkg_available("requests"),
        "description": "Job posting tech stack inference — reveals hidden technologies",
    },
    {
        "name":        "metadata_extract",
        "phase":       "deep",
        "type":        "native",
        "tool":        "native",
        "available":   _pkg_available("requests"),
        "description": "Document metadata extraction (PDFs, DOCX) for internal paths/users",
    },
]
