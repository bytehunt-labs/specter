# SPECTER
### Advanced Reconnaissance Intelligence Framework

```
███████╗██████╗ ███████╗ ██████╗████████╗███████╗██████╗ 
██╔════╝██╔══██╗██╔════╝██╔════╝╚══██╔══╝██╔════╝██╔══██╗
███████╗██████╔╝█████╗  ██║        ██║   █████╗  ██████╔╝
╚════██║██╔═══╝ ██╔══╝  ██║        ██║   ██╔══╝  ██╔══██╗
███████║██║     ███████╗╚██████╗   ██║   ███████╗██║  ██║
╚══════╝╚═╝     ╚══════╝ ╚═════╝   ╚═╝   ╚══════╝╚═╝  ╚═╝
```

> **"Map what others can't see."**

SPECTER is not just another recon tool. It builds a **living knowledge graph** of your target, fuses intelligence from 20+ sources, scores every finding by confidence, and uses an AI reasoning layer to generate a target intelligence profile that tells you *what it means* — not just what it found.

> ⚠️ **Authorized use only.** SPECTER is for penetration testers operating within the scope of explicit written authorization. You accept full responsibility for all use.

---

## What Makes SPECTER Different

| Feature | Traditional Tools | SPECTER |
|---------|------------------|---------|
| Output | Flat lists | Knowledge Graph (nodes + edges) |
| Data sources | 1–3 per tool | 20+ fused together |
| Confidence | Binary (found/not found) | Scored by corroboration |
| False positives | High | Filtered + scored |
| AI reasoning | None | Full target profile |
| Job posting intel | Never | ✓ Reveals hidden tech stack |
| JS bundle mining | Rare | ✓ Routes, secrets, source maps |
| Module architecture | Monolithic | Plugin-based, future-proof |

---

## Installation

```bash
git clone https://github.com/you/specter
cd specter
chmod +x install.sh && ./install.sh
```

### External Tools (Go)
```bash
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/projectdiscovery/alterx/cmd/alterx@latest
go install github.com/projectdiscovery/tlsx/cmd/tlsx@latest
go install github.com/projectdiscovery/asnmap/cmd/asnmap@latest
go install github.com/d3mondev/puredns/v2@latest
go install github.com/lc/gau/v2/cmd/gau@latest
go install github.com/trufflesecurity/trufflehog/v3@latest
go install github.com/owasp-amass/amass/v4/...@master
```

### Wordlist (for DNS bruteforce)
```bash
curl -L https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt \
     -o ~/.specter/wordlists/best-dns-wordlist.txt
```

### DNS Resolvers
```bash
curl -L https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt \
     -o ~/.specter/resolvers/resolvers-trusted.txt
```

---

## Usage

```bash
# Passive scan (zero target contact)
specter -t example.com

# Semi-passive (passive + DNS resolution + bruteforce)
specter -t example.com --mode semi

# Active (adds HTTP probing, port scanning, crawling)
specter -t example.com --mode active --authorized-by security@example.com

# Full (everything — includes GitHub deep scan, job intel, secrets)
specter -t example.com --mode full --ai --authorized-by security@example.com

# With AI reasoning profile
specter -t example.com --mode full --ai --ai-backend anthropic

# Custom output directory and formats
specter -t example.com --out ./my-reports --format json,md,graph

# Check dependencies
specter --check-deps

# List all modules
specter --list-modules
```

---

## Scan Modes

| Mode | Description | External Contact |
|------|-------------|-----------------|
| `passive` | OSINT + third-party APIs only | None with target |
| `semi` | passive + DNS resolution + bruteforce | DNS servers only |
| `active` | semi + HTTP probing + port scan + crawl | Direct target contact |
| `full` | active + GitHub deep scan + job intel + secrets | Everything |

---

## Configuration

Edit `~/.specter/config.yaml`:

```yaml
api_keys:
  shodan: "YOUR_KEY"
  github_token: "ghp_..."
  anthropic: "sk-ant-..."
  certspotter: "YOUR_KEY"
  securitytrails: "YOUR_KEY"
  virustotal: "YOUR_KEY"

paths:
  dns_wordlist: "~/.specter/wordlists/best-dns-wordlist.txt"
  resolvers_file: "~/.specter/resolvers/resolvers-trusted.txt"
```

Or use environment variables:
```bash
export ANTHROPIC_API_KEY="sk-ant-..."
export GITHUB_TOKEN="ghp_..."
export SHODAN_API_KEY="..."
```

---

## Output

Every scan creates a directory under `./specter-output/<scan-id>/`:

```
specter-output/
└── example-com-20261201-143022/
    ├── specter-report.json     # Full graph + all findings
    ├── specter-report.md       # Human-readable report
    ├── specter-graph.json      # Graph export (nodes + edges)
    ├── dorks.txt               # Generated dorks to run manually
    └── lists/
        ├── subdomains.txt      # All subdomains (pipe to other tools)
        ├── live-hosts.txt      # Live hosts only
        ├── ips.txt             # IP addresses
        ├── endpoints.txt       # All discovered endpoints
        ├── emails.txt          # Email addresses
        └── technologies.txt    # Tech stack
```

---

## Module Architecture

SPECTER is built for extensibility. Every module follows a simple interface:

```python
# modules/your_module.py
def run(target: str, config: Config, graph: KnowledgeGraph) -> dict:
    # Your logic here
    # Add findings to graph using graph.get_or_create_node(...)
    return {"count": n, "unit": "findings"}
```

Future modules plug in automatically — the engine discovers and loads them by phase.

---

## Phases

```
Phase 1 — PASSIVE OSINT      Zero contact with target
  subfinder, amass, certspotter, gau, waybackurls,
  asnmap, internetdb, theharvester, github_recon, dork_generator

Phase 2 — DNS INTELLIGENCE   Contact: DNS servers only
  dnsx_resolve, puredns_bruteforce, alterx_permute, tlsx

Phase 3 — ACTIVE PROBING     Direct target contact
  httpx_probe, naabu_scan, katana_crawl, js_analysis,
  takeover_check, cloud_enum, api_hunter

Phase 4 — DEEP INTELLIGENCE  Full OSINT depth
  trufflehog, dork_executor, job_intel, metadata_extract

Phase 5 — GRAPH ANALYSIS     Internal
  Confidence scoring, pattern detection, edge building

Phase 6 — AI REASONING       Optional
  Target intelligence profile via Claude or Ollama
```

---

## Knowledge Graph

SPECTER builds a live graph where:
- Every **asset is a node** (domain, subdomain, IP, port, tech, secret, email...)
- Every **relationship is an edge** (resolves_to, has_port, uses_technology...)
- Every node has a **confidence score** (unverified → low → medium → high → confirmed)

This enables queries no flat list can answer:
- "Which subdomains share an IP with the admin panel?"
- "What tech stack is confirmed vs. inferred from job postings?"
- "Which secrets were verified live by TruffleHog?"

---

## AI Reasoning Layer

With `--ai`, SPECTER generates a **Target Intelligence Profile**:

1. Attack Surface Overview
2. Technology Landscape (confirmed + inferred)
3. Infrastructure Signals (migration windows, staging exposure)
4. High-Value Targets (the 3–5 assets worth deepest investigation)
5. Likely Weaknesses (specific to the actual stack found)
6. Recommended Next Steps (prioritized, actionable)
7. Intelligence Gaps (what's still unknown)

Supports Anthropic API (`--ai-backend anthropic`) or local Ollama (`--ai-backend ollama`).

---

*SPECTER v1.0.0 — Authorized use only.*
