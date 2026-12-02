"""
SPECTER Configuration Manager
Loads YAML config, manages API keys, scan-level settings.
"""

import os
import yaml
from pathlib import Path
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class Config:
    # ── Scan identity ─────────────────────────────────────────────────────────
    target:        str = ""
    scan_id:       str = ""
    mode:          str = "passive"      # passive | semi | active | full
    out_dir:       str = "./specter-output"
    formats:       List[str] = field(default_factory=lambda: ["json", "md"])

    # ── Performance ───────────────────────────────────────────────────────────
    threads:       int = 50
    timeout:       int = 30
    rate_limit:    int = 100

    # ── Feature flags ─────────────────────────────────────────────────────────
    ai_enabled:    bool = False
    ai_backend:    str  = "anthropic"   # anthropic | ollama
    no_bruteforce: bool = False
    no_github:     bool = False
    no_cloud:      bool = False

    # ── API keys (loaded from config file or env vars) ────────────────────────
    shodan_key:          Optional[str] = None
    censys_id:           Optional[str] = None
    censys_secret:       Optional[str] = None
    github_token:        Optional[str] = None
    securitytrails_key:  Optional[str] = None
    virustotal_key:      Optional[str] = None
    certspotter_key:     Optional[str] = None
    anthropic_key:       Optional[str] = None
    ollama_host:         str = "http://localhost:11434"
    ollama_model:        str = "llama3"

    # ── Wordlists / resolvers ─────────────────────────────────────────────────
    dns_wordlist:   str = "~/.specter/wordlists/best-dns-wordlist.txt"
    resolvers_file: str = "~/.specter/resolvers/resolvers-trusted.txt"

    # ── Config file path (internal) ───────────────────────────────────────────
    config_file:   str = "~/.specter/config.yaml"

    def __post_init__(self):
        self._load_from_file()
        self._load_from_env()

    def _load_from_file(self):
        """Load settings from YAML config file if it exists."""
        path = Path(self.config_file).expanduser()
        if not path.exists():
            return
        try:
            with open(path) as f:
                data = yaml.safe_load(f) or {}
            keys_section = data.get("api_keys", {})
            # API keys from config file (don't override if already set by caller)
            self.shodan_key         = self.shodan_key         or keys_section.get("shodan")
            self.censys_id          = self.censys_id          or keys_section.get("censys_id")
            self.censys_secret      = self.censys_secret      or keys_section.get("censys_secret")
            self.github_token       = self.github_token       or keys_section.get("github_token")
            self.securitytrails_key = self.securitytrails_key or keys_section.get("securitytrails")
            self.virustotal_key     = self.virustotal_key     or keys_section.get("virustotal")
            self.certspotter_key    = self.certspotter_key    or keys_section.get("certspotter")
            self.anthropic_key      = self.anthropic_key      or keys_section.get("anthropic")
            # Wordlists / resolvers from config
            paths_section = data.get("paths", {})
            self.dns_wordlist   = paths_section.get("dns_wordlist",   self.dns_wordlist)
            self.resolvers_file = paths_section.get("resolvers_file", self.resolvers_file)
            # Ollama settings
            ai_section = data.get("ai", {})
            self.ollama_host  = ai_section.get("ollama_host",  self.ollama_host)
            self.ollama_model = ai_section.get("ollama_model", self.ollama_model)
        except Exception:
            pass  # Config file issues are non-fatal

    def _load_from_env(self):
        """Load API keys from environment variables (highest priority)."""
        self.shodan_key         = os.environ.get("SHODAN_API_KEY",        self.shodan_key)
        self.censys_id          = os.environ.get("CENSYS_API_ID",         self.censys_id)
        self.censys_secret      = os.environ.get("CENSYS_API_SECRET",     self.censys_secret)
        self.github_token       = os.environ.get("GITHUB_TOKEN",          self.github_token)
        self.securitytrails_key = os.environ.get("SECURITYTRAILS_KEY",    self.securitytrails_key)
        self.virustotal_key     = os.environ.get("VIRUSTOTAL_KEY",        self.virustotal_key)
        self.certspotter_key    = os.environ.get("CERTSPOTTER_API_KEY",   self.certspotter_key)
        self.anthropic_key      = os.environ.get("ANTHROPIC_API_KEY",     self.anthropic_key)

    def has_key(self, key_name: str) -> bool:
        """Check if an API key is configured."""
        return bool(getattr(self, key_name, None))

    def available_sources(self) -> List[str]:
        """Return list of data sources available given current API keys."""
        sources = [
            "subfinder",        # always available (uses public sources)
            "amass_passive",    # always available
            "certspotter",      # free tier (no key needed for basic use)
            "crt_sh",           # free, unreliable
            "internetdb",       # free, no key
            "gau",              # free
            "waybackurls",      # free
            "asnmap",           # free
            "theharvester",     # free
            "dnsx",             # free
            "puredns",          # free
            "alterx",           # free
        ]
        if self.shodan_key:
            sources.append("shodan_search")
        if self.censys_id and self.censys_secret:
            sources.append("censys_search")
        if self.github_token:
            sources.append("github_full")
        else:
            sources.append("github_public")  # limited rate without token
        if self.securitytrails_key:
            sources.append("securitytrails")
        if self.virustotal_key:
            sources.append("virustotal")
        return sources

    def to_dict(self) -> dict:
        """Serialize config (without secrets) for output metadata."""
        return {
            "scan_id":    self.scan_id,
            "target":     self.target,
            "mode":       self.mode,
            "ai_enabled": self.ai_enabled,
            "threads":    self.threads,
            "timeout":    self.timeout,
            "sources":    self.available_sources(),
        }


# ─── Default config file template ────────────────────────────────────────────
DEFAULT_CONFIG_TEMPLATE = """# SPECTER Configuration File
# Location: ~/.specter/config.yaml

api_keys:
  # Shodan — https://account.shodan.io/
  shodan: ""

  # Censys — https://search.censys.io/account/api
  censys_id: ""
  censys_secret: ""

  # GitHub — https://github.com/settings/tokens
  # Needs: repo:read, org:read (public only)
  github_token: ""

  # SecurityTrails — https://securitytrails.com/app/account/credentials
  securitytrails: ""

  # VirusTotal — https://www.virustotal.com/gui/my-apikey
  virustotal: ""

  # CertSpotter — https://sslmate.com/signup
  certspotter: ""

  # Anthropic — https://console.anthropic.com/
  anthropic: ""

paths:
  # Assetnote best-dns-wordlist.txt (9M subdomains)
  dns_wordlist: "~/.specter/wordlists/best-dns-wordlist.txt"
  # Trickest resolvers-trusted.txt
  resolvers_file: "~/.specter/resolvers/resolvers-trusted.txt"

ai:
  ollama_host: "http://localhost:11434"
  ollama_model: "llama3"
"""


def write_default_config():
    """Write the default config file template."""
    config_dir = Path("~/.specter").expanduser()
    config_dir.mkdir(parents=True, exist_ok=True)
    config_file = config_dir / "config.yaml"
    if not config_file.exists():
        config_file.write_text(DEFAULT_CONFIG_TEMPLATE)
    return str(config_file)
