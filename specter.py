#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
███████╗██████╗ ███████╗ ██████╗████████╗███████╗██████╗
██╔════╝██╔══██╗██╔════╝██╔════╝╚══██╔══╝██╔════╝██╔══██╗
███████╗██████╔╝█████╗  ██║        ██║   █████╗  ██████╔╝
╚════██║██╔═══╝ ██╔══╝  ██║        ██║   ██╔══╝  ██╔══██╗
███████║██║     ███████╗╚██████╗   ██║   ███████╗██║  ██║
╚══════╝╚═╝     ╚══════╝ ╚═════╝   ╚═╝   ╚══════╝╚═╝  ╚═╝

  Advanced Reconnaissance Intelligence Framework
  "Map what others can't see."
  
  Author  : Built with intent
  Version : 1.0.0
  Warning : Only use against targets you are authorized to test.
"""

import sys
import os
import json
import time
import argparse
from datetime import datetime
from pathlib import Path

# Rich imports for terminal UI
from rich.console import Console
from rich.panel import Panel
from rich.text import Text
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeElapsedColumn
from rich.prompt import Prompt, Confirm
from rich.columns import Columns
from rich.align import Align
from rich import box
from rich.live import Live
from rich.layout import Layout
from rich.rule import Rule
from rich.style import Style
from rich.theme import Theme

# Internal imports
from core.engine import SpectreEngine
from core.graph import KnowledgeGraph
from config.settings import Config
from output.reporter import Reporter

# ─── Custom Rich theme ────────────────────────────────────────────────────────
SPECTER_THEME = Theme({
    "specter.banner":    "bold cyan",
    "specter.phase":     "bold white",
    "specter.ok":        "bold green",
    "specter.warn":      "bold yellow",
    "specter.err":       "bold red",
    "specter.dim":       "dim white",
    "specter.accent":    "bold cyan",
    "specter.finding":   "bold white on dark_blue",
    "specter.high":      "bold red",
    "specter.medium":    "bold yellow",
    "specter.low":       "dim green",
    "specter.info":      "cyan",
    "specter.node":      "bold magenta",
    "specter.edge":      "dim cyan",
})

console = Console(theme=SPECTER_THEME)


# ─── ASCII Banner ──────────────────────────────────────────────────────────────
BANNER = """[specter.banner]
███████╗██████╗ ███████╗ ██████╗████████╗███████╗██████╗ 
██╔════╝██╔══██╗██╔════╝██╔════╝╚══██╔══╝██╔════╝██╔══██╗
███████╗██████╔╝█████╗  ██║        ██║   █████╗  ██████╔╝
╚════██║██╔═══╝ ██╔══╝  ██║        ██║   ██╔══╝  ██╔══██╗
███████║██║     ███████╗╚██████╗   ██║   ███████╗██║  ██║
╚══════╝╚═╝     ╚══════╝ ╚═════╝   ╚═╝   ╚══════╝╚═╝  ╚═╝[/specter.banner]"""

TAGLINE = "[specter.dim]Advanced Reconnaissance Intelligence Framework  •  v1.0.0[/specter.dim]"
WARNING = "[specter.warn]⚠  Authorized use only. You accept full responsibility.[/specter.warn]"


def print_banner():
    """Print the SPECTER banner."""
    console.print()
    console.print(Align.center(BANNER))
    console.print(Align.center(TAGLINE))
    console.print(Align.center(WARNING))
    console.print()


def print_phase(phase_num: int, name: str, description: str):
    """Print a phase header."""
    console.print()
    console.print(Rule(
        f"[specter.accent][ PHASE {phase_num} ]  {name}[/specter.accent]  "
        f"[specter.dim]{description}[/specter.dim]",
        style="dim cyan"
    ))


def print_summary_table(findings: dict):
    """Print a summary table of all findings."""
    table = Table(
        box=box.SIMPLE_HEAVY,
        show_header=True,
        header_style="bold cyan",
        border_style="dim cyan",
        title="[bold cyan]SPECTER FINDINGS SUMMARY[/bold cyan]",
        title_style="bold cyan",
        expand=False,
        min_width=70,
    )
    table.add_column("Category",       style="bold white",  no_wrap=True, width=24)
    table.add_column("Count",          style="bold cyan",   no_wrap=True, width=8,  justify="right")
    table.add_column("High Confidence",style="bold green",  no_wrap=True, width=16, justify="right")
    table.add_column("Status",         style="bold white",  no_wrap=True, width=12)

    rows = [
        ("Subdomains",         findings.get("subdomains", 0),         findings.get("subdomains_hc", 0),    "✓"),
        ("Live Hosts",         findings.get("live_hosts", 0),          findings.get("live_hosts_hc", 0),    "✓"),
        ("Open Ports",         findings.get("open_ports", 0),          findings.get("open_ports_hc", 0),    "✓"),
        ("Technologies",       findings.get("technologies", 0),        findings.get("technologies_hc", 0),  "✓"),
        ("Endpoints / URLs",   findings.get("endpoints", 0),           findings.get("endpoints_hc", 0),     "✓"),
        ("JS Secrets",         findings.get("js_secrets", 0),          findings.get("js_secrets_hc", 0),    "⚑" if findings.get("js_secrets", 0) > 0 else "✓"),
        ("GitHub Findings",    findings.get("github_findings", 0),     findings.get("github_findings_hc",0),"⚑" if findings.get("github_findings", 0) > 0 else "✓"),
        ("Cloud Buckets",      findings.get("cloud_buckets", 0),       findings.get("cloud_buckets_hc", 0), "⚑" if findings.get("cloud_buckets", 0) > 0 else "✓"),
        ("Emails / People",    findings.get("emails", 0),              findings.get("emails_hc", 0),        "✓"),
        ("Graph Nodes",        findings.get("graph_nodes", 0),         "-",                                 "✓"),
        ("Graph Edges",        findings.get("graph_edges", 0),         "-",                                 "✓"),
    ]

    for category, count, hc, status in rows:
        status_style = "bold yellow" if status == "⚑" else "bold green"
        table.add_row(
            category,
            str(count),
            str(hc),
            f"[{status_style}]{status}[/{status_style}]"
        )

    console.print()
    console.print(Align.center(table))


def parse_args():
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(
        prog="specter",
        description="SPECTER — Advanced Reconnaissance Intelligence Framework",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
EXAMPLES:
  specter -t example.com
  specter -t example.com --mode passive
  specter -t example.com --mode full --ai
  specter -t example.com --mode active --no-bruteforce
  specter -t example.com --out ./reports --format json,md

MODES:
  passive   Zero contact with target. OSINT + third-party sources only.
  semi      Passive + DNS resolution + permutation. No direct target HTTP.
  active    Full recon including HTTP probing, crawling, port scanning.
  full      Everything. All phases. Maximum intelligence.

WARNING:
  Only run SPECTER against targets you are explicitly authorized to test.
  Unauthorized use is illegal and unethical.
        """
    )

    parser.add_argument(
        "-t", "--target",
        metavar="TARGET",
        help="Target domain (e.g. example.com)",
        required=False,
    )
    parser.add_argument(
        "--mode",
        choices=["passive", "semi", "active", "full"],
        default="passive",
        help="Scan mode (default: passive)",
    )
    parser.add_argument(
        "--out",
        metavar="DIR",
        default="./specter-output",
        help="Output directory (default: ./specter-output)",
    )
    parser.add_argument(
        "--format",
        metavar="FORMATS",
        default="json,md",
        help="Output formats: json,md,graph (comma-separated, default: json,md)",
    )
    parser.add_argument(
        "--ai",
        action="store_true",
        default=False,
        help="Enable AI reasoning layer (requires ANTHROPIC_API_KEY or Ollama)",
    )
    parser.add_argument(
        "--ai-backend",
        choices=["anthropic", "ollama"],
        default="anthropic",
        help="AI backend to use (default: anthropic)",
    )
    parser.add_argument(
        "--no-bruteforce",
        action="store_true",
        default=False,
        help="Skip DNS bruteforce phase",
    )
    parser.add_argument(
        "--no-github",
        action="store_true",
        default=False,
        help="Skip GitHub intelligence phase",
    )
    parser.add_argument(
        "--no-cloud",
        action="store_true",
        default=False,
        help="Skip cloud bucket enumeration",
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=50,
        help="Thread count for concurrent operations (default: 50)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=30,
        help="Timeout per operation in seconds (default: 30)",
    )
    parser.add_argument(
        "--rate-limit",
        type=int,
        default=100,
        help="Max requests per second to external APIs (default: 100)",
    )
    parser.add_argument(
        "--config",
        metavar="FILE",
        default="~/.specter/config.yaml",
        help="Config file path (default: ~/.specter/config.yaml)",
    )
    parser.add_argument(
        "--authorized-by",
        metavar="EMAIL",
        help="Authorization contact email (required for active/full mode)",
    )
    parser.add_argument(
        "--version",
        action="version",
        version="SPECTER v1.0.0",
    )
    parser.add_argument(
        "--list-modules",
        action="store_true",
        help="List all available modules and their status",
    )
    parser.add_argument(
        "--check-deps",
        action="store_true",
        help="Check all external tool dependencies",
    )

    return parser.parse_args()


def confirm_authorization(target: str, mode: str, authorized_by: str = None) -> bool:
    """Explicit authorization confirmation gate."""
    console.print()
    console.print(Panel(
        f"[bold white]Target  :[/bold white] [specter.accent]{target}[/specter.accent]\n"
        f"[bold white]Mode    :[/bold white] [specter.warn]{mode.upper()}[/specter.warn]\n"
        f"[bold white]Auth by :[/bold white] [specter.dim]{authorized_by or 'not specified'}[/specter.dim]\n\n"
        f"[specter.warn]You confirm that you have explicit written authorization\n"
        f"to perform reconnaissance against this target.[/specter.warn]",
        title="[bold red]⚠  AUTHORIZATION REQUIRED[/bold red]",
        border_style="red",
        padding=(1, 2),
    ))

    if mode in ("active", "full") and not authorized_by:
        console.print("[specter.warn]Active/full mode requires --authorized-by <email>[/specter.warn]")
        console.print("[specter.dim]Example: --authorized-by security@targetcompany.com[/specter.dim]")
        console.print()

    confirmed = Confirm.ask(
        "[bold yellow]I confirm I am authorized to test this target[/bold yellow]",
        default=False,
    )
    return confirmed


def list_modules():
    """Display all available modules."""
    from modules.registry import MODULE_REGISTRY

    table = Table(
        box=box.SIMPLE_HEAVY,
        show_header=True,
        header_style="bold cyan",
        border_style="dim cyan",
        title="[bold cyan]SPECTER MODULE REGISTRY[/bold cyan]",
        expand=False,
    )
    table.add_column("Module",       style="bold white",  width=24)
    table.add_column("Phase",        style="cyan",        width=10)
    table.add_column("Type",         style="dim white",   width=10)
    table.add_column("External Tool",style="dim cyan",    width=18)
    table.add_column("Status",       style="bold green",  width=10)
    table.add_column("Description",  style="dim white",   width=36)

    for mod in MODULE_REGISTRY:
        status_style = "bold green" if mod["available"] else "bold red"
        status_text  = "✓ ready" if mod["available"] else "✗ missing"
        table.add_row(
            mod["name"],
            mod["phase"],
            mod["type"],
            mod.get("tool", "native"),
            f"[{status_style}]{status_text}[/{status_style}]",
            mod["description"],
        )

    console.print()
    console.print(table)


def check_deps():
    """Check all external tool dependencies."""
    from core.deps import DependencyChecker
    checker = DependencyChecker(console)
    checker.run()


def run_specter(args):
    """Main SPECTER execution flow."""
    target = args.target

    # ── Authorization gate ────────────────────────────────────────────────────
    if not confirm_authorization(target, args.mode, args.authorized_by):
        console.print("\n[specter.err]Scan aborted. Authorization not confirmed.[/specter.err]\n")
        sys.exit(0)

    # ── Setup ─────────────────────────────────────────────────────────────────
    scan_id   = f"{target.replace('.', '-')}-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    out_dir   = Path(args.out) / scan_id
    out_dir.mkdir(parents=True, exist_ok=True)

    console.print()
    console.print(Panel(
        f"[bold white]Scan ID  :[/bold white] [specter.dim]{scan_id}[/specter.dim]\n"
        f"[bold white]Target   :[/bold white] [specter.accent]{target}[/specter.accent]\n"
        f"[bold white]Mode     :[/bold white] [specter.warn]{args.mode.upper()}[/specter.warn]\n"
        f"[bold white]Output   :[/bold white] [specter.dim]{out_dir}[/specter.dim]\n"
        f"[bold white]AI Layer :[/bold white] [specter.dim]{'enabled (' + args.ai_backend + ')' if args.ai else 'disabled'}[/specter.dim]",
        title="[bold cyan]SPECTER INITIALIZED[/bold cyan]",
        border_style="cyan",
        padding=(1, 2),
    ))

    # ── Load config & build engine ────────────────────────────────────────────
    config = Config(
        config_file   = args.config,
        target        = target,
        mode          = args.mode,
        out_dir       = str(out_dir),
        threads       = args.threads,
        timeout       = args.timeout,
        rate_limit    = args.rate_limit,
        ai_enabled    = args.ai,
        ai_backend    = args.ai_backend,
        no_bruteforce = args.no_bruteforce,
        no_github     = args.no_github,
        no_cloud      = args.no_cloud,
        formats       = [f.strip() for f in args.format.split(",")],
        scan_id       = scan_id,
    )

    graph   = KnowledgeGraph(target)
    engine  = SpectreEngine(config, graph, console)
    reporter = Reporter(config, graph, console)

    start_time = time.time()

    # ── PHASE 1: Passive OSINT ─────────────────────────────────────────────────
    print_phase(1, "PASSIVE OSINT", "Zero contact with target — third-party sources only")
    engine.run_phase("passive")

    # ── PHASE 2: DNS Intelligence ─────────────────────────────────────────────
    if args.mode in ("semi", "active", "full"):
        print_phase(2, "DNS INTELLIGENCE", "Resolution, bruteforce, permutation")
        engine.run_phase("dns")

    # ── PHASE 3: Active Probing ───────────────────────────────────────────────
    if args.mode in ("active", "full"):
        print_phase(3, "ACTIVE PROBING", "HTTP probing, port scanning, crawling, JS analysis")
        engine.run_phase("active")

    # ── PHASE 4: Deep Intelligence ────────────────────────────────────────────
    if args.mode == "full":
        print_phase(4, "DEEP INTELLIGENCE", "GitHub, cloud buckets, secrets, mobile APK signals")
        engine.run_phase("deep")

    # ── PHASE 5: Graph Analysis & AI Reasoning ────────────────────────────────
    print_phase(5, "GRAPH ANALYSIS", "Building knowledge graph, scoring confidence, correlating signals")
    engine.run_phase("analysis")

    if args.ai:
        print_phase(6, "AI REASONING", "Generating target intelligence profile")
        engine.run_phase("ai_reasoning")

    # ── Results ───────────────────────────────────────────────────────────────
    elapsed = time.time() - start_time
    findings = engine.get_findings_summary()

    console.print()
    console.print(Rule("[bold cyan]SCAN COMPLETE[/bold cyan]", style="dim cyan"))

    print_summary_table(findings)

    console.print()
    console.print(Panel(
        f"[bold white]Elapsed  :[/bold white] [specter.dim]{elapsed:.1f}s[/specter.dim]\n"
        f"[bold white]Graph    :[/bold white] [specter.node]{findings.get('graph_nodes',0)} nodes[/specter.node]  "
        f"[specter.edge]{findings.get('graph_edges',0)} edges[/specter.edge]\n"
        f"[bold white]Output   :[/bold white] [specter.dim]{out_dir}[/specter.dim]",
        title="[bold cyan]EXECUTION SUMMARY[/bold cyan]",
        border_style="cyan",
        padding=(1, 2),
    ))

    # ── Write outputs ─────────────────────────────────────────────────────────
    reporter.write_all(out_dir)

    console.print()
    console.print(f"[specter.ok]✓ Reports written to:[/specter.ok] [specter.dim]{out_dir}[/specter.dim]")
    console.print()


# ─── Entry point ──────────────────────────────────────────────────────────────
def main():
    print_banner()
    args = parse_args()

    if args.list_modules:
        list_modules()
        sys.exit(0)

    if args.check_deps:
        check_deps()
        sys.exit(0)

    if not args.target:
        console.print("[specter.err]Error: target required. Use -t <domain>[/specter.err]")
        console.print("[specter.dim]Try: specter --help[/specter.dim]")
        sys.exit(1)

    try:
        run_specter(args)
    except KeyboardInterrupt:
        console.print("\n[specter.warn]⚠  Scan interrupted by user.[/specter.warn]")
        console.print("[specter.dim]Partial results may be available in the output directory.[/specter.dim]\n")
        sys.exit(0)
    except Exception as e:
        console.print(f"\n[specter.err]✗ Fatal error: {e}[/specter.err]")
        import traceback
        console.print(f"[specter.dim]{traceback.format_exc()}[/specter.dim]")
        sys.exit(1)


if __name__ == "__main__":
    main()
