"""
SPECTER Dependency Checker
Checks all external tool dependencies and reports status.
"""

import shutil
from rich.console import Console
from rich.table import Table
from rich import box
from rich.align import Align


TOOLS = [
    ("subfinder",    "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",  True),
    ("amass",        "go install github.com/owasp-amass/amass/v4/...@master",                     True),
    ("dnsx",         "go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest",               True),
    ("httpx",        "go install github.com/projectdiscovery/httpx/cmd/httpx@latest",             True),
    ("naabu",        "go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest",          True),
    ("katana",       "go install github.com/projectdiscovery/katana/cmd/katana@latest",           True),
    ("tlsx",         "go install github.com/projectdiscovery/tlsx/cmd/tlsx@latest",              False),
    ("alterx",       "go install github.com/projectdiscovery/alterx/cmd/alterx@latest",          False),
    ("nuclei",       "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",       False),
    ("asnmap",       "go install github.com/projectdiscovery/asnmap/cmd/asnmap@latest",          False),
    ("puredns",      "go install github.com/d3mondev/puredns/v2@latest",                         True),
    ("massdns",      "sudo apt install massdns",                                                  True),
    ("gau",          "go install github.com/lc/gau/v2/cmd/gau@latest",                           True),
    ("waybackurls",  "go install github.com/tomnomnom/waybackurls@latest",                       False),
    ("trufflehog",   "go install github.com/trufflesecurity/trufflehog/v3@latest",               False),
    ("gitleaks",     "go install github.com/zricethezav/gitleaks/v8@latest",                     False),
    ("theHarvester", "apt install theharvester",                                                  False),
    ("cloud_enum",   "git clone https://github.com/initstring/cloud_enum",                       False),
]

PYTHON_PACKAGES = [
    ("rich",          "pip install rich",          True),
    ("requests",      "pip install requests",      True),
    ("networkx",      "pip install networkx",      True),
    ("yaml",          "pip install pyyaml",        True),
    ("anthropic",     "pip install anthropic",     False),
    ("click",         "pip install click",         False),
    ("dns",           "pip install dnspython",     True),
    ("bs4",           "pip install beautifulsoup4",False),
]


class DependencyChecker:

    def __init__(self, console: Console):
        self.console = console

    def _check_tool(self, name: str) -> bool:
        return shutil.which(name) is not None

    def _check_python_pkg(self, name: str) -> bool:
        import importlib.util
        spec = importlib.util.find_spec(name)
        if spec is not None:
            return True
        try:
            __import__(name)
            return True
        except ImportError:
            return False

    def run(self):
        self.console.print()
        self.console.print("[bold cyan]SPECTER Dependency Check[/bold cyan]")
        self.console.print()

        ext_table = Table(
            box=box.SIMPLE_HEAVY, show_header=True,
            header_style="bold cyan", border_style="dim cyan",
            title="[bold cyan]External Tools[/bold cyan]", expand=False,
        )
        ext_table.add_column("Tool",     style="bold white", width=16)
        ext_table.add_column("Status",   style="bold",       width=12)
        ext_table.add_column("Required", style="dim white",  width=10)
        ext_table.add_column("Install",  style="dim cyan",   width=60)

        missing_required = 0
        for name, hint, required in TOOLS:
            found = self._check_tool(name)
            status_text  = "[bold green]✓ found[/bold green]" if found else "[bold red]✗ missing[/bold red]"
            req_text     = "[bold white]required[/bold white]" if required else "[dim white]optional[/dim white]"
            install_text = "[dim white]—[/dim white]" if found else f"[dim cyan]{hint}[/dim cyan]"
            ext_table.add_row(name, status_text, req_text, install_text)
            if not found and required:
                missing_required += 1

        self.console.print(Align.center(ext_table))

        py_table = Table(
            box=box.SIMPLE_HEAVY, show_header=True,
            header_style="bold cyan", border_style="dim cyan",
            title="[bold cyan]Python Packages[/bold cyan]", expand=False,
        )
        py_table.add_column("Package",  style="bold white", width=20)
        py_table.add_column("Status",   style="bold",       width=12)
        py_table.add_column("Required", style="dim white",  width=10)
        py_table.add_column("Install",  style="dim cyan",   width=40)

        for name, hint, required in PYTHON_PACKAGES:
            found = self._check_python_pkg(name)
            status_text  = "[bold green]✓ found[/bold green]" if found else "[bold red]✗ missing[/bold red]"
            req_text     = "[bold white]required[/bold white]" if required else "[dim white]optional[/dim white]"
            install_text = "[dim white]—[/dim white]" if found else f"[dim cyan]{hint}[/dim cyan]"
            py_table.add_row(name, status_text, req_text, install_text)
            if not found and required:
                missing_required += 1

        self.console.print()
        self.console.print(Align.center(py_table))
        self.console.print()

        if missing_required == 0:
            self.console.print("[bold green]✓ All required dependencies are installed.[/bold green]")
        else:
            self.console.print(f"[bold yellow]⚠ {missing_required} required dependencies missing.[/bold yellow]")
        self.console.print()
