#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────
#  SPECTER Installer
#  Kali Linux / Debian aware — uses venv to avoid PEP 668
# ─────────────────────────────────────────────────────────────

CYAN='\033[0;36m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

SPECTER_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="$SPECTER_DIR/.venv"
SPECTER_BIN="/usr/local/bin/specter"

banner() {
  echo -e "${CYAN}"
  echo '███████╗██████╗ ███████╗ ██████╗████████╗███████╗██████╗ '
  echo '██╔════╝██╔══██╗██╔════╝██╔════╝╚══██╔══╝██╔════╝██╔══██╗'
  echo '███████╗██████╔╝█████╗  ██║        ██║   █████╗  ██████╔╝'
  echo '╚════██║██╔═══╝ ██╔══╝  ██║        ██║   ██╔══╝  ██╔══██╗'
  echo '███████║██║     ███████╗╚██████╗   ██║   ███████╗██║  ██║'
  echo '╚══════╝╚═╝     ╚══════╝ ╚═════╝   ╚═╝   ╚══════╝╚═╝  ╚═╝'
  echo -e "${NC}"
  echo -e "  ${CYAN}Advanced Reconnaissance Intelligence Framework — Installer${NC}"
  echo
}

ok()   { echo -e "  ${GREEN}✓${NC} $1"; }
warn() { echo -e "  ${YELLOW}⚠${NC} $1"; }
err()  { echo -e "  ${RED}✗${NC} $1"; }
step() { echo -e "\n  ${CYAN}▸${NC} $1"; }

banner

# ── Python version check ──────────────────────────────────────
step "Checking Python version..."
if ! command -v python3 &>/dev/null; then
  err "python3 not found. Install it first: apt install python3 python3-venv python3-full"
  exit 1
fi
PY=$(python3 --version 2>&1 | awk '{print $2}')
MAJOR=$(echo "$PY" | cut -d. -f1)
MINOR=$(echo "$PY" | cut -d. -f2)
if [ "$MAJOR" -lt 3 ] || { [ "$MAJOR" -eq 3 ] && [ "$MINOR" -lt 11 ]; }; then
  err "Python 3.11+ required (found $PY)"
  exit 1
fi
ok "Python $PY"

# ── Ensure python3-venv is available ─────────────────────────
step "Checking venv support..."
if ! python3 -m venv --help &>/dev/null; then
  warn "python3-venv not found — installing..."
  sudo apt install -y python3-venv python3-full 2>/dev/null || {
    err "Could not install python3-venv. Run: sudo apt install python3-venv python3-full"
    exit 1
  }
fi
ok "venv available"

# ── Create virtual environment ────────────────────────────────
step "Creating virtual environment at .venv ..."
python3 -m venv "$VENV_DIR"
ok "Virtual environment created"

# ── Install Python dependencies inside venv ───────────────────
step "Installing Python dependencies..."
"$VENV_DIR/bin/pip" install --quiet --upgrade pip
"$VENV_DIR/bin/pip" install --quiet -r "$SPECTER_DIR/requirements.txt"
ok "Python dependencies installed"

# ── Install specter package inside venv ───────────────────────
step "Installing specter package..."
"$VENV_DIR/bin/pip" install --quiet -e "$SPECTER_DIR"
ok "specter package installed in venv"

# ── Create global launcher script ────────────────────────────
step "Creating global 'specter' command..."
sudo tee "$SPECTER_BIN" > /dev/null << LAUNCHEREOF
#!/usr/bin/env bash
# SPECTER launcher — routes to venv Python
exec "$VENV_DIR/bin/python" "$SPECTER_DIR/specter.py" "\$@"
LAUNCHEREOF
sudo chmod +x "$SPECTER_BIN"
ok "specter command available globally at $SPECTER_BIN"

# ── Config directory ──────────────────────────────────────────
step "Setting up config directory..."
mkdir -p ~/.specter/wordlists ~/.specter/resolvers
if [ ! -f ~/.specter/config.yaml ]; then
  cd "$SPECTER_DIR"
  "$VENV_DIR/bin/python" -c "from config.settings import write_default_config; write_default_config()"
  ok "Config file created: ~/.specter/config.yaml"
else
  ok "Config file already exists: ~/.specter/config.yaml"
fi

# ── External tool check ───────────────────────────────────────
step "Checking external tools..."
TOOLS=(subfinder amass dnsx httpx naabu katana puredns gau alterx tlsx trufflehog asnmap theHarvester)
MISSING=()
for tool in "${TOOLS[@]}"; do
  if command -v "$tool" &>/dev/null; then
    ok "$tool"
  else
    warn "$tool — not found"
    MISSING+=("$tool")
  fi
done

echo
if [ ${#MISSING[@]} -eq 0 ]; then
  echo -e "  ${GREEN}✓ All external tools installed. SPECTER is fully armed.${NC}"
else
  echo -e "  ${YELLOW}⚠ ${#MISSING[@]} tools missing — passive mode works now, install below for full power:${NC}"
  echo
  echo -e "  ${CYAN}# ProjectDiscovery suite (most tools):${NC}"
  echo -e "  go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
  echo -e "  go install github.com/projectdiscovery/httpx/cmd/httpx@latest"
  echo -e "  go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
  echo -e "  go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"
  echo -e "  go install github.com/projectdiscovery/katana/cmd/katana@latest"
  echo -e "  go install github.com/projectdiscovery/alterx/cmd/alterx@latest"
  echo -e "  go install github.com/projectdiscovery/tlsx/cmd/tlsx@latest"
  echo -e "  go install github.com/projectdiscovery/asnmap/cmd/asnmap@latest"
  echo
  echo -e "  ${CYAN}# Other tools:${NC}"
  echo -e "  go install github.com/d3mondev/puredns/v2@latest"
  echo -e "  go install github.com/lc/gau/v2/cmd/gau@latest"
  echo -e "  go install github.com/trufflesecurity/trufflehog/v3@latest"
  echo -e "  go install github.com/owasp-amass/amass/v4/...@master"
  echo -e "  pip install theharvester  OR  apt install theharvester"
  echo
  echo -e "  ${CYAN}# Make sure Go bin is in PATH:${NC}"
  echo -e "  export PATH=\$PATH:\$(go env GOPATH)/bin"
  echo -e "  echo 'export PATH=\$PATH:\$(go env GOPATH)/bin' >> ~/.zshrc"
fi

# ── Wordlist hint ─────────────────────────────────────────────
if [ ! -f ~/.specter/wordlists/best-dns-wordlist.txt ]; then
  echo
  warn "DNS wordlist not found (needed for bruteforce phase only):"
  echo -e "  curl -L https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt \\"
  echo -e "       -o ~/.specter/wordlists/best-dns-wordlist.txt"
fi

# ── Resolvers hint ────────────────────────────────────────────
if [ ! -f ~/.specter/resolvers/resolvers-trusted.txt ]; then
  echo
  warn "DNS resolvers file not found (needed for puredns):"
  echo -e "  curl -L https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt \\"
  echo -e "       -o ~/.specter/resolvers/resolvers-trusted.txt"
fi

echo
echo -e "  ${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "  ${GREEN}  SPECTER is installed and ready.${NC}"
echo -e "  ${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo
echo -e "  ${CYAN}Quick start:${NC}"
echo -e "    specter -t example.com"
echo -e "    specter -t example.com --mode full --ai"
echo -e "    specter --help"
echo -e "    specter --check-deps"
echo -e "    specter --list-modules"
echo
