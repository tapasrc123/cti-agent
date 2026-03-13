#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════
#  CTI Agent — Installer Script
#  Supports: macOS (Intel/Apple Silicon), Ubuntu/Debian, Oracle Linux/RHEL/Rocky
#  Usage: bash install.sh [--no-service] [--port 8000] [--db-url "postgresql://..."]
# ═══════════════════════════════════════════════════════════════

set -euo pipefail

# ── Colours ───────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

log()  { echo -e "${GREEN}[+]${NC} $*"; }
warn() { echo -e "${YELLOW}[!]${NC} $*"; }
err()  { echo -e "${RED}[✗]${NC} $*"; exit 1; }
info() { echo -e "${CYAN}[i]${NC} $*"; }

# ── Parse args ────────────────────────────────────────────────
NO_SERVICE=false
PORT=8000
CUSTOM_DB_URL=""

for arg in "$@"; do
  case $arg in
    --no-service) NO_SERVICE=true ;;
    --port=*)     PORT="${arg#*=}" ;;
    --db-url=*)   CUSTOM_DB_URL="${arg#*=}" ;;
  esac
done

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="${PROJECT_DIR}/venv"
LOG_DIR="${PROJECT_DIR}/logs"
DATA_DIR="${PROJECT_DIR}/data"

# ── Banner ────────────────────────────────────────────────────
print_banner() {
cat << 'BANNER'
  ██████╗████████╗██╗      █████╗  ██████╗ ███████╗███╗   ██╗████████╗
 ██╔════╝╚══██╔══╝██║     ██╔══██╗██╔════╝ ██╔════╝████╗  ██║╚══██╔══╝
 ██║        ██║   ██║     ███████║██║  ███╗█████╗  ██╔██╗ ██║   ██║
 ██║        ██║   ██║     ██╔══██║██║   ██║██╔══╝  ██║╚██╗██║   ██║
 ╚██████╗   ██║   ██║     ██║  ██║╚██████╔╝███████╗██║ ╚████║   ██║
  ╚═════╝   ╚═╝   ╚═╝     ╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚═╝  ╚═══╝   ╚═╝
BANNER
echo -e "${BOLD}${CYAN}  Cyber Threat Intelligence Agent — Installer v1.0.0${NC}"
echo -e "  https://github.com/YOUR_ORG/cti-agent\n"
}

# ── Detect OS ─────────────────────────────────────────────────
detect_os() {
  if [[ "$(uname)" == "Darwin" ]]; then
    OS="macos"
    ARCH="$(uname -m)"
    info "Detected: macOS (${ARCH})"
  elif [[ -f /etc/os-release ]]; then
    # shellcheck source=/dev/null
    source /etc/os-release
    case "${ID:-linux}" in
      ubuntu|debian|pop|linuxmint) OS="debian" ;;
      rhel|centos|oracle|almalinux|rocky|fedora) OS="rhel" ;;
      *) OS="linux" ;;
    esac
    info "Detected: Linux (${PRETTY_NAME:-$ID})"
  else
    OS="linux"
    warn "Unknown OS, assuming Debian-like"
  fi
}

# ── Check Python ──────────────────────────────────────────────
check_python() {
  info "Checking Python version …"
  for PY in python3.12 python3.11 python3.10 python3.9 python3; do
    if command -v "$PY" &>/dev/null; then
      PY_VER="$($PY --version 2>&1 | awk '{print $2}')"
      PY_MAJOR="${PY_VER%%.*}"
      PY_MINOR="${PY_VER#*.}"; PY_MINOR="${PY_MINOR%%.*}"
      if [[ "$PY_MAJOR" -ge 3 && "$PY_MINOR" -ge 9 ]]; then
        PYTHON="$PY"
        log "Python $PY_VER found at $(command -v $PY)"
        return
      fi
    fi
  done
  err "Python 3.9+ required but not found. Please install Python."
}

# ── Install system deps ───────────────────────────────────────
install_system_deps() {
  info "Installing system dependencies …"
  case "$OS" in
    macos)
      if ! command -v brew &>/dev/null; then
        warn "Homebrew not found. Installing …"
        /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
        # Add brew to PATH for Apple Silicon
        if [[ "$(uname -m)" == "arm64" ]]; then
          eval "$(/opt/homebrew/bin/brew shellenv)"
        fi
      fi
      # Only install what's missing
      brew list postgresql@16 &>/dev/null || brew install postgresql@16
      brew list libpq &>/dev/null || brew install libpq
      # Start PostgreSQL
      brew services start postgresql@16 2>/dev/null || true
      log "macOS deps installed"
      ;;

    debian)
      sudo apt-get update -qq
      sudo apt-get install -y --no-install-recommends \
        python3 python3-pip python3-venv python3-dev \
        postgresql postgresql-contrib libpq-dev \
        build-essential curl git wget ca-certificates
      sudo systemctl enable postgresql --now
      log "Debian deps installed"
      ;;

    rhel)
      sudo dnf install -y \
        python3 python3-pip python3-devel \
        postgresql-server postgresql-contrib postgresql-devel \
        gcc gcc-c++ make curl git wget
      # Init PostgreSQL if needed
      if [[ ! -d /var/lib/pgsql/data/base ]]; then
        sudo postgresql-setup --initdb 2>/dev/null || \
        sudo /usr/bin/postgresql-setup initdb 2>/dev/null || true
      fi
      sudo systemctl enable postgresql --now
      log "RHEL/Oracle deps installed"
      ;;

    *)
      warn "Unrecognised OS. Attempting apt-get …"
      sudo apt-get install -y python3 python3-pip python3-venv postgresql || true
      ;;
  esac
}

# ── Setup PostgreSQL ──────────────────────────────────────────
setup_postgres() {
  info "Setting up PostgreSQL database …"
  DB_NAME="cti_agent"
  DB_USER="cti_user"
  DB_PASS="$(LC_ALL=C tr -dc 'A-Za-z0-9_' < /dev/urandom | head -c 28)"

  if [[ "$OS" == "macos" ]]; then
    # Use current user for local connections
    PG_CMD="psql postgres"
  else
    PG_CMD="sudo -u postgres psql"
  fi

  # Create user and DB (ignore errors if already exists)
  $PG_CMD -c "CREATE USER ${DB_USER} WITH PASSWORD '${DB_PASS}';" 2>/dev/null || \
    $PG_CMD -c "ALTER USER ${DB_USER} WITH PASSWORD '${DB_PASS}';" 2>/dev/null || true
  $PG_CMD -c "CREATE DATABASE ${DB_NAME} OWNER ${DB_USER};" 2>/dev/null || true
  $PG_CMD -c "GRANT ALL PRIVILEGES ON DATABASE ${DB_NAME} TO ${DB_USER};" 2>/dev/null || true
  $PG_CMD -c "ALTER USER ${DB_USER} CREATEDB;" 2>/dev/null || true

  DB_URL="postgresql://${DB_USER}:${DB_PASS}@localhost:5432/${DB_NAME}"
  log "PostgreSQL ready: ${DB_NAME}"
  echo "$DB_URL"  # Return for capture
}

# ── Python venv + packages ────────────────────────────────────
setup_python_env() {
  info "Creating Python virtual environment …"
  "$PYTHON" -m venv "$VENV_DIR"
  # shellcheck source=/dev/null
  source "${VENV_DIR}/bin/activate"

  info "Upgrading pip …"
  pip install --upgrade pip setuptools wheel -q

  info "Installing Python packages (this may take 2-3 minutes) …"
  pip install -r "${PROJECT_DIR}/requirements.txt" --quiet \
    || pip install -r "${PROJECT_DIR}/requirements.txt"  # retry verbose on failure

  log "Python environment ready at ${VENV_DIR}"
}

# ── Create .env ───────────────────────────────────────────────
create_env_file() {
  if [[ -f "${PROJECT_DIR}/.env" ]]; then
    warn ".env already exists — skipping (backup at .env.bak)"
    cp "${PROJECT_DIR}/.env" "${PROJECT_DIR}/.env.bak"
  fi

  cp "${PROJECT_DIR}/.env.example" "${PROJECT_DIR}/.env"

  # Inject DB URL
  if [[ -n "$CUSTOM_DB_URL" ]]; then
    sed -i.bak "s|DB_URL=.*|DB_URL=${CUSTOM_DB_URL}|" "${PROJECT_DIR}/.env"
    log "Using custom DB URL"
  elif [[ -n "${DB_URL:-}" ]]; then
    sed -i.bak "s|DB_URL=.*|DB_URL=${DB_URL}|" "${PROJECT_DIR}/.env"
    log "DB URL injected into .env"
  fi

  # Inject port
  sed -i.bak "s|APP_PORT=.*|APP_PORT=${PORT}|" "${PROJECT_DIR}/.env"
  rm -f "${PROJECT_DIR}/.env.bak"

  log ".env created — edit it to add API keys: ${PROJECT_DIR}/.env"
}

# ── Initialise DB schema ──────────────────────────────────────
init_database() {
  info "Initialising database schema …"
  source "${VENV_DIR}/bin/activate"
  cd "$PROJECT_DIR"
  python main.py init-db && log "Database schema ready"
}

# ── System service setup ──────────────────────────────────────
setup_service() {
  if [[ "$NO_SERVICE" == "true" ]]; then
    warn "Skipping service setup (--no-service)"
    return
  fi

  info "Installing system service …"

  if [[ "$OS" == "macos" ]]; then
    PLIST="$HOME/Library/LaunchAgents/com.cti-agent.plist"
    mkdir -p "$(dirname "$PLIST")"
    cat > "$PLIST" << PLIST_EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.cti-agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>${VENV_DIR}/bin/python</string>
    <string>${PROJECT_DIR}/main.py</string>
    <string>serve</string>
  </array>
  <key>WorkingDirectory</key><string>${PROJECT_DIR}</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key><string>/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>30</integer>
  <key>StandardOutPath</key><string>${LOG_DIR}/cti-agent.log</string>
  <key>StandardErrorPath</key><string>${LOG_DIR}/cti-agent.error.log</string>
</dict></plist>
PLIST_EOF
    launchctl unload "$PLIST" 2>/dev/null || true
    launchctl load "$PLIST"
    log "macOS LaunchAgent installed: com.cti-agent"

  else
    SERVICE_FILE="/etc/systemd/system/cti-agent.service"
    sudo tee "$SERVICE_FILE" > /dev/null << SERVICE_EOF
[Unit]
Description=CTI Agent — Cyber Threat Intelligence Collector
Documentation=https://github.com/YOUR_ORG/cti-agent
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
Type=simple
User=${USER}
WorkingDirectory=${PROJECT_DIR}
ExecStart=${VENV_DIR}/bin/python ${PROJECT_DIR}/main.py serve
Restart=on-failure
RestartSec=15
EnvironmentFile=${PROJECT_DIR}/.env
StandardOutput=append:${LOG_DIR}/cti-agent.log
StandardError=append:${LOG_DIR}/cti-agent.error.log
TimeoutStopSec=30
KillMode=control-group

[Install]
WantedBy=multi-user.target
SERVICE_EOF
    sudo systemctl daemon-reload
    sudo systemctl enable cti-agent
    sudo systemctl start cti-agent
    log "systemd service 'cti-agent' installed and started"
  fi
}

# ── Firewall note ─────────────────────────────────────────────
setup_firewall_note() {
  if [[ "$OS" == "rhel" ]]; then
    info "Tip: Allow port ${PORT} through firewall:"
    echo -e "  ${CYAN}sudo firewall-cmd --permanent --add-port=${PORT}/tcp && sudo firewall-cmd --reload${NC}"
  elif [[ "$OS" == "debian" ]]; then
    info "Tip: Allow port ${PORT} through ufw:"
    echo -e "  ${CYAN}sudo ufw allow ${PORT}/tcp${NC}"
  fi
}

# ── Git ignore ────────────────────────────────────────────────
create_gitignore() {
  cat > "${PROJECT_DIR}/.gitignore" << 'GITIGNORE'
# Environment
.env
.env.bak

# Python
venv/
__pycache__/
*.py[cod]
*.egg-info/
dist/
build/
.pytest_cache/

# Data & Logs
logs/
data/
*.log

# OS
.DS_Store
Thumbs.db

# IDE
.vscode/
.idea/
*.swp
GITIGNORE
  log ".gitignore created"
}

# ── Final summary ─────────────────────────────────────────────
print_summary() {
  echo ""
  echo -e "${BOLD}${GREEN}╔══════════════════════════════════════════════════════╗${NC}"
  echo -e "${BOLD}${GREEN}║     ✓  CTI Agent Installation Complete!              ║${NC}"
  echo -e "${BOLD}${GREEN}╠══════════════════════════════════════════════════════╣${NC}"
  echo -e "${BOLD}${GREEN}║  Dashboard : http://localhost:${PORT}/dashboard          ║${NC}"
  echo -e "${BOLD}${GREEN}║  API Docs  : http://localhost:${PORT}/docs               ║${NC}"
  echo -e "${BOLD}${GREEN}║  TAXII 2.1 : http://localhost:${PORT}/taxii/             ║${NC}"
  echo -e "${BOLD}${GREEN}║  STIX Feed : http://localhost:${PORT}/api/stix/bundle    ║${NC}"
  echo -e "${BOLD}${GREEN}║  Health    : http://localhost:${PORT}/health             ║${NC}"
  echo -e "${BOLD}${GREEN}╚══════════════════════════════════════════════════════╝${NC}"
  echo ""
  echo -e "${YELLOW}📝 Next Steps:${NC}"
  echo -e "  1. Edit ${CYAN}${PROJECT_DIR}/.env${NC} to add your API keys"
  echo -e "     (OTX_API_KEY, VIRUSTOTAL_API_KEY, SLACK_WEBHOOK_URL, etc.)"
  echo ""
  echo -e "  2. ${CYAN}Manual start (foreground):${NC}"
  echo -e "     cd ${PROJECT_DIR} && source venv/bin/activate && python main.py serve"
  echo ""
  echo -e "  3. ${CYAN}Run immediate collection:${NC}"
  echo -e "     cd ${PROJECT_DIR} && source venv/bin/activate && python main.py collect"
  echo ""
  echo -e "  4. ${CYAN}Cloudflare Worker (optional):${NC}"
  echo -e "     cd ${PROJECT_DIR}/cloudflare"
  echo -e "     npm install -g wrangler"
  echo -e "     wrangler secret put ORIGIN_URL   # your server URL"
  echo -e "     wrangler kv:namespace create \"CTI_RATE_LIMIT\""
  echo -e "     wrangler deploy"
  echo ""
  echo -e "  5. ${CYAN}Service management:${NC}"
  if [[ "$OS" == "macos" ]]; then
    echo -e "     launchctl stop com.cti-agent"
    echo -e "     launchctl start com.cti-agent"
  else
    echo -e "     sudo systemctl status cti-agent"
    echo -e "     sudo systemctl restart cti-agent"
    echo -e "     sudo journalctl -u cti-agent -f"
  fi
  echo ""
}

# ════════════════════════════════════════════════════════════════
#  MAIN
# ════════════════════════════════════════════════════════════════
print_banner
detect_os
check_python

# Create runtime directories
mkdir -p "$LOG_DIR" "$DATA_DIR/geoip"

install_system_deps

# Setup PostgreSQL and capture URL
if [[ -z "$CUSTOM_DB_URL" ]]; then
  DB_URL="$(setup_postgres)"
fi

setup_python_env
create_env_file
create_gitignore

# Init DB schema
init_database

# Install service (unless --no-service)
setup_service
setup_firewall_note

print_summary
