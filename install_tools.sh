#!/bin/bash
# ============================================================
# Adjudge — optional scanner installer
#
# Adjudge is analyze-first: the core needs NO scanner binaries — it ingests output
# you already have (nuclei -jsonl, SARIF, Trivy, gitleaks, httpx, …).
#
# This installs only the scanners used by the OPT-IN `adjudge scan` mode:
#   - nuclei   (ProjectDiscovery)
#   - httpx    (ProjectDiscovery)
#
# For everything else, run your own scanners and point Adjudge at their JSON output.
# ============================================================
set -euo pipefail

log() { printf '\033[1;34m[*]\033[0m %s\n' "$1"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$1"; }

if ! command -v go >/dev/null 2>&1; then
  warn "Go is required to install nuclei/httpx. Install Go (https://go.dev/dl/) and re-run,"
  warn "or grab prebuilt binaries from https://github.com/projectdiscovery/{nuclei,httpx}/releases."
  exit 1
fi

install_pd_tool() {
  local name="$1" pkg="$2"
  if command -v "$name" >/dev/null 2>&1; then
    log "$name already installed: $("$name" -version 2>&1 | head -n1)"
    return
  fi
  log "Installing $name…"
  GOPATH="${GOPATH:-$HOME/go}" go install -v "$pkg" || warn "Failed to install $name"
}

install_pd_tool nuclei "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
install_pd_tool httpx  "github.com/projectdiscovery/httpx/cmd/httpx@latest"

if command -v nuclei >/dev/null 2>&1; then
  log "Updating nuclei templates…"
  nuclei -update-templates >/dev/null 2>&1 || warn "Could not update nuclei templates."
fi

log "Done. Ensure \$(go env GOPATH)/bin is on your PATH, then run: adjudge doctor"
