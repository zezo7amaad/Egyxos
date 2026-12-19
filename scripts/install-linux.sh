#!/usr/bin/env bash
set -euo pipefail

APP_NAME="Egyxos"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV_DIR="${REPO_DIR}/.venv"
BIN_DIR="${HOME}/.local/bin"
WRAPPER_PATH="${BIN_DIR}/egyxos"
SHORT_WRAPPER_PATH="${BIN_DIR}/egx"

say() {
  printf '\033[1;36m[egyxos]\033[0m %s\n' "$1"
}

warn() {
  printf '\033[1;33m[egyxos]\033[0m warning: %s\n' "$1" >&2
}

fail() {
  printf '\033[1;31m[egyxos]\033[0m error: %s\n' "$1" >&2
  exit 1
}

if [[ "$(uname -s)" != "Linux" ]]; then
  fail "This installer targets Linux environments (Ubuntu, Debian, Kali, Parrot, Fedora, Arch)."
fi

cd "${REPO_DIR}"

if [[ ! -f "requirements.txt" || ! -f "app/main.py" ]]; then
  fail "Run this script from inside the Egyxos repository."
fi

command -v python3 >/dev/null 2>&1 || fail "python3 (3.11+) is required. On Debian/Ubuntu/Kali: sudo apt update && sudo apt install -y python3 python3-venv python3-pip"

PY_OK="$(python3 -c 'import sys; print(int(sys.version_info >= (3, 11)))')"
if [[ "${PY_OK}" != "1" ]]; then
  fail "Python 3.11 or newer is required; detected $(python3 --version)."
fi

say "Creating Python virtual environment at ${VENV_DIR}"
python3 -m venv "${VENV_DIR}" || fail "Failed to create virtualenv. Install python3-venv (e.g., sudo apt install -y python3-venv)."

say "Upgrading pip and installing Python platform dependencies"
"${VENV_DIR}/bin/python" -m pip install --upgrade pip -q
"${VENV_DIR}/bin/pip" install -r requirements.txt -q

mkdir -p "${BIN_DIR}"
cat > "${WRAPPER_PATH}" <<EOF
#!/usr/bin/env bash
exec "${VENV_DIR}/bin/python" -m app.cli "\$@"
EOF
chmod +x "${WRAPPER_PATH}"

cat > "${SHORT_WRAPPER_PATH}" <<EOF
#!/usr/bin/env bash
exec "${VENV_DIR}/bin/python" -m app.cli "\$@"
EOF
chmod +x "${SHORT_WRAPPER_PATH}"

[[ -f "${REPO_DIR}/egx" ]] && chmod +x "${REPO_DIR}/egx"

say "Installed CLI launchers at ${WRAPPER_PATH} and ${SHORT_WRAPPER_PATH}"
if [[ ":${PATH}:" != *":${BIN_DIR}:"* ]]; then
  warn "${BIN_DIR} is not currently on your PATH. Add this line to ~/.bashrc or ~/.zshrc:"
  printf '  export PATH="$HOME/.local/bin:$PATH"\n'
fi

if command -v node >/dev/null 2>&1 && command -v npm >/dev/null 2>&1; then
  NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)"
  if [[ "${NODE_MAJOR}" -ge 20 && -f "package.json" ]]; then
    say "Node.js ${NODE_MAJOR} detected — building optional companion TypeScript modules"
    npm install --silent && npm run build --silent || warn "Optional TypeScript build skipped."
  fi
fi

say "Running platform health verification"
"${VENV_DIR}/bin/python" -m app.cli doctor --output plain

MISSING_TOOLS=()
command -v nmap >/dev/null 2>&1 || MISSING_TOOLS+=("nmap")
(command -v httpx-toolkit >/dev/null 2>&1 || [[ -x "${HOME}/go/bin/httpx" ]]) || MISSING_TOOLS+=("httpx-toolkit")
command -v nuclei >/dev/null 2>&1 || MISSING_TOOLS+=("nuclei")
command -v subfinder >/dev/null 2>&1 || MISSING_TOOLS+=("subfinder")
if [[ "${#MISSING_TOOLS[@]}" -gt 0 ]]; then
  warn "Optional system scanner accelerators not yet installed (${MISSING_TOOLS[*]}). Native Python engines work out of the box; on Kali/Parrot/Debian you can optionally install accelerators via:"
  printf '  sudo apt update && sudo apt install -y %s\n' "${MISSING_TOOLS[*]}"
fi

say "Installation complete! Start the web console with:"
printf '  %s serve --host 127.0.0.1 --port 8000\n' "${WRAPPER_PATH}"
