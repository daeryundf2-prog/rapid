#!/usr/bin/env sh
set -eu

HOST_NAME="${RAPIDTRIAGE_HOST:-127.0.0.1}"
PORT="${RAPIDTRIAGE_PORT:-8765}"
DOCTOR_ONLY=0
NO_BROWSER=0
REINSTALL=0
NATIVE_WHEEL=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --host)
      HOST_NAME="$2"
      shift 2
      ;;
    --port)
      PORT="$2"
      shift 2
      ;;
    --doctor-only)
      DOCTOR_ONLY=1
      shift
      ;;
    --no-browser)
      NO_BROWSER=1
      shift
      ;;
    --reinstall)
      REINSTALL=1
      shift
      ;;
    --native-wheel)
      NATIVE_WHEEL="$2"
      shift 2
      ;;
    *)
      echo "Unknown option: $1" >&2
      echo "Usage: scripts/start-rapidtriage.sh [--host 127.0.0.1] [--port 8765] [--doctor-only] [--no-browser] [--reinstall] [--native-wheel rapidtriage-*.whl]" >&2
      exit 2
      ;;
  esac
done

# Relative to where the script was started, not the repo root it moves to.
case "$NATIVE_WHEEL" in
  "" | /*) ;;
  *) NATIVE_WHEEL="$PWD/$NATIVE_WHEEL" ;;
esac

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
VENV_PYTHON="$REPO_ROOT/.venv/bin/python"
WEB_URL="http://$HOST_NAME:$PORT"

step() {
  printf '\n==> %s\n' "$1"
}

# The web extra's Pillow 13 needs Python 3.11: take the first interpreter that is new enough.
python_ok() {
  "$1" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1
}

system_python() {
  # python3 first, then every python3.N newest first (3.20 … 3.11), so a 3.9 `python3` beside an
  # installed 3.14 still finds 3.14.
  for candidate in python3 $(seq -f 'python3.%g' 20 -1 11) python; do
    if command -v "$candidate" >/dev/null 2>&1 && python_ok "$candidate"; then
      "$candidate" "$@"
      return $?
    fi
  done
  echo "Python 3.11+ was not found (the web console's Pillow 13 needs 3.11). Install Python 3.11 or newer, then rerun this script." >&2
  exit 1
}

cd "$REPO_ROOT"

if [ "$REINSTALL" -eq 1 ] && [ -x "$VENV_PYTHON" ]; then
  step "Removing existing virtual environment"
  rm -rf "$REPO_ROOT/.venv"
fi

if [ ! -x "$VENV_PYTHON" ]; then
  step "Creating Python virtual environment"
  system_python -m venv .venv
fi
if ! python_ok "$VENV_PYTHON"; then
  echo "The existing .venv uses Python older than 3.11 (the web console's Pillow 13 needs 3.11). Rerun with --reinstall." >&2
  exit 1
fi

# pip (and the internet) only when this checkout or one of its dependencies is not installed yet.
step "Checking the installed rapidtriage"
if ! "$VENV_PYTHON" scripts/project_requirements.py web; then
  step "Installing rapidtriage web dependencies"
  "$VENV_PYTHON" -m pip install -U pip
  "$VENV_PYTHON" -m pip install -e '.[web]'
fi

# Rust engines: built when cargo is installed (also over a loading build, which may be stale), else
# copied from --native-wheel when one does not load.
# Without them every parser still runs on its Python engine (same rows, slower) and doctor
# says so; the setup never blocks the install.
step "Installing Rust acceleration engines"
if [ -n "$NATIVE_WHEEL" ]; then
  set -- --wheel "$NATIVE_WHEEL"
else
  set --
fi
"$VENV_PYTHON" scripts/install-native-engines.py "$@" || echo "Rust engine setup failed; continuing with the Python engines." >&2

step "Running rapidtriage doctor"
# WHY: handle_doctor exits nonzero only with --strict; without it an error-level check still started the server.
"$VENV_PYTHON" -m rapidtriage doctor --strict --host "$HOST_NAME" --port "$PORT" || {
  echo "Doctor reported a fatal error. Fix the issue above, then rerun this script." >&2
  exit 1
}

if [ "$DOCTOR_ONLY" -eq 1 ]; then
  exit 0
fi

# The server opens the browser itself with a one-time token URL
# (http://host:port/#token=...). Opening $WEB_URL here would race the
# token handoff and land the analyst on a token wall.
if [ "$NO_BROWSER" -eq 1 ]; then
  export RAPIDTRIAGE_NO_BROWSER=1
fi

step "Starting rapidtriage web UI"
echo "The browser opens automatically with the API token. Press Ctrl+C in this terminal to stop the server."
"$VENV_PYTHON" -m rapidtriage web --host "$HOST_NAME" --port "$PORT"
