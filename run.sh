#!/usr/bin/env bash
# Local launcher for Linux/macOS: API on :8080, UI on :5173.
#   ./run.sh         install anything missing, then start both
#   ./run.sh setup   install only
set -euo pipefail
cd "$(dirname "$0")"

# The checkout may sit on a drive shared with Windows, where .venv and
# node_modules hold Windows binaries. So the Python env lives outside the repo
# and this platform's native Node bindings are added beside the Windows ones.
VENV="${ORIGINTRACE_VENV:-$HOME/.venvs/origintrace-core}"
if [ ! -x "$VENV/bin/uvicorn" ]; then
  # Python 3.11: the pinned angr stack does not import on newer interpreters.
  if command -v uv >/dev/null; then
    uv venv --python 3.11 "$VENV"
    VIRTUAL_ENV="$VENV" uv pip install -r requirements.txt -r requirements-dev.txt
  else
    python3.11 -m venv "$VENV"
    "$VENV/bin/pip" install -r requirements.txt -r requirements-dev.txt
  fi
fi

cd frontend
[ -d node_modules ] || npm ci
tmp="$(mktemp -d)"
for spec in $(node -p '
  const want = `${process.platform}-${process.arch}` + (process.platform === "linux" ? "-gnu" : "");
  ["rolldown", "lightningcss"].flatMap((pkg) =>
    Object.entries(require(`./node_modules/${pkg}/package.json`).optionalDependencies)
      .filter(([name]) => name.endsWith(want)).map(([name, version]) => `${name}@${version}`)).join(" ")'); do
  dir="node_modules/${spec%@*}"
  [ -d "$dir" ] && continue
  tarball="$(npm pack "$spec" --silent --pack-destination "$tmp")"
  mkdir -p "$dir" && tar -xzf "$tmp/$tarball" -C "$dir" --strip-components=1
done
rm -rf "$tmp"

[ "${1:-}" = setup ] && exit 0

trap 'kill 0' EXIT
(cd .. && exec "$VENV/bin/uvicorn" main:app --port 8080) &
npm run dev
