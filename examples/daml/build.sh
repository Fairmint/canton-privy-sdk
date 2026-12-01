#!/usr/bin/env bash
# Rebuilds the example DAR with the SDK daml.yaml pins and prints its main package id.
# Needs dpm (Daml Package Manager): curl -sSL https://get.digitalasset.com/install/install.sh | sh -s 3.4.11
set -euo pipefail

cd "$(dirname "$0")"
export PATH="$HOME/.dpm/bin:$PATH"
command -v dpm >/dev/null || { echo "dpm is not on PATH (see examples/daml/README.md)." >&2; exit 1; }

dpm build
cp .daml/dist/canton-privy-note-0.1.0.dar canton-privy-note-0.1.0.dar
dpm damlc inspect-dar --json canton-privy-note-0.1.0.dar | node -e '
  let json = "";
  process.stdin.on("data", (chunk) => (json += chunk));
  process.stdin.on("end", () => console.log(JSON.parse(json).main_package_id));
'
