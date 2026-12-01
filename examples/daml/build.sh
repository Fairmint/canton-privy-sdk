#!/usr/bin/env bash
# Builds the example DAR with the SDK that daml.yaml pins, prints its path and main package id, and fails when the id
# differs from the one in ./package-id (the build is reproducible: the same source gives the same id).
# Needs dpm (Daml Package Manager): curl -sSL https://get.digitalasset.com/install/install.sh | sh -s 3.4.11
set -euo pipefail

cd "$(dirname "$0")"
export PATH="$HOME/.dpm/bin:$PATH"
command -v dpm >/dev/null || { echo "dpm is not on PATH (see examples/daml/README.md)." >&2; exit 1; }

dar=.daml/dist/canton-privy-note-0.1.0.dar
dpm build
id=$(dpm damlc inspect-dar --json "$dar" | node -e '
  let json = "";
  process.stdin.on("data", (chunk) => (json += chunk));
  process.stdin.on("end", () => console.log(JSON.parse(json).main_package_id));
')
expected=$(tr -d '[:space:]' < package-id)
echo "$(pwd)/$dar"
echo "$id"
if [[ "$id" != "$expected" ]]; then
  echo "Package id $id differs from examples/daml/package-id ($expected): update package-id with the source change." >&2
  exit 1
fi
