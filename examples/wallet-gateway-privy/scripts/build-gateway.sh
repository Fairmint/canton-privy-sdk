#!/usr/bin/env bash
# Builds DA's Wallet Gateway with the Privy driver in .gateway (git-ignored): the recorded upstream commit, the wiring
# patch, and the driver, all from integrations/wallet-gateway-privy-driver. Run it again to rebuild from scratch.
set -euo pipefail

example="$(cd "$(dirname "$0")/.." && pwd)"
integration="$example/../../integrations/wallet-gateway-privy-driver"
target="$example/.gateway"
commit="$(tr -d '[:space:]' < "$integration/UPSTREAM_COMMIT")"

for tool in git node pnpm java; do
  command -v "$tool" > /dev/null || { echo "Missing $tool. See README.md, Prerequisites." >&2; exit 1; }
done

rm -rf "$target"
git init --quiet "$target"
cd "$target"
git fetch --quiet --depth 1 https://github.com/canton-network/wallet.git "$commit"
git checkout --quiet FETCH_HEAD
wanted="$(cut -d. -f1 < .nvmrc | tr -d v)"
if [ "$(node -p 'process.versions.node.split(".")[0]')" != "$wanted" ]; then
  echo "The Wallet Gateway needs Node $wanted. This is Node $(node --version)." >&2
  exit 1
fi

git apply "$integration/wallet-gateway-wiring.patch"
cp -R "$integration/core/signing-privy" core/signing-privy
rm -rf core/signing-privy/node_modules

# The patch has no lockfile part, so pnpm resolves the driver's dependencies.
export HUSKY=0 NX_NO_CLOUD=true
pnpm install --no-frozen-lockfile
pnpm generate:all
pnpm nx run @canton-network/wallet-gateway-remote:build

node wallet-gateway/remote/dist/index.js --version
echo "Built the Wallet Gateway in $target"
