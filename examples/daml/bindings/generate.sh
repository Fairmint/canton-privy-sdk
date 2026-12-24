#!/usr/bin/env bash
# Builds the Note DAR, generates its TypeScript and Java bindings into .generated/, and compiles both.
# Needs dpm (see ../README.md), Node, a JDK 17 or later and Maven.
set -euo pipefail

cd "$(dirname "$0")"
export PATH="$HOME/.dpm/bin:$PATH"
dar=../.daml/dist/canton-privy-note-0.1.0.dar

../build.sh
rm -rf .generated node_modules
dpm codegen-js "$dar" -o .generated/typescript
dpm codegen-java "$dar" -o .generated/java

npm install --package-lock=false --silent
npm run --silent typecheck

mvn --batch-mode --quiet dependency:copy-dependencies -DoutputDirectory=.generated/lib
javac -d .generated/classes -cp ".generated/lib/*" Commands.java $(find .generated/java -name "*.java")
