#!/usr/bin/env bash
# Prints one Note command as a line of JSON, built with the bindings generate.sh made:
#   print.sh typescript|java create <owner> <text>
#   print.sh typescript|java edit <contract id> <new text>
set -euo pipefail

language=$1
shift
cd "$(dirname "$0")"
case "$language" in
  # The generated module logs that it registered its templates: the command is the last line.
  typescript) node_modules/.bin/tsx print.ts "$@" | tail -n 1 ;;
  java) java -cp ".generated/classes:.generated/lib/*" Commands "$@" ;;
  *) echo "usage: print.sh typescript|java ..." >&2; exit 2 ;;
esac
