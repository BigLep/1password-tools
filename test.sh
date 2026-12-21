#!/bin/sh
# Run every test suite the way CI does. Needs uv; the opfam tests also need zsh (skipped without it).
set -eu
cd "$(dirname "$0")"
zsh -n family/opfam
for suite in authenticators browsers family guard items; do
  echo "== $suite"
  uv run --no-project --python 3.15 --with cryptography==51.0.1 python -I -m unittest discover -s "$suite/tests"
done
