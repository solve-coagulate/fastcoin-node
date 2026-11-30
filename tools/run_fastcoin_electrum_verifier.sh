#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ELECTRUM="$ROOT/upstream/electrum"
ELECTRUM_COMMIT=39cab571526b8304864c18e0e7d7fe034054a0ab
PYTHON="$ROOT/build/dependencies/electrum-venv/bin/python"
if [ ! -d "$ELECTRUM/.git" ]; then
    echo "Electrum source checkout missing: $ELECTRUM" >&2
    exit 1
fi
if [ "$(git -C "$ELECTRUM" rev-parse HEAD)" != "$ELECTRUM_COMMIT" ]; then
    echo "Electrum revision mismatch; expected $ELECTRUM_COMMIT (4.8.2)" >&2
    exit 1
fi
if [ ! -x "$PYTHON" ]; then
    echo "Electrum venv missing: $PYTHON" >&2
    echo "Create it using the pinned setup in docs/upstreams.md before running this service." >&2
    exit 1
fi
exec "$PYTHON" "$ROOT/tools/fastcoin_electrum_verifier.py" "$@"
