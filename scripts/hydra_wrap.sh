#!/bin/bash
# hydra_wrap.sh
set -eu

TARGET="$1"
SERVICE="$2"
USERS="$3"
PASSWORDS="$4"
PORT="$5"

# Crear archivos temporales
UFILE=$(mktemp)
PFILE=$(mktemp)
OFILE=$(mktemp)

echo "$USERS" | tr ',' '\n' > "$UFILE"
echo "$PASSWORDS" | tr ',' '\n' > "$PFILE"

CMD=(hydra -L "$UFILE" -P "$PFILE" -t 4 -f -q)
[ -n "$PORT" ] && CMD+=(-s "$PORT")
CMD+=("$TARGET" "$SERVICE")

"${CMD[@]}" >"$OFILE" 2>&1 || true

python3 - "$TARGET" "$SERVICE" "$OFILE" <<'PY'
import json, re
import sys
from pathlib import Path

target = sys.argv[1]
service = sys.argv[2]
output = Path(sys.argv[3]).read_text(errors='replace')
found = []
for line in output.split('\n'):
    m = re.search(r'login:\s*(\S+)\s+password:\s*(\S+)', line)
    if m:
        found.append({'username': m.group(1), 'password': m.group(2)})

print(json.dumps({
    'status': 'ok',
    'target': target,
    'service': service,
    'credentials_found': found,
    'total_found': len(found),
    'raw': output[:2000]
}))
PY
rm -f "$UFILE" "$PFILE" "$OFILE"
