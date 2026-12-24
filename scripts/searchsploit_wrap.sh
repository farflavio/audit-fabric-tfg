#!/usr/bin/env bash
# Correlación pasiva con base local Exploit-DB; sin ejecución de exploits.
set -u
python3 - "${1:-}" "${2:-all}" <<'PY'
import json
import subprocess
import sys

query, category = sys.argv[1:]
if not query.strip() or category not in {"all", "webapps", "local", "remote", "dos"}:
    print(json.dumps({"status": "error", "error": "Consulta o categoría de SearchSploit inválida"}))
    sys.exit(0)
args = ["searchsploit", "--json"]
if category != "all":
    args += ["-t", category]
args.append(query)
try:
    run = subprocess.run(args, capture_output=True, text=True, timeout=25)
except subprocess.TimeoutExpired:
    print(json.dumps({"status": "timeout", "query": query, "error": "SearchSploit superó 25s"}))
    sys.exit(0)
except Exception as error:
    print(json.dumps({"status": "error", "query": query, "error": str(error)[:300]}))
    sys.exit(0)
if run.returncode:
    print(json.dumps({
        "status": "error", "query": query, "returncode": run.returncode,
        "error": (run.stderr or run.stdout or "SearchSploit no está operativo")[:500],
    }, ensure_ascii=False))
    sys.exit(0)
try:
    data = json.loads(run.stdout)
    records = data.get("RESULTS_EXPLOIT", []) or []
    shellcodes = data.get("RESULTS_SHELLCODE", []) or []
    exploits = []
    for item in records[:50]:
        if not isinstance(item, dict):
            continue
        edb_id = str(item.get("EDB-ID", ""))
        exploits.append({
            "title": item.get("Title", ""), "edb_id": edb_id,
            "type": item.get("Type", ""), "platform": item.get("Platform", ""),
            "path": item.get("Path", ""), "date": item.get("Date", ""),
            "url": f"https://www.exploit-db.com/exploits/{edb_id}" if edb_id.isdigit() else "",
        })
    print(json.dumps({
        "status": "ok", "query": query, "total": len(records),
        "exploits": exploits, "shellcodes": len(shellcodes),
        "source": "Exploit-DB instalado localmente; referencia, no validación de explotación",
    }, ensure_ascii=False))
except (json.JSONDecodeError, ValueError, TypeError) as error:
    print(json.dumps({
        "status": "error", "query": query,
        "error": f"Salida SearchSploit inválida: {error}",
        "raw_output": run.stdout[:500],
    }, ensure_ascii=False))
PY
