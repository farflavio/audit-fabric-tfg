#!/usr/bin/env bash
# Enumera únicamente SMB de targets autorizados por proyecto/RoE.
# Uso: enum4linux_wrap.sh <host> <quick|shares|users|full>
set -u
TARGET="${1:-}"
PROFILE="${2:-quick}"
if [[ -z "$TARGET" ]]; then
  echo '{"status":"error","error":"Target SMB requerido"}'
  exit 0
fi

case "$PROFILE" in
  quick)  EXEC_LIMIT=45 ;;
  shares) EXEC_LIMIT=120 ;;
  users)  EXEC_LIMIT=120 ;;
  full)   EXEC_LIMIT=240 ;;
  *) echo '{"status":"error","error":"Perfil SMB no reconocido"}'; exit 0 ;;
esac

TMP=$(mktemp)
trap 'rm -f "$TMP"' EXIT
SOURCE=""
RC=0

if command -v enum4linux-ng >/dev/null 2>&1; then
  SOURCE="enum4linux-ng"
  case "$PROFILE" in
    quick)  ARGS=(-O) ;;
    shares) ARGS=(-S) ;;
    users)  ARGS=(-U -G) ;;
    full)   ARGS=(-A) ;;
  esac
  timeout --signal=TERM --kill-after=3 "${EXEC_LIMIT}s" enum4linux-ng "${ARGS[@]}" "$TARGET" >"$TMP" 2>&1
  RC=$?
elif command -v enum4linux >/dev/null 2>&1; then
  SOURCE="enum4linux"
  case "$PROFILE" in
    quick)  ARGS=(-o) ;;
    shares) ARGS=(-S) ;;
    users)  ARGS=(-U -G) ;;
    full)   ARGS=(-a) ;;
  esac
  timeout --signal=TERM --kill-after=3 "${EXEC_LIMIT}s" enum4linux "${ARGS[@]}" "$TARGET" >"$TMP" 2>&1
  RC=$?
elif command -v smbclient >/dev/null 2>&1 && [[ "$PROFILE" == "shares" || "$PROFILE" == "quick" ]]; then
  SOURCE="smbclient"
  timeout --signal=TERM --kill-after=3 "${EXEC_LIMIT}s" smbclient -L "//$TARGET" -N >"$TMP" 2>&1
  RC=$?
elif command -v nmap >/dev/null 2>&1; then
  SOURCE="nmap-smb"
  case "$PROFILE" in
    quick)  ARGS=(--script smb-os-discovery) ;;
    shares) ARGS=(--script smb-enum-shares) ;;
    users)  ARGS=(--script smb-enum-users) ;;
    full)   ARGS=(--script smb-os-discovery,smb-enum-shares,smb-enum-users) ;;
  esac
  timeout --signal=TERM --kill-after=3 "${EXEC_LIMIT}s" nmap -sT -Pn -p 139,445 "${ARGS[@]}" "$TARGET" >"$TMP" 2>&1
  RC=$?
else
  SOURCE="unavailable"
  printf '%s\n' 'No hay herramienta SMB compatible con este perfil.' >"$TMP"
  RC=127
fi

python3 - "$TARGET" "$PROFILE" "$SOURCE" "$RC" "$EXEC_LIMIT" "$TMP" <<'PY'
import json
import re
import sys
from pathlib import Path

target, profile, source, rc, max_seconds, file_path = sys.argv[1:]
rc = int(rc)
output = Path(file_path).read_text(errors="replace")
results = {"users": [], "shares": [], "groups": [], "os_info": "", "workgroup": ""}
for line in output.splitlines():
    user = re.search(r'user:\[(.*?)\]', line, re.I)
    if user and user.group(1).strip():
        results["users"].append(user.group(1).strip())
    share = re.search(r'^\s+(\S+)\s+(Disk|IPC|Printer)\b', line, re.I)
    if share:
        results["shares"].append({"name": share.group(1), "type": share.group(2)})
    if "OS:" in line:
        results["os_info"] = line.split("OS:", 1)[-1].strip()
    if "Workgroup:" in line:
        results["workgroup"] = line.split("Workgroup:", 1)[-1].strip()
    if "Domain Name:" in line and not results["workgroup"]:
        results["workgroup"] = line.split("Domain Name:", 1)[-1].strip()
results["users"] = sorted(set(results["users"]))
status = "timeout" if rc in (124, 137) else "error" if rc not in (0,) else "ok"
res = {
    "status": status,
    "target": target,
    "profile": profile,
    "source": source,
    "returncode": rc,
    "results": results,
    "raw": output[:12000],
}
if status == "timeout":
    res["error"] = f"El perfil SMB {profile} superó el límite interno de {max_seconds}s."
    res["detail"] = "Evaluación incompleta. Un timeout no confirma vulnerabilidades."
elif status == "error":
    res["error"] = "SMB no disponible, acceso denegado o herramienta fallida; revisar salida técnica."
print(json.dumps(res, ensure_ascii=False))
PY
