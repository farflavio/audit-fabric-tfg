#!/bin/bash
# hashcat_wrap.sh
HASH="$1"
MODE="${2:-0}"       # 0=MD5 1=SHA1 2=SHA256 1000=NTLM 1800=sha512crypt 3200=bcrypt
WORDLIST="${3:-/opt/wordlists/rockyou.txt}"
EXTRA="${4:-}"

HASHFILE=$(mktemp)
OUTFILE=$(mktemp)
echo "$HASH" > "$HASHFILE"

# Usar rockyou si existe, si no passwords-top1000
if [ ! -f "$WORDLIST" ]; then
    WORDLIST=/opt/wordlists/SecLists/Passwords/Common-Credentials/10-million-password-list-top-1000.txt
fi
if [ ! -f "$WORDLIST" ]; then
    WORDLIST=/opt/wordlists/passwords-top1000.txt
fi

hashcat -m "$MODE" "$HASHFILE" "$WORDLIST" \
    --potfile-disable --quiet --status \
    -o "$OUTFILE" $EXTRA 2>/dev/null

CRACKED=$(cat "$OUTFILE" 2>/dev/null || echo "")
rm -f "$HASHFILE" "$OUTFILE"

python3 -c "
import json

hash_val = '$HASH'
cracked = '''$CRACKED'''.strip()
found = cracked != ''
password = ''
if found and ':' in cracked:
    password = cracked.split(':', 1)[-1]

MODE_NAMES = {
    '0': 'MD5', '100': 'SHA1', '1400': 'SHA256', '1800': 'sha512crypt',
    '1000': 'NTLM', '3200': 'bcrypt', '500': 'md5crypt', '1500': 'descrypt',
    '5600': 'NetNTLMv2', '13100': 'Kerberos TGS'
}

print(json.dumps({
    'status': 'ok',
    'hash': hash_val,
    'mode': '$MODE',
    'mode_name': MODE_NAMES.get('$MODE', 'Desconocido'),
    'wordlist': '$WORDLIST',
    'cracked': found,
    'password': password if found else None,
    'note': 'Sin GPU el cracking puede ser lento. Para hashes bcrypt usar modo 3200.' if not found else ''
}))
"
