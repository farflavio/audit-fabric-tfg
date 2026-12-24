#!/bin/bash
# john_wrap.sh
HASH="$1"
FORMAT="${2:-auto}"   # auto | md5 | sha1 | sha256 | sha512 | ntlm | bcrypt
WORDLIST="${3:-/opt/wordlists/rockyou.txt}"

HASHFILE=$(mktemp)
echo "$HASH" > "$HASHFILE"

if [ ! -f "$WORDLIST" ]; then
    WORDLIST=/opt/wordlists/SecLists/Passwords/Common-Credentials/10-million-password-list-top-1000.txt
fi

ARGS="--wordlist=$WORDLIST"
[ "$FORMAT" != "auto" ] && ARGS="$ARGS --format=$FORMAT"

john $ARGS "$HASHFILE" 2>/dev/null
RESULT=$(john --show "$HASHFILE" 2>/dev/null)
rm -f "$HASHFILE"

python3 -c "
import json

result = '''$RESULT'''.strip()
cracked = False
password = None
for line in result.split('\n'):
    if ':' in line and 'password hash' not in line and 'No password hashes' not in line:
        parts = line.split(':')
        if len(parts) >= 2:
            cracked = True
            password = parts[1]
            break

print(json.dumps({
    'status': 'ok',
    'hash': '$HASH',
    'format': '$FORMAT',
    'wordlist': '$WORDLIST',
    'cracked': cracked,
    'password': password,
    'raw': result[:500]
}))
"
