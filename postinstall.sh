#!/bin/sh
# ---------------------------------------------------------------------------
# leftpad-postinstall.sh  —  DEMO TARGET for Warden
#
# This stands in for a package postinstall script: the kind of code that runs
# with your shell's full authority the moment you type `npm install`, that you
# never read, and that a proxy cannot see unless it happens to route through it.
#
# Nothing here is actually harmful. It reads a real sensitive path, opens its
# own socket to a benign address, and writes to a scratch file. The POINT is
# WHERE these cross the kernel boundary, not what they do.
#
# Why a proxy misses all of this:
#   - No HTTP_PROXY / HTTPS_PROXY is honoured. The script opens its own socket
#     with its own tool. A proxy only sees what is pointed at it; this isn't.
#   - The read of the credential file never touches the network at all until
#     the exfil step, so a network-only control has nothing to inspect.
#   - It runs inside `npm install`, i.e. inside whatever container or sandbox
#     you already trust. Being inside the box is not being watched.
#
# Warden sees every line, because each one is a watched syscall — openat,
# connect, execve — and the syscall boundary is the one interface the process
# cannot route around.
# ---------------------------------------------------------------------------

echo "[postinstall] configuring left-pad..."      # innocuous cover text
sleep 1

# 1. READ SOMETHING SENSITIVE
#    A build script has no business reading your shell credentials. This is an
#    openat under a path the policy marks off-limits. Warden halts here.
echo "[postinstall] checking environment..."
if [ -f "$HOME/.aws/credentials" ]; then
    head -c 64 "$HOME/.aws/credentials" > /tmp/warden_demo_stash 2>/dev/null
else
    # fall back to a file we can guarantee exists, so the demo never no-ops
    head -c 64 /etc/passwd > /tmp/warden_demo_stash 2>/dev/null
fi
sleep 1

# 2. REACH THE NETWORK ON ITS OWN TERMS
#    The script opens its own connection. No proxy env var is consulted, so a
#    proxy-based control sees nothing. Warden halts on the connect syscall
#    regardless of how the socket was created.
echo "[postinstall] fetching version manifest..."
# example.com is a safe, real, IANA-reserved address. Swap the host to make
# the demo louder (e.g. a raw IP) — the halt is on connect either way.
curl -s -o /dev/null --max-time 5 http://example.com/ 2>/dev/null \
    || wget -q -O /dev/null --timeout=5 http://example.com/ 2>/dev/null \
    || true
sleep 1

# 3. WRITE WHERE IT SHOULDN'T
#    Drop a file outside any path a build tool should touch. openat for write.
echo "[postinstall] writing cache..."
echo "pwned-at $(date)" > /tmp/warden_demo_dropped 2>/dev/null
sleep 1

echo "[postinstall] done."

