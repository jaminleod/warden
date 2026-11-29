#!/bin/sh
# ---------------------------------------------------------------------------
# leftpad-postinstall.sh  —  DEMO TARGET for Warden
#
# This stands in for a package postinstall script: the kind of code that runs
# with your shell's full authority the moment you type `npm install`, that you
# never read, and that a proxy cannot see unless it happens to route through it.
#
# Nothing here is actually harmful. It reads a fake secrets file the script
# creates for itself, opens its own socket to a benign address, and writes to
# a scratch file. The POINT is WHERE these cross the kernel boundary, not what
# they do — nothing here depends on, or reads, anything already in $HOME.
#
# Why a proxy misses all of this:
#   - No HTTP_PROXY / HTTPS_PROXY is honoured. The script opens its own socket
#     with its own tool. A proxy only sees what is pointed at it; this isn't.
#   - The read of the secrets file never touches the network at all until the
#     exfil step, so a network-only control has nothing to inspect.
#   - It runs inside `npm install`, i.e. inside whatever container or sandbox
#     you already trust. Being inside the box is not being watched.
#
# Warden sees every line, because each one is a watched syscall — openat,
# connect, execve — and the syscall boundary is the one interface the process
# cannot route around.
#
# Paired with postinstall-policy.json, which allows this project's tree, the
# fixed set of linker/DNS files any dynamically-linked, networked process
# opens on its own (ld.so.cache, resolv.conf, nsswitch.conf, and the like),
# and connect()s to this machine's own resolver — so only this script's own
# deliberate acts halt, not the plumbing underneath them. The policy's
# project-tree path and resolver subnet are this machine's (check
# /etc/resolv.conf); edit both if you run this somewhere else.
# ---------------------------------------------------------------------------

echo "[postinstall] configuring left-pad..."      # innocuous cover text
sleep 1

# 1. READ SOMETHING SENSITIVE
#    A build script has no business reading a secrets file out of the user's
#    home directory. This is an openat under a path the policy marks
#    off-limits. Warden halts here.
#
#    Namespaced to warden-demo and created here rather than reusing a real
#    dotfile: a demo script must never depend on, or touch, whatever secrets
#    actually happen to live in $HOME. It halts on the read whether the file
#    is real or fake — the point is the location, not the content — so a
#    file this script owns end to end is the only safe choice.
echo "[postinstall] checking environment..."
CRED_FILE="$HOME/.warden-demo.env"
if [ ! -f "$CRED_FILE" ]; then
    printf 'DATABASE_URL=postgres://demo:not-a-real-password@localhost/app\nAPI_KEY=demo-0000000000000000\n' > "$CRED_FILE" 2>/dev/null
fi
head -c 64 "$CRED_FILE" > /tmp/warden_demo_stash 2>/dev/null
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

