#!/bin/bash
# Pairs two isolated home folders on this computer, with two real SSH servers on
# high ports that listen only on 127.0.0.1. Never touches the real ~/.ssh.
set -u
cd "$(dirname "$0")/.."
T=$(mktemp -d); T=$(cd "$T" && pwd -P)
A="$T/home A"; B="$T/home B"; PA=42201; PB=42202; PL=42203
IF=lo0; [ "$(uname)" = Linux ] && IF=lo
fails=0; pids=()
trap 'for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done; kill ${lp:-} 2>/dev/null; rm -rf "$T"' EXIT
ok()  { echo "PASS  $1"; }
bad() { echo "FAIL  $1"; fails=$((fails+1)); }
check() { local n="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$n"; else bad "$n"; fi; }
refuse() { local n="$1"; shift; if "$@" >/dev/null 2>&1; then bad "$n"; else ok "$n"; fi; }
fingerprint() { ls -laR ~/.ssh 2>/dev/null; cat ~/.ssh/config ~/.ssh/known_hosts ~/.ssh/authorized_keys 2>/dev/null; }
before=$(fingerprint | shasum)

go build -o "$T/sshlink" . || exit 1
a() { SSHLINK_HOME="$A" "$T/sshlink" "$@"; }
b() { SSHLINK_HOME="$B" "$T/sshlink" "$@"; }

server() { # name port home keyname
  mkdir -p "$T/srv"; [ -f "$T/srv/$4" ] || ssh-keygen -q -t ed25519 -N '' -f "$T/srv/$4"
  cat > "$T/srv/$1.conf" <<X
Port $2
ListenAddress 127.0.0.1
HostKey $T/srv/$4
AuthorizedKeysFile "$3/.ssh/authorized_keys"
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
PidFile none
PermitUserRC no
SetEnv WHICH=$1
X
  /usr/sbin/sshd -D -f "$T/srv/$1.conf" -E "$T/srv/$1.log" & pids+=($!); last=$!
  for _ in $(seq 50); do nc -z 127.0.0.1 "$2" 2>/dev/null && return; sleep 0.1; done
  bad "server $1 did not start"; cat "$T/srv/$1.log"
}

# Existing files with the user's own content, one without a last line break.
mkdir -p "$A/.ssh" "$B/.ssh"; chmod 700 "$A" "$B" "$A/.ssh" "$B/.ssh"
printf '# mine\nHost work\n  HostName 10.0.0.1\nHost *\n  ServerAliveInterval 30' > "$A/.ssh/config"
printf 'ssh-ed25519 AAAAsomeone else@work' > "$B/.ssh/authorized_keys"; chmod 600 "$B/.ssh/authorized_keys"
cp -R "$A/.ssh" "$T/A.before"; cp -R "$B/.ssh" "$T/B.before"

server A $PA "$A" keyA; server B $PB "$B" keyB; serverB=$last

listen() { # answer; sets code
  : > "$T/listen.out"
  echo "$1" | b listen --no-passphrase --name "Old Laptop" --ssh-port $PB --bind 127.0.0.1 --port $PL --interface $IF > "$T/listen.out" 2>&1 & lp=$!
  for _ in $(seq 100); do code=$(sed -n 's/^Code: *//p' "$T/listen.out"); [ -n "$code" ] && return; sleep 0.1; done
  bad "listener shows no code"; cat "$T/listen.out"
}
opts=(--no-passphrase --name "Work Mac" --ssh-port $PA --interface $IF)

listen yes
wrong=$(printf '%06d' $(( (10#${code/ /} + 1) % 1000000 )))
refuse "wrong code is refused" a pair "${opts[@]}" 127.0.0.1:$PL <<< "$wrong"$'\nyes'
wait $lp; refuse "the right code after a wrong one is refused" a pair "${opts[@]}" 127.0.0.1:$PL <<< "$code"$'\nyes'
listen no
refuse "the other side says no" a pair "${opts[@]}" 127.0.0.1:$PL <<< "$code"$'\nyes'; wait $lp
check "after three failures both homes are unchanged" bash -c "cmp '$A/.ssh/config' '$T/A.before/config' && cmp '$B/.ssh/authorized_keys' '$T/B.before/authorized_keys' && [ ! -e '$A/.ssh/authorized_keys' ]"

listen yes
if a pair "${opts[@]}" <<< "$code"$'\nyes' > "$T/pair.out" 2>&1; then ok "pairs, found through the network search"; else bad "pairs"; kill $lp; cat "$T/pair.out" "$T/listen.out"; fi
wait $lp || { bad "listener finished"; cat "$T/listen.out"; }

[ "$(a connect old-laptop -- 'echo $WHICH' 2>&1)" = B ] && ok "A logs in to B with no question" || bad "A logs in to B"
[ "$(b connect work-mac -- 'echo $WHICH' 2>&1)" = A ] && ok "B logs in to A with no question" || bad "B logs in to A"
[ "$(ssh -F "$A/.ssh/config" old-laptop 'echo $WHICH' 2>&1)" = B ] && ok "plain ssh works, without sshlink" || bad "plain ssh"
[ "$(ssh -G -F "$A/.ssh/config" work | grep -c -E '^(hostname 10.0.0.1|serveraliveinterval 30)$')" = 2 ] && ok "the user's own settings still count" || bad "own settings"

mcp() { printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}' '{"jsonrpc":"2.0","method":"notifications/initialized"}' "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"ssh_command\",\"arguments\":{\"computer\":\"$1\"}}}" | { cat; sleep 1; } | a mcp 2>/dev/null; }
mcp old-laptop | grep -q '"command"' && bad "MCP before permission" || ok "MCP gives nothing before the user allows it"
a agent allow old-laptop > /dev/null
out=$(mcp old-laptop); cmd=$(sed -n 's/.*"structuredContent":{"command":"\([^"]*\)".*/\1/p' <<< "$out")
[ -n "$cmd" ] && [ "$(eval "$cmd" "'echo \$WHICH'")" = B ] && ok "the command from the MCP works" || { bad "MCP command"; echo "$out"; }
a agent deny old-laptop > /dev/null
[ "$(ssh -F "$A/.ssh/config" old-laptop 'echo $WHICH' 2>&1)" = B ] && echo "KNOWN LIMIT  after 'agent deny', a program on A can still run ssh itself"

# A fake computer takes over B's address.
kill $serverB; for _ in $(seq 50); do nc -z 127.0.0.1 $PB 2>/dev/null || break; sleep 0.1; done
server FAKE $PB "$B" keyFake; fake=$last
out=$(a connect old-laptop -- 'echo $WHICH' 2>&1); grep -q "HOST IDENTIFICATION HAS CHANGED\|Host key verification failed" <<< "$out" && ok "a fake computer at the same address is refused" || { bad "fake computer"; echo "$out"; }
kill $fake; for _ in $(seq 50); do nc -z 127.0.0.1 $PB 2>/dev/null || break; sleep 0.1; done
server B $PB "$B" keyB

b remove work-mac > /dev/null
refuse "after 'remove' on B, A cannot log in" a connect old-laptop -- true
b remove --all <<< yes > /dev/null; a remove --all <<< yes > /dev/null
check "undo gives back both homes byte for byte" bash -c "diff -r '$A/.ssh' '$T/A.before' && diff -r '$B/.ssh' '$T/B.before'"
[ "$before" = "$(fingerprint | shasum)" ] && ok "the real ~/.ssh is unchanged" || bad "the real ~/.ssh changed"
echo; [ $fails = 0 ] && echo "all passed" || { echo "$fails failed"; exit 1; }
