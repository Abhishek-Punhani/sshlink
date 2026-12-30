#!/bin/bash
# Servers added by command, port forwarding, files and clipboard, against real
# SSH servers on high ports of 127.0.0.1. Never touches the real ~/.ssh, the
# real clipboard or a real Google account.
set -u
cd "$(dirname "$0")/.."
T=$(mktemp -d); T=$(cd "$T" && pwd -P)
H="$T/home here"; P1=42311; P2=42312; P3=42313; W=42320
fails=0; pids=()
trap 'for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done; rm -rf "$T"' EXIT
ok()  { echo "PASS  $1"; }
bad() { echo "FAIL  $1"; fails=$((fails+1)); [ -s "$T/out" ] && tail -5 "$T/out" | sed 's/^/      /'; }
check() { local n="$1"; shift; if "$@" >"$T/out" 2>&1; then ok "$n"; else bad "$n"; fi; }
refuse() { local n="$1"; shift; if "$@" >"$T/out" 2>&1; then bad "$n"; else ok "$n"; fi; }
unset SSH_AUTH_SOCK # the real keys stay out of this, and macOS starts no agent in ~/.ssh
fingerprint() { find ~/.ssh -exec ls -ld {} + 2>/dev/null; cat ~/.ssh/config ~/.ssh/known_hosts ~/.ssh/authorized_keys 2>/dev/null; }
fingerprint > "$T/before"
mkdir -p "$T/bin" "$T/there/Downloads" "$T/bare" "$H/.ssh" "$T/keys"; chmod 700 "$H" "$H/.ssh"
if [ -n "${SSHLINK_BIN:-}" ]; then cp "$SSHLINK_BIN" "$T/bin/sshlink"; else go build -o "$T/bin/sshlink" . || exit 1; fi
export SSHLINK_HOME="$H" SSHLINK_PASTEBOARD="sshlink-e2e-here-$$" NO_COLOR=1
s() { "$T/bin/sshlink" "$@"; }
K="$T/keys/my key.pem"; ssh-keygen -q -t ed25519 -N '' -f "$K"; cp "$K.pub" "$T/keys/ak"; chmod 600 "$T/keys/ak"
ME=$(id -un)
SSHD=$(command -v sshd || echo /usr/sbin/sshd)
server() { # name port home path [more lines]
  [ -f "$T/keys/$1" ] || ssh-keygen -q -t ed25519 -N '' -f "$T/keys/$1"
  cat > "$T/$1.conf" <<X
Port $2
ListenAddress 127.0.0.1
HostKey $T/keys/$1
AuthorizedKeysFile "$T/keys/ak"
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
PidFile none
PermitUserRC no
Subsystem sftp internal-sftp
SetEnv "HOME=$3" "PATH=$4" "SSHLINK_PASTEBOARD=sshlink-e2e-there-$$" WHICH=$1
X
  "$SSHD" -D -f "$T/$1.conf" -E "$T/$1.log" & last=$!; pids+=($last)
  for _ in $(seq 50); do nc -z 127.0.0.1 "$2" 2>/dev/null && return; sleep 0.1; done
  bad "server $1 did not start"; cat "$T/$1.log"
}
base=/usr/bin:/bin:/usr/sbin:/sbin
server full $P1 "$T/there" "$T/bin:$base"; full=$last
server bare $P2 "$T/bare" "$base"

add() { echo "$1" | s add --as "$2" "$3"; }
refuse "saying no adds nothing"      add no  full "ssh -i '$K' -p $P1 $ME@127.0.0.1"
check  "a server is added"           add yes full "ssh -i '$K' -p $P1 $ME@127.0.0.1"
check  "a second one is added"       add yes bare "ssh -i '$K' -p $P2 $ME@127.0.0.1"
refuse "a program inside the command is refused" add yes x "ssh -o ProxyCommand='touch $T/pwned' $ME@127.0.0.1"
refuse "a command after the server is refused"   add yes x "ssh $ME@127.0.0.1 id"
refuse "a dead address is refused"               add yes x "ssh -p 1 $ME@127.0.0.1"
[ -e "$T/pwned" ] && bad "ProxyCommand ran" || ok "nothing from a pasted command ran"
[ "$(s connect full 'echo $WHICH')" = full ] && ok "connect logs in" || bad "connect logs in"
[ "$(ssh -F "$H/.ssh/config" bare 'echo $WHICH')" = bare ] && ok "plain ssh knows the name too" || bad "plain ssh"
grep -q "PRIVATE" -r "$H/.ssh" && bad "a key was copied" || ok "the key was not copied"

mcp() { printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}' '{"jsonrpc":"2.0","method":"notifications/initialized"}' "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"ssh_command\",\"arguments\":{\"computer\":\"$1\"}}}" | { cat; sleep 1; } | s mcp | grep '"id":2'; }
mcp full | grep -q 'isError":true' && ok "a new server is hidden from AI apps" || bad "a new server is hidden from AI apps"
s agent allow full >/dev/null; mcp full | grep -q '"command":"ssh' && ok "and visible once allowed" || bad "visible once allowed"

# ---- ports
mkdir "$T/www"; echo "secret page" > "$T/www/index.html"
python3 -m http.server $W --bind 127.0.0.1 --directory "$T/www" >/dev/null 2>&1 & pids+=($!)
page() { for _ in $(seq 40); do curl -fs --max-time 2 "http://127.0.0.1:$1/" 2>/dev/null | grep -q "secret page" && return 0; sleep 0.15; done; return 1; }
page $W || bad "test web page"
"$T/bin/sshlink" forward full 42330:$W > "$T/f1" 2>&1 & f1=$!; pids+=($f1)
check "a port of the server opens here" page 42330
if command -v lsof >/dev/null; then lsof -nP -iTCP:42330 -sTCP:LISTEN | tail -n +2 | grep -qv '127.0.0.1:' && bad "the port is open to the network" || ok "the port listens on this computer only"; fi
refuse "a used port is explained" s forward full 42330:$W
grep -q "already used" "$T/out" && ok "with a reason" || bad "with a reason"
kill $full; sleep 0.4; pkill -f "sshd.*$T/full.conf" 2>/dev/null; for p in $(pgrep -P $f1); do kill $p; done; sleep 0.6
grep -q "^lost" "$T/f1" && ok "a lost connection is noticed" || bad "a lost connection is noticed"
server full $P1 "$T/there" "$T/bin:$base"
check "and comes back by itself" page 42330
kill -TERM $f1; wait $f1 2>/dev/null; sleep 0.3
nc -z 127.0.0.1 42330 2>/dev/null && bad "the port stays open after the end" || ok "the port closes at the end"
"$T/bin/sshlink" forward full 42334:$W > "$T/f5" 2>&1 & f5=$!
page 42334 || bad "test port"; { kill -9 $f5; wait $f5; } 2>/dev/null; sleep 1
nc -z 127.0.0.1 42334 2>/dev/null && bad "the port closes even after kill -9" || ok "the port closes even after kill -9"
"$T/bin/sshlink" forward full 42331:$W --reverse --save > "$T/f2" 2>&1 & f2=$!; pids+=($f2)
check "a port of this computer opens there" page 42331
kill -TERM $f2; wait $f2 2>/dev/null
grep -q '"port": 42331' "$H/.ssh/sshlink/state.json" && ok "saved ports are remembered" || bad "saved ports"
"$T/bin/sshlink" forward full --forget 42331:$W --reverse >/dev/null; grep -q '"port": 42331' "$H/.ssh/sshlink/state.json" && bad "forget" || ok "and forgotten"

# ---- files
mkdir -p "$T/src/it's a \$(touch $T/pwned2) dir/deep"; D="$T/src/it's a \$(touch $T/pwned2) dir"; echo hi > "$D/deep/a b.txt"; head -c 5000000 /dev/urandom > "$D/big"; ln -s big "$D/link"
for i in $(seq 200); do echo "$i" > "$D/$i.txt"; done
for n in full bare; do
  to="$T/$n out \"q\""
  check "$n: a folder is sent" s send $n "$D" --to "$to"
  diff -r "$D" "$to/$(basename "$D")" >/dev/null && ok "$n: and is the same there" || bad "$n: and is the same there"
  mkdir -p "$T/back $n"
  check "$n: a folder is fetched" s get $n "$to/$(basename "$D")" --to "$T/back $n"
  diff -r "$D" "$T/back $n/$(basename "$D")" >/dev/null && ok "$n: and is the same here" || bad "$n: and is the same here"
  refuse "$n: a missing file is an error" s get $n /no/such/file --to "$T"
done
[ -e "$T/pwned2" ] && bad "a file name ran as a command" || ok "no file name ran as a command"
s send full "$D" --to "$T/full out \"q\"" | grep -q "203 files already there" && ok "nothing is sent twice" || bad "nothing is sent twice"
echo x > "$T/dl.txt"; s send full "$T/dl.txt" >/dev/null; [ -f "$T/there/Downloads/dl.txt" ] && ok "files land in Downloads" || bad "files land in Downloads"

# ---- clipboard, on a private pasteboard (macOS)
if [ "$(uname)" = Darwin ]; then
  board() { SSHLINK_PASTEBOARD="$1" osascript -l JavaScript -e "ObjC.import('AppKit');const b=\$.NSPasteboard.pasteboardWithName('$1');$2" 2>&1; }
  board "$SSHLINK_PASTEBOARD" "b.clearContents;b.setStringForType('grüße 日本','public.utf8-plain-text')" >/dev/null
  check "the clipboard is sent" s clip send full
  grep -q "grüße" "$T/out" && bad "the text is printed" || ok "its text is not printed"
  [ "$(board "sshlink-e2e-there-$$" "b.stringForType('public.utf8-plain-text').js")" = "grüße 日本" ] && ok "and arrives" || bad "and arrives"
  board "sshlink-e2e-there-$$" "b.clearContents;b.setStringForType('from there','public.utf8-plain-text')" >/dev/null
  check "the other clipboard is fetched" s clip get full
  [ "$(board "$SSHLINK_PASTEBOARD" "b.stringForType('public.utf8-plain-text').js")" = "from there" ] && ok "and is here" || bad "and is here"
  board "$SSHLINK_PASTEBOARD" "b.clearContents;b.setStringForType('1','org.nspasteboard.ConcealedType');b.setStringForType('hunter2','public.utf8-plain-text')" >/dev/null
  refuse "a password from a password manager stays here" s clip send full
fi

# ---- Google Cloud, with a stand-in for gcloud that writes down what it is told
cat > "$T/bin/gcloud" <<X
#!/bin/bash
printf '%s\n' "\$*" >> "$T/gcloud.log"
case "\$1 \$2" in
"auth list") cat "$T/account" 2>/dev/null; exit 0;;
"config get-value") exit 0;;
esac
cmd=; opts=()
while [ \$# -gt 0 ]; do case "\$1" in --command=*) cmd="\${1#--command=}";; --) shift; opts=("\$@"); break;; esac; shift; done
exec ssh -F none -i "$K" -p $P1 -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "\${opts[@]}" $ME@127.0.0.1 \$cmd
X
sed -i.bak 's/ \$cmd$/ ${cmd:+"$cmd"}/' "$T/bin/gcloud"; chmod +x "$T/bin/gcloud"; export PATH="$T/bin:$PATH"
G="gcloud compute ssh web-1 --zone us-central1-a --project my-proj-1 --tunnel-through-iap"
refuse "signed out of Google is explained" add yes goog "$G"; grep -q "gcloud auth login" "$T/out" && ok "with the command to sign in" || bad "with the command"
echo someone > "$T/account"
refuse "a Google server without zone is refused" add yes goog "gcloud compute ssh web-1"
check "a Google server is added" add yes goog "$G"
[ "$(s connect goog 'echo $WHICH')" = full ] && ok "connect goes through gcloud" || bad "connect goes through gcloud"
grep -q "strict-host-key-checking=ask" "$T/gcloud.log" && ok "gcloud must ask about new machines" || bad "gcloud must ask"
"$T/bin/sshlink" forward goog 42332:$W > "$T/f3" 2>&1 & f3=$!; pids+=($f3)
check "ports work through gcloud" page 42332
kill -TERM $f3; wait $f3 2>/dev/null; sleep 0.3
nc -z 127.0.0.1 42332 2>/dev/null && bad "gcloud's ssh is left running" || ok "nothing is left running"
check "files work through gcloud" s send goog "$T/dl.txt" --to "$T/goog"
grep -qiE "token|password" "$T/gcloud.log" "$H/.ssh/sshlink/state.json" && bad "asked for a token" || ok "no token is asked for or saved"

# ---- another computer takes over the address
kill $last 2>/dev/null; for p in "${pids[@]}"; do [ "$p" = "$last" ] && kill "$p" 2>/dev/null; done; sleep 0.3
rm -f "$T/keys/full" "$T/keys/full.pub"; server full $P1 "$T/there" "$T/bin:$base"
refuse "a fake server gets no login" s connect full true
refuse "and no files" s send full "$T/dl.txt" --to "$T/fake"
"$T/bin/sshlink" forward full 42333:$W > "$T/f4" 2>&1; grep -q "its key changed" "$T/f4" && ok "and the reason is clear" || { bad "and the reason is clear"; cat "$T/f4"; }

check "everything is removed" bash -c "echo yes | '$T/bin/sshlink' remove --all"
[ -z "$(ls -A "$H/.ssh")" ] && ok "nothing is left behind" || { bad "nothing is left behind"; ls -la "$H/.ssh"; }
fingerprint > "$T/after"; check "the real ~/.ssh is unchanged" diff "$T/before" "$T/after"
echo; [ $fails = 0 ] && echo "all passed" || echo "$fails failed"; exit $fails
