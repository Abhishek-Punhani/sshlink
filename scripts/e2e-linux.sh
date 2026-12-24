#!/bin/bash
# Real Linux, real network between machines: two containers on their own private
# network pair with each other, then this Mac pairs with one of them.
# Uses an image that is already here because it contains OpenSSH; no download.
set -u
cd "$(dirname "$0")/.."
IMG=${IMG:-gcr.io/k8s-minikube/kicbase:v0.0.51}
N=sshlink-e2e-$$; T=$(mktemp -d); T=$(cd "$T" && pwd -P); PM=42301; PL=42302; PC=42303
fails=0; spid=; lp=
trap 'docker rm -f $N-1 $N-2 >/dev/null 2>&1; docker network rm $N >/dev/null 2>&1; kill $spid $lp 2>/dev/null; rm -rf "$T"' EXIT
ok()  { echo "PASS  $1"; }
bad() { echo "FAIL  $1"; fails=$((fails+1)); }
CGO_ENABLED=0 GOOS=linux go build -o "$T/sshlink-linux" . && go build -o "$T/sshlink" . || exit 1
docker network create $N >/dev/null || exit 1
for i in 1 2; do
  p=(); [ $i = 1 ] && p=(-p 127.0.0.1:$PC:$PC)
  docker run -d --pull never --name $N-$i --hostname box$i --network $N ${p[@]+"${p[@]}"} --entrypoint sh $IMG \
    -c "mkdir -p /run/sshd /root/.ssh; rm -f /root/.ssh/*; ssh-keygen -A >/dev/null; exec /usr/sbin/sshd -D -e -p $PC" >/dev/null || exit 1
  docker cp -q "$T/sshlink-linux" $N-$i:/usr/bin/sshlink || exit 1
done
for i in 1 2; do for _ in $(seq 50); do docker exec $N-$i bash -c "</dev/tcp/127.0.0.1/$PC" 2>/dev/null && break; sleep 0.1; done; done
waitcode() { for _ in $(seq 100); do code=$(sed -n 's/^Code: *//p' "$1"); [ -n "$code" ] && return; sleep 0.1; done; bad "no code"; cat "$1"; }

echo yes | docker exec -i $N-2 sshlink listen --no-passphrase --ssh-port $PC > "$T/l" 2>&1 & lp=$!
waitcode "$T/l"
if docker exec -i $N-1 sshlink pair --no-passphrase --ssh-port $PC <<< "$code"$'\nyes' > "$T/p" 2>&1 && wait $lp; then ok "Linux finds and pairs with Linux across a network"; else bad "Linux to Linux"; kill $lp 2>/dev/null; cat "$T/p" "$T/l"; fi
[ "$(docker exec $N-1 sshlink connect box2 hostname 2>&1)" = box2 ] && ok "box1 logs in to box2" || bad "box1 to box2"
[ "$(docker exec $N-2 ssh box1 hostname 2>&1)" = box1 ] && ok "box2 logs in to box1 with plain ssh and the real ~/.ssh/config" || bad "box2 to box1"

if [ "$(uname)" = Darwin ]; then
  H="$T/mac home"; mkdir -p "$H/.ssh"; chmod 700 "$H" "$H/.ssh"; ssh-keygen -q -t ed25519 -N '' -f "$T/hk"
  printf 'Port %s\nListenAddress 127.0.0.1\nHostKey %s\nAuthorizedKeysFile "%s/.ssh/authorized_keys"\nUsePAM no\nPasswordAuthentication no\nPidFile none\nPermitUserRC no\nSetEnv WHICH=mac\n' $PM "$T/hk" "$H" > "$T/conf"
  /usr/sbin/sshd -D -f "$T/conf" -E "$T/sshd.log" & spid=$!
  for _ in $(seq 50); do nc -z 127.0.0.1 $PM 2>/dev/null && break; sleep 0.1; done
  echo yes | SSHLINK_HOME="$H" "$T/sshlink" listen --no-passphrase --name mac --ssh-port $PM --bind 127.0.0.1 --port $PL --interface lo0 --address host.docker.internal > "$T/l2" 2>&1 & lp=$!
  waitcode "$T/l2"
  if docker exec -i $N-1 sshlink pair --no-passphrase --ssh-port $PC --address 127.0.0.1 host.docker.internal:$PL <<< "$code"$'\nyes' > "$T/p2" 2>&1 && wait $lp; then ok "Linux pairs with macOS by typed address"; else bad "Linux to macOS"; kill $lp 2>/dev/null; cat "$T/p2" "$T/l2"; fi
  [ "$(docker exec $N-1 sshlink connect mac 'echo $WHICH' 2>&1)" = mac ] && ok "Linux logs in to macOS" || bad "Linux to macOS login"
  [ "$(SSHLINK_HOME="$H" "$T/sshlink" connect box1 hostname 2>&1)" = box1 ] && ok "macOS logs in to Linux" || bad "macOS to Linux login"
fi
echo; [ $fails = 0 ] && echo "all passed" || { echo "$fails failed"; exit 1; }
