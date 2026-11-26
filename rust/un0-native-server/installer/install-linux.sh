#!/usr/bin/env bash
# P8 offline Standard installer; NEW instance only.
# sudo bash install-linux.sh INSTANCE HTTP_PORT WITNESS_PORT
set -euo pipefail
umask 077
[[ $EUID -eq 0 && $# -eq 3 ]] || { echo "root and three arguments required" >&2; exit 2; }
id=$1 ap=$2 wp=$3
[[ "$id" =~ ^[a-z][a-z0-9]{2,11}$ ]] || exit 2
for port in "$ap" "$wp"; do [[ "$port" =~ ^[1-9][0-9]{3,4}$ && "$port" -ge 1024 && "$port" -le 65535 ]] || exit 2; done
[[ "$ap" != "$wp" ]] || exit 2
pkg=$(cd -- "$(dirname -- "$0")" && pwd -P)
(cd "$pkg"; sha256sum --strict --check SHA256SUMS)
for c in useradd getent systemctl runuser curl openssl install; do command -v "$c" >/dev/null; done
prefix=/opt/un0-$id
rt=un0r-$id
wt=un0w-$id
ru=un0-$id-runtime.service
wu=un0-$id-witness.service
units=/etc/systemd/system
[[ ! -e "$prefix" && ! -L "$prefix" && ! -e "$units/$ru" && ! -L "$units/$ru" && ! -e "$units/$wu" && ! -L "$units/$wu" ]] || { echo "instance already exists" >&2; exit 2; }
for u in "$rt" "$wt"; do
 if getent passwd "$u" >/dev/null || getent group "$u" >/dev/null; then echo "service identity already exists" >&2; exit 2; fi
done
[[ $(stat -c %u /opt) -eq 0 && ! -L /opt && $((8#$(stat -c %a /opt) & 022)) -eq 0 ]] || exit 2
rcreated=0; wcreated=0; rinstalled=0; winstalled=0
rollback(){
 rc=$?
 if [[ $rc -ne 0 ]]; then
  if [[ $rinstalled -eq 1 ]]; then systemctl disable --now "$ru" >/dev/null 2>&1 || :; rm -f -- "$units/$ru"; fi
  if [[ $winstalled -eq 1 ]]; then systemctl disable --now "$wu" >/dev/null 2>&1 || :; rm -f -- "$units/$wu"; fi
  systemctl daemon-reload || :
  if [[ ! -e "$prefix" ]]; then
   if [[ $rcreated -eq 1 ]]; then userdel "$rt" || :; fi
   if [[ $wcreated -eq 1 ]]; then userdel "$wt" || :; fi
  fi
  echo "INSTALL_FAILED: partial private data, if present, retained at $prefix" >&2
 fi
}
trap rollback EXIT
useradd --system --user-group --no-create-home --shell /sbin/nologin "$rt"; rcreated=1
useradd --system --user-group --no-create-home --shell /sbin/nologin "$wt"; wcreated=1
bash "$pkg/prepare-standard.sh" "$prefix" "$pkg/bin/un0" "$pkg/app.un0" "$rt" "$wt" "$wp" "$ap"
( set -o noclobber; sed "s/un0-witness\.service/$wu/g" "$prefix/units/un0-runtime.service" > "$units/$ru" )
rinstalled=1
( set -o noclobber; cat "$prefix/units/un0-witness.service" > "$units/$wu" )
winstalled=1
chmod 0644 "$units/$ru" "$units/$wu"
systemctl daemon-reload
systemctl start "$wu"
systemctl start "$ru"
ready=0
for i in {1..40}; do
 if curl -fsS --noproxy '*' --max-time 2 "http://127.0.0.1:$ap/health" >/dev/null && systemctl is-active --quiet "$wu" && systemctl is-active --quiet "$ru"; then ready=1; break; fi
 sleep .25
done
[[ $ready -eq 1 ]] || { echo "service health verification failed" >&2; exit 1; }
runuser -u "$rt" -- env -i PATH=/usr/bin:/bin UN0_WITNESS_POLICY="$prefix/config/policy.json" "$prefix/bin/un0" verify "$prefix/runtime/root" tenant01
systemctl enable "$wu" "$ru"
echo "STANDARD_INSTALL_PASS instance=$id prefix=$prefix http=http://127.0.0.1:$ap"
echo "Create first user using the trusted operator instructions; no default password."
