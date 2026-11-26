#!/usr/bin/env bash
# UNØ Standard isolated installer (P8 preview).
# Usage: sudo bash prepare-standard.sh ABS_NEW_PREFIX ABS_BINARY ABS_APP RUNTIME_USER WITNESS_USER WITNESS_PORT HTTP_PORT
# Existing distinct non-root service accounts are required. No services are installed or started
# permanently; the generated systemd units are reviewed and installed by the administrator.
set -euo pipefail
umask 077
[[ $# -eq 7 && $EUID -eq 0 ]] || { echo "root and seven arguments required" >&2; exit 2; }
prefix=$1 binary=$2 source=$3 runtime=$4 witness=$5 wp=$6 ap=$7
for v in "$prefix" "$binary" "$source"; do
 [[ "$v" =~ ^/[a-zA-Z0-9_./-]+$ && "$v" != *"/../"* && "$v" != *"/./"* && "$v" != */.. && "$v" != */. ]] || exit 2
done
[[ "$prefix" != / && ! -e "$prefix" && ! -L "$prefix" && -f "$binary" && -f "$source" && ! -L "$binary" && ! -L "$source" ]] || exit 2
for name in "$runtime" "$witness"; do
 [[ "$name" =~ ^[a-z_][a-z0-9_-]{1,30}$ && $(id -u "$name") -ne 0 ]] || exit 2
done
[[ $(id -u "$runtime") != "$(id -u "$witness")" ]] || exit 2
for port in "$wp" "$ap"; do [[ "$port" =~ ^[1-9][0-9]{3,4}$ && "$port" -ge 1024 && "$port" -le 65535 ]] || exit 2; done
[[ "$wp" != "$ap" ]] || exit 2
# Parent must be root-controlled, not a writable/shared parent except a sticky /tmp test.
parent=$(dirname "$prefix")
[[ $(stat -c %u "$parent") -eq 0 && ! -L "$parent" ]] || exit 2
mkdir -m 0755 "$prefix"
install -d -m 0755 "$prefix/bin" "$prefix/config" "$prefix/units"
install -m 0755 "$binary" "$prefix/bin/un0"
install -m 0644 "$source" "$prefix/config/app.un0"
install -d -m 0700 -o "$runtime" "$prefix/runtime" "$prefix/runtime/keys"
install -d -m 0700 -o "$witness" "$prefix/witness" "$prefix/witness/ledger" "$prefix/witness/keys" "$prefix/witness/archives"
un0="$prefix/bin/un0"
rt(){ runuser -u "$runtime" -- env -u UN0_WITNESS_POLICY "$@"; }
wit(){ runuser -u "$witness" -- env -u UN0_WITNESS_POLICY "$@"; }
rt "$un0" init "$prefix/runtime/root"
rt "$un0" tenant-add "$prefix/runtime/root" tenant01
receipt=$(wit "$un0" witness-keygen "$prefix/witness/keys/receipt.key")
reg=$(rt "$un0" witness-keygen "$prefix/runtime/keys/registry.key")
users=$(rt "$un0" witness-keygen "$prefix/runtime/keys/users.key")
app=$(rt "$un0" witness-keygen "$prefix/runtime/keys/app.key")
# Local authentication material is generated on this machine, never printed.
openssl rand -hex 32 | tr -d '\n' > "$prefix/runtime/keys/token"
install -m 0600 -o "$witness" "$prefix/runtime/keys/token" "$prefix/witness/keys/token"
chown "$runtime" "$prefix/runtime/keys/token"
printf '%s\n' "{\"port\":$wp,\"directory\":\"$prefix/witness/ledger\",\"receipt_key\":\"$prefix/witness/keys/receipt.key\",\"token_file\":\"$prefix/witness/keys/token\",\"max_bytes\":67108864,\"maintenance\":{\"archive_directory\":\"$prefix/witness/archives\",\"archive_max_bytes\":1073741824,\"retention_days\":30,\"interval_seconds\":3600},\"streams\":{\"registry01\":\"$reg\",\"users01\":\"$users\",\"app01\":\"$app\"}}" > "$prefix/config/witness.json"
binding(){ printf '{"mode":"standard","stream":"%s","endpoint":"http://127.0.0.1:%s","signer_key":"%s/runtime/keys/%s.key","token_file":"%s/runtime/keys/token","receipt_public_key":"%s"}' "$1" "$wp" "$prefix" "$2" "$prefix" "$receipt"; }
{
 printf '{"mode":"standard","bindings":{'
 printf '"%s/runtime/root/registry.d0s":' "$prefix"; binding registry01 registry
 printf ',"%s/runtime/root/tenants/tenant01/users.d0s":' "$prefix"; binding users01 users
 printf ',"%s/runtime/root/tenants/tenant01/app.d0s":' "$prefix"; binding app01 app
 printf '}}\n'
} > "$prefix/config/policy.json"
chmod 0644 "$prefix/config/"*.json
# Start a temporary isolated witness as its own OS identity. No global service changes.
runuser -u "$witness" -- "$un0" witness-serve "$prefix/config/witness.json" > "$prefix/witness-start.log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true' EXIT
ready=0
for i in {1..60}; do
 if ! kill -0 "$pid" 2>/dev/null; then break; fi
 if grep -q UN0_WITNESS_READY "$prefix/witness-start.log"; then ready=1; break; fi
 sleep .1
done
[[ "$ready" -eq 1 ]] || { echo "Witness did not start" >&2; exit 1; }
protect(){ runuser -u "$runtime" -- env UN0_WITNESS_POLICY="$prefix/config/policy.json" "$un0" "$@"; }
protect witness-enroll "$prefix/runtime/root/registry.d0s" "$prefix/runtime/root/secrets/registry.key" --offline-approved
protect witness-enroll "$prefix/runtime/root/tenants/tenant01/users.d0s" "$prefix/runtime/root/secrets/tenant01.users.key" --offline-approved
protect witness-enroll "$prefix/runtime/root/tenants/tenant01/app.d0s" "$prefix/runtime/root/secrets/tenant01.key" --offline-approved
protect verify "$prefix/runtime/root" tenant01
# Actual OS-level permission checks, including denial of receipt-key reads.
if rt test -r "$prefix/witness/keys/receipt.key" || rt test -w "$prefix/witness/ledger" || rt test -r "$prefix/witness/archives" || rt test -w "$prefix/config/policy.json" || wit test -r "$prefix/runtime/root/secrets/tenant01.key"; then
 echo "OS privilege separation failed" >&2; exit 1
fi
# Generated units are root-owned and not enabled automatically by this preview.
cat > "$prefix/units/un0-witness.service" <<EOF
[Unit]
Description=UN0 local Witness
[Service]
User=$witness
ExecStart=$un0 witness-serve $prefix/config/witness.json
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=$prefix/witness
RestrictAddressFamilies=AF_INET AF_UNIX
IPAddressDeny=any
IPAddressAllow=localhost
[Install]
WantedBy=multi-user.target
EOF
cat > "$prefix/units/un0-runtime.service" <<EOF
[Unit]
Description=UN0 Standard Runtime
Requires=un0-witness.service
After=un0-witness.service
[Service]
User=$runtime
Environment=UN0_WITNESS_POLICY=$prefix/config/policy.json
ExecStart=$un0 serve $prefix/runtime/root tenant01 $prefix/config/app.un0 $ap
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=$prefix/runtime
RestrictAddressFamilies=AF_INET AF_UNIX
IPAddressDeny=any
IPAddressAllow=localhost
[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "$prefix/units/"*.service
echo STANDARD_PREPARE_AND_OS_BOUNDARY_PASS
