UN0 / D0S v0.9 Developer Preview - Linux x86_64 Standard
INTERNAL QA CANDIDATE. NOT AUTHORIZED FOR PUBLIC DISTRIBUTION.
Pre-audit preview; no production use, real data or public-facing service.
SHA256SUMS detects corruption, not authenticity. Public signing and license review pending.

Tested on Rocky Linux 9.8 x86_64. Requires systemd, GNU coreutils,
useradd, runuser, openssl and curl. No Rust, Node.js or npm needed to run.
Use a disposable local VM that you own or are authorized to administer.
Extract into an administrator-controlled directory and inspect the scripts.
  sudo bash install-linux.sh demo09 18080 18081

This creates /opt/un0-demo09, separate un0r-demo09 and un0w-demo09
system identities, and enabled instance-specific systemd services.
Both HTTP listeners bind to localhost. Do not expose the service externally.
The bundled Witness is local to the same host; it is not an independent
off-host guarantee. The base installer provisions the existing native layout,
not a V4 catalog. The restricted executable excludes V4 catalog, indexed multi-table/JOIN, migration and recovery commands. It is not a security sandbox.

No default user or password. In a trusted root terminal with shell tracing off:
  read -rs -p "New test owner password (16+ characters): " UN0_NATIVE_OPERATOR_PASSWORD; echo
  export UN0_NATIVE_OPERATOR_PASSWORD
  runuser -u un0r-demo09 -- env UN0_WITNESS_POLICY=/opt/un0-demo09/config/policy.json /opt/un0-demo09/bin/un0 user-add /opt/un0-demo09/runtime/root tenant01 admin owner
  unset UN0_NATIVE_OPERATOR_PASSWORD
Enroll the displayed TOTP secret in an authenticator. Do not log it.
Login: http://127.0.0.1:18080/auth/login
Status: systemctl status un0-demo09-runtime un0-demo09-witness
Stop: sudo systemctl stop un0-demo09-runtime un0-demo09-witness
Stopping is not uninstalling. The services are enabled for subsequent boot.
For complete cleanup, discard the disposable test VM after preserving
any non-sensitive review evidence. Do not delete keys or audit evidence
from an existing installation.

Use synthetic data only. No live migration, external deployment, or
untrusted extension execution. See OPERATIONS.txt for preview-specific operations guidance
for Witness journal maintenance and archive capacity. No production guarantees.
Security reports: resoarc0001@gmail.com. See SECURITY.md in this archive.
