UN0 / D0S v0.9 Developer Preview - Windows x64 Basic
INTERNAL QA CANDIDATE. NOT AUTHORIZED FOR PUBLIC DISTRIBUTION.
Pre-audit preview; no production use, real data or public-facing service.
This package does not include the Windows Standard administrator installer.
The restricted executable enables only the local legacy demo scope. V4 catalog, indexed multi-table/JOIN, migration and recovery commands are excluded from the preview. This is not a security sandbox or a claim of production safety.
SHA256SUMS detects corruption, not authenticity. Public signing and license review pending.

Extract ZIP to a private folder and run PowerShell as your ordinary user:
  .\install-windows.ps1 -Mode BasicPreview -Destination "$env:LOCALAPPDATA\UN0-v09"
The destination must not exist. No global PATH or service changes.

In the installed folder, create a synthetic test owner:
  $secret = Read-Host "New test owner password (16+ characters)" -AsSecureString
  $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secret)
  try {
    $env:UN0_NATIVE_OPERATOR_PASSWORD = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
    .\bin\un0.exe user-add (Join-Path $PWD 'data') tenant01 admin owner
  } finally {
    Remove-Item Env:UN0_NATIVE_OPERATOR_PASSWORD -ErrorAction SilentlyContinue
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)
  }
Enroll the displayed TOTP secret in an authenticator. Do not log it.
Start: .\start.ps1 -Port 18080
Login: http://127.0.0.1:18080/auth/login
Stop with Ctrl+C. Use synthetic data only. This Basic sample is not a
preconfigured independent-Witness catalog. Do not attempt live migration,
external deployment or production data handling.
Security reports: resoarc0001@gmail.com. See SECURITY.md.
