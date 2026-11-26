# P8 Basic offline installer. Standard on Windows remains unsupported.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Destination,
      [ValidateSet('Basic','BasicPreview')][string]$Mode='Basic')
$ErrorActionPreference='Stop'
$pkg=$PSScriptRoot
$target=[IO.Path]::GetFullPath($Destination)
if(![IO.Path]::IsPathRooted($Destination) -or (Test-Path -LiteralPath $target) -or $target -eq [IO.Path]::GetPathRoot($target)){throw 'New absolute destination required'}
$parent=Get-Item -LiteralPath (Split-Path -Parent $target)
if(!$parent.PSIsContainer -or ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Invalid destination parent'}
$expected=@('bin/un0.exe','app.un0','start.ps1','README.txt','install-windows.ps1','install-windows-standard.ps1')
if($Mode -eq 'BasicPreview'){$expected=@('bin/un0.exe','app.un0','start.ps1','README.txt','install-windows.ps1','SECURITY.md')}
$seen=@{}
foreach($line in (Get-Content -LiteralPath (Join-Path $pkg 'SHA256SUMS'))){
 if($line -notmatch '^([a-fA-F0-9]{64})  ([a-zA-Z0-9./_-]+)$'){throw 'Invalid package manifest'}
 $digest=$Matches[1];$name=$Matches[2]
 if($name -notin $expected -or $seen.ContainsKey($name)){throw 'Unexpected package entry'}
 $seen[$name]=$true
 if((Get-FileHash -LiteralPath (Join-Path $pkg $name) -Algorithm SHA256).Hash -ne $digest){throw 'Package checksum mismatch'}
}
if($seen.Count -ne $expected.Count){throw 'Incomplete package manifest'}
$null=New-Item -ItemType Directory -Path $target
$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
& icacls.exe $target /inheritance:r /grant:r ('*{0}:(OI)(CI)F' -f $sid) '*S-1-5-18:(OI)(CI)F' | Out-Null
if($LASTEXITCODE -ne 0){throw 'Private installation ACL failed'}
$acl=Get-Acl -LiteralPath $target
foreach($ace in $acl.Access){
 $who=$ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
 if($who -notin @($sid,'S-1-5-18')){throw 'Unexpected installation ACL'}
}
$null=New-Item -ItemType Directory -Path (Join-Path $target 'bin')
$copy=@('bin/un0.exe','app.un0','start.ps1','README.txt')
if($Mode -eq 'BasicPreview'){$copy+='SECURITY.md'}
foreach($name in $copy){
 Copy-Item -LiteralPath (Join-Path $pkg $name) -Destination (Join-Path $target $name)
}
$exe=Join-Path $target 'bin/un0.exe'
$root=Join-Path $target 'data'
$old=$env:UN0_WITNESS_POLICY
try{
 Remove-Item Env:UN0_WITNESS_POLICY -ErrorAction SilentlyContinue
 & $exe init $root
 if($LASTEXITCODE -ne 0){throw 'D0S init failed'}
 & $exe tenant-add $root tenant01
 if($LASTEXITCODE -ne 0){throw 'Tenant initialization failed'}
 & $exe verify $root tenant01
 if($LASTEXITCODE -ne 0){throw 'D0S verify failed'}
}finally{
 if($null -ne $old){$env:UN0_WITNESS_POLICY=$old}else{Remove-Item Env:UN0_WITNESS_POLICY -ErrorAction SilentlyContinue}
}
Write-Output "BASIC_INSTALL_PASS $target"
Write-Output 'No default user or password; use the trusted operator enrollment instructions.'
