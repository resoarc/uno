[CmdletBinding()]
param([ValidateRange(1024,65535)][int]$Port=18080,
      [ValidateSet('Legacy','Catalog')][string]$Backend='Legacy',
      [string]$WitnessPolicy)
$ErrorActionPreference='Stop'
$old=$env:UN0_WITNESS_POLICY
$exe=Join-Path $PSScriptRoot 'bin/un0.exe'
$root=Join-Path $PSScriptRoot 'data'
try{
 if($Backend -eq 'Catalog'){
  if((& $exe capabilities native) -ne 'catalog_v4=true' -or $LASTEXITCODE -ne 0){throw 'Catalog-capable binary required'}
  if($WitnessPolicy){
   if(![IO.Path]::IsPathRooted($WitnessPolicy) -or !(Test-Path -LiteralPath $WitnessPolicy -PathType Leaf)){throw 'Absolute existing Witness policy required'}
   $env:UN0_WITNESS_POLICY=$WitnessPolicy
  }
  & $exe d0s-v4-lab-serve $root tenant01 $Port --isolated-approved
 }else{
  if($WitnessPolicy){throw 'Basic legacy startup does not accept WitnessPolicy'}
  Remove-Item Env:UN0_WITNESS_POLICY -ErrorAction SilentlyContinue
  & $exe serve $root tenant01 (Join-Path $PSScriptRoot 'app.un0') $Port
 }
 if($LASTEXITCODE -ne 0){throw 'Runtime stopped with an error'}
}finally{
 if($null -ne $old){$env:UN0_WITNESS_POLICY=$old}else{Remove-Item Env:UN0_WITNESS_POLICY -ErrorAction SilentlyContinue}
}
