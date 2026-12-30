param([string]$CertificateThumbprint)
$ErrorActionPreference='Stop'
Set-Location "$PSScriptRoot\.."
$env:PYTHONUTF8='1'
function Invoke-Checked {param($Program,[string[]]$Arguments)
 & $Program @Arguments
 if ($LASTEXITCODE -ne 0) {throw "$Program failed ($LASTEXITCODE)"}
}
$python=(Get-Command python.exe).Source
Invoke-Checked $python @('-c','import sys,struct; assert sys.version_info[:2]==(3,12) and struct.calcsize("P")==8')
Invoke-Checked $python @('-m','pytest','-q')
foreach ($single in '0','1'){
 $env:AWSIR_ONEFILE=$single
 $dest=if($single -eq '1'){'dist'}else{'build/portable'}
 Invoke-Checked $python @('-m','PyInstaller','--noconfirm','--log-level','WARN','--distpath',$dest,'--workpath',"build/work$single",'awsir.spec')
 $exe=if($single -eq '1'){'dist/awsir.exe'}else{'build/portable/awsir/awsir.exe'}
 if($CertificateThumbprint){Invoke-Checked signtool.exe @('sign','/sha1',$CertificateThumbprint,'/fd','SHA256',$exe)}
 $old=$env:PATH
 try{
  $env:PATH="$env:SystemRoot\System32"
  Invoke-Checked $exe @('version')
  Invoke-Checked $exe @('--help') | Out-Null
  Invoke-Checked $exe @('list','sources','--json')
  Invoke-Checked $exe @('verify','--path','build/測試','--json')
 }finally{$env:PATH=$old}
}
& $python -m pip freeze | Set-Content dist/dependencies.txt -Encoding utf8
& $python scripts/notices.py
if($LASTEXITCODE){throw 'notices failed'}
Compress-Archive -Path build/portable/awsir,dist/dependencies.txt,dist/THIRD-PARTY.txt -DestinationPath dist/awsir-portable.zip -Force
Get-FileHash dist/awsir.exe,dist/awsir-portable.zip,dist/dependencies.txt,dist/THIRD-PARTY.txt | ForEach-Object {"$($_.Hash)  $(Split-Path $_.Path -Leaf)"} | Set-Content dist/SHA256SUMS.txt -Encoding ascii

