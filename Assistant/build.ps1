$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
if (!$env:AWSIR_PYTHON) { $env:AWSIR_PYTHON = 'python' }
& $env:AWSIR_PYTHON -m PyInstaller --clean --noconfirm --onefile --noupx --name awsir-assistant --collect-data botocore --collect-data boto3 --exclude-module pytest --exclude-module ruff assistant.py
if ($LASTEXITCODE -ne 0) { throw "Build failed" }
& .\dist\awsir-assistant.exe --version
if ($LASTEXITCODE -ne 0) { throw "Startup failed" }
Get-FileHash .\dist\awsir-assistant.exe -Algorithm SHA256
