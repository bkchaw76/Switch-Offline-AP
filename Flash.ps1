param([Parameter(Mandatory=$true)][string]$Port)
$ErrorActionPreference = 'Stop'
$firmware = Join-Path $PSScriptRoot 'firmware.bin'
if (!(Test-Path $firmware)) { throw 'Extract the compiled GitHub Actions artifact first.' }
if ((Read-Host "Overwrite ESP32 firmware on $Port? Type YES") -cne 'YES') { exit }
py -m pip install 'esptool==4.8.1'
if ($LASTEXITCODE -ne 0) { throw 'esptool installation failed' }
py -m esptool --chip esp32 --port $Port --baud 115200 write_flash 0x0 $firmware
if ($LASTEXITCODE -ne 0) { throw 'Flashing failed' }
Write-Host 'Flash complete. Press EN/RESET if necessary.'
