$ErrorActionPreference = 'Continue'
# the small update file on real Windows: scan the file, install the published version, update from the file, start, scan twice
New-Item -ItemType Directory -Force out | Out-Null
$log = "out/result.txt"
function L($t) { "$t" | Tee-Object -FilePath $log -Append }
function Ver { try { (Get-Content C:\kyfull\app\ky_version.json -Raw -Encoding UTF8 | ConvertFrom-Json).version } catch { "none" } }
function Shot($n) { try { $b = New-Object Drawing.Bitmap 1280, 800; $g = [Drawing.Graphics]::FromImage($b); $g.CopyFromScreen(0, 0, 0, 0, $b.Size); $b.Save("$PWD\out\$n.png") } catch { L "no picture: $_" } }
function Procs { (Get-Process KtavYadAI* -ErrorAction SilentlyContinue | % { "$($_.Name) mem=$([int]($_.WorkingSet64/1MB))MB title=$($_.MainWindowTitle)" }) -join "; " }
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
L ("# " + (Get-CimInstance Win32_OperatingSystem).Caption + " " + [Environment]::OSVersion.Version + " " + $env:PROCESSOR_ARCHITECTURE)
Set-Service WinDefend -StartupType Automatic -ErrorAction SilentlyContinue
Start-Service WinDefend -ErrorAction SilentlyContinue
foreach ($i in 1..30) { if ((Get-MpComputerStatus -ErrorAction SilentlyContinue).AntivirusEnabled) { break }; Start-Sleep 5 }
(Get-MpPreference).ExclusionPath | % { if ($_) { Remove-MpPreference -ExclusionPath $_ } }
foreach ($i in 1..8) { try { Update-MpSignature -ErrorAction Stop; break } catch { L "signatures: $_"; Start-Service WinDefend -ErrorAction SilentlyContinue; Start-Sleep 15 } }
foreach ($i in 1..20) { try { if ((Get-MpComputerStatus -ErrorAction Stop).AntivirusEnabled) { break } } catch {}; Start-Sleep 6 }
Set-MpPreference -DisableRealtimeMonitoring $false -MAPSReporting Advanced -SubmitSamplesConsent NeverSend -ErrorAction Continue; Start-Sleep 5
$mp = "$env:ProgramFiles\Windows Defender\MpCmdRun.exe"
Get-MpComputerStatus | Select-Object AMRunningMode, AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureVersion | Format-List | Out-String | % { L $_ }
$zip = "C:\kysmall\small.zip"; New-Item -ItemType Directory -Force C:\kysmall | Out-Null; Copy-Item (Get-ChildItem pack\*.zip)[0].FullName $zip
Set-Content -Path $zip -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3"      # as a file downloaded by a browser
L ("small sha256 " + (Get-FileHash $zip).Hash)
L ("== small file`n" + (& $mp -Scan -ScanType 3 -File $zip -DisableRemediation 2>&1 | Out-String))
$p = Start-Process (Get-ChildItem dl\*.exe)[0].FullName -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/DIR=C:\kyfull', '/DATADIR=C:\kydata' -PassThru -Wait
L ("install exit " + $p.ExitCode + " version " + (Ver))
Get-Process KtavYadAI* -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 3
L (python tools/defender/upd.py C:\kyfull $zip 2>&1 | Out-String)
L ("prepared: " + (Test-Path C:\kyfull\app.new\ky_staged.ok))
Start-Process C:\kyfull\KtavYadAI.exe -WorkingDirectory C:\kyfull
foreach ($i in 1..4) { Start-Sleep 30; Shot "run$i"; L ("after $($i*30)s: version " + (Ver) + " | " + (Procs)) }
foreach ($pass in 1, 2) {
  L ("== updated folder, pass $pass`n" + (& $mp -Scan -ScanType 3 -File C:\kyfull -DisableRemediation 2>&1 | Out-String))
  L ("== small file, pass $pass`n" + (& $mp -Scan -ScanType 3 -File $zip -DisableRemediation 2>&1 | Out-String))
  if ($pass -eq 1) { Start-Sleep ([int]$env:WAIT_S) }
}
Get-Process KtavYadAI* -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 3; Start-Process C:\kyfull\KtavYadAI.exe; Start-Sleep 60; Shot "second"
L ("second start: version " + (Ver) + " | " + (Procs))
Get-MpThreatDetection | Out-String | % { L $_ }
Get-MpThreat | Out-String | % { L $_ }
L ("still there: " + (Test-Path C:\kyfull\app\KtavYadAI_app.exe) + " " + (Test-Path C:\kyfull\KtavYadAI.exe) + " " + (Test-Path $zip) + " files: " + (Get-ChildItem C:\kyfull -Recurse -File).Count)
exit 0
