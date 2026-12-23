$ErrorActionPreference = 'Continue'     # Defender's service answers with errors while it is still starting
# the whole installation of a release: Defender's scan of the installer, a silent install, a scan of every installed file, a real start
New-Item -ItemType Directory -Force out | Out-Null
$log = "out/result.txt"
function L($t) { "$t" | Tee-Object -FilePath $log -Append }
Set-Service WinDefend -StartupType Automatic -ErrorAction SilentlyContinue
Start-Service WinDefend -ErrorAction SilentlyContinue
foreach ($i in 1..30) { if ((Get-MpComputerStatus -ErrorAction SilentlyContinue).AntivirusEnabled) { break }; Start-Sleep 5 }
Set-MpPreference -DisableRealtimeMonitoring $false -MAPSReporting Advanced -SubmitSamplesConsent NeverSend -ErrorAction Continue
(Get-MpPreference).ExclusionPath | % { if ($_) { Remove-MpPreference -ExclusionPath $_ } }
foreach ($i in 1..8) { try { Update-MpSignature -ErrorAction Stop; break } catch { L "signatures: $_"; Start-Service WinDefend -ErrorAction SilentlyContinue; Start-Sleep 15 } }
foreach ($i in 1..20) { try { if ((Get-MpComputerStatus -ErrorAction Stop).AntivirusEnabled) { break } } catch {}; Start-Sleep 6 }
Set-MpPreference -DisableRealtimeMonitoring $false -MAPSReporting Advanced -SubmitSamplesConsent NeverSend -ErrorAction Continue; Start-Sleep 5
$mp = "$env:ProgramFiles\Windows Defender\MpCmdRun.exe"
Get-MpComputerStatus | Select-Object AMRunningMode, AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureVersion | Format-List | Out-String | % { L $_ }
$setup = (Get-ChildItem pack\*_setup.exe)[0].FullName
L ("installer sha256 " + (Get-FileHash $setup).Hash)
L ("== installer`n" + (& $mp -Scan -ScanType 3 -File $setup -DisableRemediation 2>&1 | Out-String))
$p = Start-Process $setup -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/DIR=C:\kyfull', '/DATADIR=C:\kydata' -PassThru -Wait
L ("install exit " + $p.ExitCode)
L ("== installed folder`n" + (& $mp -Scan -ScanType 3 -File C:\kyfull -DisableRemediation 2>&1 | Out-String))
foreach ($f in 'C:\kyfull\KtavYadAI.exe', 'C:\kyfull\app\KtavYadAI_app.exe') {
  L ("== $f`n" + (& $mp -Scan -ScanType 3 -File $f -DisableRemediation 2>&1 | Out-String)); L ((Get-Item $f).VersionInfo | Format-List | Out-String) }
$n = (Get-ChildItem C:\kyfull -Recurse -File).Count; L "files: $n"
$p = Start-Process C:\kyfull\KtavYadAI.exe -PassThru
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
foreach ($i in 1..3) { Start-Sleep 30
  $b = New-Object Drawing.Bitmap 1024, 768; $g = [Drawing.Graphics]::FromImage($b); $g.CopyFromScreen(0, 0, 0, 0, $b.Size); $b.Save("$PWD\out\run$i.png")
  L ("after $($i*30)s: " + ((Get-Process KtavYadAI* | % { "$($_.Name) mem=$([int]($_.WorkingSet64/1MB))MB title=$($_.MainWindowTitle)" }) -join "; ")) }
Start-Sleep 600
L ("== installed folder, 10 minutes later`n" + (& $mp -Scan -ScanType 3 -File C:\kyfull -DisableRemediation 2>&1 | Out-String))
Get-Process KtavYadAI* | Stop-Process -Force; Start-Sleep 3; Start-Process C:\kyfull\KtavYadAI.exe; Start-Sleep 60
L ("second start: " + ((Get-Process KtavYadAI* | % { "$($_.Name) mem=$([int]($_.WorkingSet64/1MB))MB title=$($_.MainWindowTitle)" }) -join "; "))
Get-MpThreatDetection | Out-String | % { L $_ }
Get-MpThreat | Out-String | % { L $_ }
L ("still there: " + (Test-Path C:\kyfull\app\KtavYadAI_app.exe) + " " + (Test-Path C:\kyfull\KtavYadAI.exe) + " files: " + (Get-ChildItem C:\kyfull -Recurse -File).Count)
exit 0
