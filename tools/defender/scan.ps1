$ErrorActionPreference = 'Continue'     # Defender's service answers with errors while it is still starting
New-Item -ItemType Directory -Force out | Out-Null
$log = "out/result.txt"
function L($t) { "$t" | Tee-Object -FilePath $log -Append }
# the runner turns the protection off for speed: turned ON here, to see what a customer's computer does
Get-Service WinDefend | Out-String | % { L $_ }
Set-Service WinDefend -StartupType Automatic -ErrorAction SilentlyContinue
Start-Service WinDefend -ErrorAction SilentlyContinue
foreach ($i in 1..30) { if ((Get-MpComputerStatus -ErrorAction SilentlyContinue).AntivirusEnabled) { break }; Start-Sleep 5 }
Set-MpPreference -DisableRealtimeMonitoring $false -MAPSReporting Advanced -SubmitSamplesConsent NeverSend -ErrorAction Continue
Get-MpPreference | Select-Object ExclusionPath, DisableRealtimeMonitoring, MAPSReporting, CloudBlockLevel | Format-List | Out-String | % { L $_ }
(Get-MpPreference).ExclusionPath | % { if ($_) { Remove-MpPreference -ExclusionPath $_ } }
foreach ($i in 1..8) { try { Update-MpSignature -ErrorAction Stop; break } catch { L "signatures: $_"; Start-Service WinDefend -ErrorAction SilentlyContinue; Start-Sleep 15 } }
foreach ($i in 1..20) { try { if ((Get-MpComputerStatus -ErrorAction Stop).AntivirusEnabled) { break } } catch {}; Start-Sleep 6 }
Set-MpPreference -DisableRealtimeMonitoring $false -MAPSReporting Advanced -SubmitSamplesConsent NeverSend -ErrorAction Continue; Start-Sleep 5
$mp = "$env:ProgramFiles\Windows Defender\MpCmdRun.exe"
& $mp -ValidateMapsConnection | Out-String | % { L $_ }
Get-MpComputerStatus | Select-Object AMRunningMode, AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureVersion, AntivirusSignatureLastUpdated | Format-List | Out-String | % { L $_ }
$dir = "C:\kyscan"; New-Item -ItemType Directory -Force $dir | Out-Null
# twice, ten minutes apart: the cloud judges a new file only some minutes after it has first seen it
foreach ($pass in 1, 2) {
if ($pass -eq 2) { Start-Sleep 600 }
L "##### pass $pass"
foreach ($f in Get-ChildItem pack\*.exe) {
  Copy-Item $f.FullName $dir -ErrorAction Continue
  $t = Join-Path $dir $f.Name
  $o = & $mp -Scan -ScanType 3 -File $t -DisableRemediation 2>&1 | Out-String
  L ("== {0} exit={1}`n{2}" -f $f.Name, $LASTEXITCODE, $o)
  try { $p = Start-Process $t -PassThru -ErrorAction Stop; Start-Sleep 5; L ("start: ok, exited={0}" -f $p.HasExited); if (-not $p.HasExited) { $p.Kill() } }
  catch { L ("start: REFUSED " + $_.Exception.Message) }
  L ("still there: " + (Test-Path $t))
}
}
Get-MpThreatDetection | Out-String | % { L $_ }
Get-MpThreat | Out-String | % { L $_ }
# error 5: the new program may not be executed -> 1st start: a message; 2nd: back to the previous version; 3rd: it runs
Copy-Item pack\rb C:\kyrb -Recurse
icacls C:\kyrb\app\KtavYadAI_app.exe /deny "*S-1-1-0:(X)" | Out-String | % { L $_ }
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
foreach ($i in 1..3) {
  $p = Start-Process C:\kyrb\KtavYadAI.exe -WorkingDirectory C:\kyrb -PassThru
  Start-Sleep 8
  $b = New-Object Drawing.Bitmap 1024, 768; $g = [Drawing.Graphics]::FromImage($b); $g.CopyFromScreen(0, 0, 0, 0, $b.Size); $b.Save("$PWD\out\start$i.png")
  if (-not $p.HasExited) { $p.Kill() }
  L ("== start $i"); L (Get-Content C:\kyrb\ky_launcher_state.ini | Out-String); L ((Get-ChildItem C:\kyrb -Recurse -Name) -join ", ")
}
exit 0
