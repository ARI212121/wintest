param($mode)
$ErrorActionPreference = 'Continue'
# the update of the published version on real Windows. app: the button in the program itself, from the site. file: from the small file.
New-Item -ItemType Directory -Force out | Out-Null
$log = "out/result.txt"
function L($t) { "$t" | Tee-Object -FilePath $log -Append }
function Ver { try { (Get-Content C:\kyfull\app\ky_version.json -Raw -Encoding UTF8 | ConvertFrom-Json).version } catch { "none" } }
function Procs { (Get-Process KtavYadAI* -ErrorAction SilentlyContinue | % { "$($_.Name) mem=$([int]($_.WorkingSet64/1MB))MB title=$($_.MainWindowTitle)" }) -join "; " }
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Add-Type 'using System;using System.Runtime.InteropServices;public class M{[DllImport("user32.dll")]public static extern bool SetCursorPos(int x,int y);[DllImport("user32.dll")]public static extern void mouse_event(uint f,uint x,uint y,uint d,UIntPtr e);}'
function Shot($n) { $b = New-Object Drawing.Bitmap 1024, 768; $g = [Drawing.Graphics]::FromImage($b); $g.CopyFromScreen(0, 0, 0, 0, $b.Size); $b.Save("$PWD\out\$n.png"); $b }
function Click($x, $y) { [M]::SetCursorPos($x, $y) | Out-Null; Start-Sleep -Milliseconds 300; [M]::mouse_event(2, 0, 0, 0, [UIntPtr]::Zero); [M]::mouse_event(4, 0, 0, 0, [UIntPtr]::Zero) }
L ("# " + (Get-CimInstance Win32_OperatingSystem).Caption + " mode " + $mode)
$p = Start-Process (Get-ChildItem dl\*.exe)[0].FullName -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/DIR=C:\kyfull', '/DATADIR=C:\kydata' -PassThru -Wait
L ("install exit " + $p.ExitCode + " version " + (Ver))
Get-Process KtavYadAI* -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 2
if ($mode -eq 'file') {
  Copy-Item (Get-ChildItem pack\*.zip)[0].FullName C:\small.zip
  L (python tools/defender/upd.py C:\kyfull C:\small.zip 2>&1 | Out-String)
} else {
  Start-Process C:\kyfull\KtavYadAI.exe -WorkingDirectory C:\kyfull
  $hit = $false
  foreach ($i in 1..12) { Start-Sleep 10; $b = Shot "offer"
    $c = $b.GetPixel(660, 561)       # the green button of the offer
    if ($c.G -gt $c.R + 30 -and $c.R -lt 80 -and $b.GetPixel(260, 540).R -gt 240) { $hit = $true; break } }
  L "offer shown: $hit"; Click 697 561
  foreach ($i in 1..12) { Start-Sleep 10; Shot "down$i" | Out-Null; if (Test-Path C:\kyfull\app.new\ky_staged.ok) { break } }
  Get-Process KtavYadAI* -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 3
}
L ("prepared: " + (Test-Path C:\kyfull\app.new\ky_staged.ok) + " version before restart " + (Ver))
Start-Process C:\kyfull\KtavYadAI.exe -WorkingDirectory C:\kyfull
foreach ($i in 1..3) { Start-Sleep 20; Shot "run$i" | Out-Null; L ("after $($i*20)s: version " + (Ver) + " | " + (Procs)) }
Get-Process KtavYadAI* -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 3; Start-Process C:\kyfull\KtavYadAI.exe; Start-Sleep 25; Shot "second" | Out-Null
L ("second start: version " + (Ver) + " | " + (Procs))
exit 0
