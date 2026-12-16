param([string]$Dir, [int]$Per = 6, [int]$Cols = 3)
Add-Type -AssemblyName System.Drawing
$files = Get-ChildItem $Dir -Filter 'page-*.png' | Sort-Object Name
$first = [System.Drawing.Image]::FromFile($files[0].FullName); $pw = $first.Width; $ph = $first.Height; $first.Dispose()
$rows = [math]::Ceiling($Per / $Cols)
for ($s = 0; $s -lt $files.Count; $s += $Per) {
  $bmp = New-Object System.Drawing.Bitmap ($pw * $Cols + 10 * ($Cols + 1)), ($ph * $rows + 10 * ($rows + 1))
  $g = [System.Drawing.Graphics]::FromImage($bmp); $g.Clear([System.Drawing.Color]::DimGray)
  for ($k = 0; $k -lt $Per -and ($s + $k) -lt $files.Count; $k++) {
    $im = [System.Drawing.Image]::FromFile($files[$s + $k].FullName)
    $x = 10 + ($k % $Cols) * ($pw + 10); $y = 10 + [math]::Floor($k / $Cols) * ($ph + 10)
    $g.DrawImage($im, $x, $y, $pw, $ph); $im.Dispose()
  }
  $g.Dispose(); $bmp.Save((Join-Path $Dir ("sheet-{0:D2}.png" -f ($s / $Per + 1)))); $bmp.Dispose()
}
"sheets done"
