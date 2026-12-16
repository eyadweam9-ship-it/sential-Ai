param([string]$In, [string]$OutDocx, [string]$OutPdf)
$w = New-Object -ComObject Word.Application
$w.Visible = $false
$w.DisplayAlerts = 0
try {
  $d = $w.Documents.Open($In, $false, $false)
  foreach ($fl in $d.Fields) { $c = $fl.Code.Text; if ($c -match 'FigureCaption|TableCaption') { $fl.Code.Text = ($c -replace 'FigureCaption','Figure Caption' -replace 'TableCaption','Table Caption') } }
  foreach ($s in 'TOC 1','TOC 2','TOC 3','Table of Figures') { try { $d.Styles.Item($s).ParagraphFormat.SpaceAfter = 1; $d.Styles.Item($s).ParagraphFormat.SpaceBefore = 0 } catch {} }
  foreach ($t in $d.TablesOfContents) { $t.Update() }
  $d.Fields.Update() | Out-Null
  foreach ($t in $d.TablesOfContents) { $t.Update() }
  $d.SaveAs2($OutDocx, 16)
  $d.ExportAsFixedFormat($OutPdf, 17)
  "pages: " + $d.ComputeStatistics(2)
  $d.Close($false)
} finally { $w.Quit() }
