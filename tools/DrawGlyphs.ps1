# Regenerate glyphs.png and the application icon with PowerShell 7 on Windows.
using namespace System.Drawing
using namespace System.Drawing.Drawing2D
param([switch]$SheetOnly)
$ErrorActionPreference = 'Stop'
$sheet = [Bitmap]::new(768,480)
$g = [Graphics]::FromImage($sheet)
$g.SmoothingMode = 'AntiAlias'
$pen = [Pen]::new([Color]::White,1.85)
$pen.StartCap = $pen.EndCap = $pen.LineJoin = 'Round'
function Start-Glyph($index) {
    $g.ResetTransform()
    $g.TranslateTransform(($index%8)*96,[Math]::Floor($index/8)*96)
    $g.ScaleTransform(4,4)
}
function Get-Vertices($v) {
    for ($i=0;$i -lt $v.Count;$i+=2) { [PointF]::new($v[$i],$v[$i+1]) }
}
function Add-Stroke { $g.DrawLines($pen,[PointF[]](Get-Vertices $args)) }
function Add-Circle($x,$y,$r) { $g.DrawEllipse($pen,[float]($x-$r),($y-$r),2*$r,2*$r) }
function Add-Box($x,$y,$w,$h,$r=2) {
    $p = [GraphicsPath]::new()
    $d = 2*$r
    $p.AddArc($x,$y,$d,$d,180,90)
    $p.AddArc(($x+$w-$d),$y,$d,$d,270,90)
    $p.AddArc(($x+$w-$d),($y+$h-$d),$d,$d,0,90)
    $p.AddArc($x,($y+$h-$d),$d,$d,90,90)
    $p.CloseFigure()
    $g.DrawPath($pen,$p)
    $p.Dispose()
}
function Add-Fold($hex) {
    $brush = [SolidBrush]::new([ColorTranslator]::FromHtml($hex))
    $g.FillPolygon($brush,[PointF[]](Get-Vertices $args))
    $brush.Dispose()
}
Start-Glyph 0
Add-Fold '#397BFF' 1 4 9 1 22 1 17 8 8 8 12 11 3 23 6 13
Add-Fold '#81C6FF' 1 4 9 1 23 1 17 7 7 7
Add-Fold '#4F97FF' 6 10 18 10 3 23 9 14
Add-Fold '#AEDBFF' 6 10 18 10 13 14 9 14
Start-Glyph 1; Add-Stroke 2 10 12 2 22 10; Add-Stroke 4 9 4 20 5 21 9 21 9 14 15 14 15 21 19 21 20 20 20 9
Start-Glyph 2; Add-Stroke 2 10 22 2 14 22 10 14 2 10; Add-Stroke 10 14 22 2
Start-Glyph 3; Add-Box 3 3 18 7; Add-Box 3 14 18 7; Add-Stroke 6 6.5 7 6.5; Add-Stroke 6 17.5 7 17.5
Start-Glyph 4; Add-Stroke 2 13 6 13 10 3 14 21 18 11 22 11
Start-Glyph 5; Add-Stroke 4 6 6 6; Add-Circle 9 6 2.4; Add-Stroke 12 6 20 6; Add-Stroke 4 18 6 18; Add-Circle 9 18 2.4; Add-Stroke 12 18 20 18; Add-Stroke 4 12 12 12; Add-Circle 15 12 2.4; Add-Stroke 18 12 20 12
Start-Glyph 6; Add-Box 2.5 3.5 19 17; Add-Stroke 9 4 9 20
Start-Glyph 7; Add-Stroke 4 12 20 12
Start-Glyph 8; Add-Box 4 4 16 16 1
Start-Glyph 9; Add-Stroke 4.5 4.5 19.5 19.5; Add-Stroke 4.5 19.5 19.5 4.5
Start-Glyph 10; Add-Stroke 4 7 20 7 16 3; Add-Stroke 20 17 4 17 8 21
Start-Glyph 11; Add-Stroke 9 5 16 12 9 19
Start-Glyph 12; Add-Stroke 12 3 12 21; Add-Stroke 5 14 12 21 19 14
Start-Glyph 13; Add-Stroke 12 21 12 3; Add-Stroke 5 10 12 3 19 10
Start-Glyph 14; Add-Box 5 5 14 14; Add-Box 9 9 6 6 1
foreach ($i in 8,12,16) { Add-Stroke $i 2 $i 5; Add-Stroke $i 19 $i 22; Add-Stroke 2 $i 5 $i; Add-Stroke 19 $i 22 $i }
Start-Glyph 15; Add-Circle 6 12 3; Add-Circle 18 5 3; Add-Circle 18 19 3; Add-Stroke 9 10.5 15 6.5; Add-Stroke 9 13.5 15 17.5
Start-Glyph 16; Add-Box 2 3 20 14; Add-Stroke 12 17 12 21; Add-Stroke 8 21 16 21
Start-Glyph 17; Add-Stroke 12 2 20 5 20 13 18 17 15 20 12 22 9 20 6 17 4 13 4 5 12 2; Add-Stroke 9 12 11 14 16 9
Start-Glyph 18; Add-Circle 12 12 9.5; $g.DrawEllipse($pen,8,2.5,8,19); Add-Stroke 3 12 21 12
Start-Glyph 19; $pen.Width=2.8; foreach ($i in 0..3) { Add-Stroke (4+5*$i) 19 (4+5*$i) (16-4*$i) }; $pen.Width=1.85
Start-Glyph 20; Add-Stroke 4 12 10 18 20 6
Start-Glyph 21; Add-Box 3 7 14 14; Add-Stroke 7 7 7 4 8 3 20 3 21 4 21 16 20 17 17 17
Start-Glyph 22; Add-Box 4 2 16 20; Add-Stroke 8 7 16 7; Add-Stroke 8 12 16 12; Add-Stroke 8 17 13 17
Start-Glyph 23; Add-Circle 12 12 9.5; Add-Stroke 12 11 12 16.5; Add-Stroke 12 7 12 7.3
Start-Glyph 24; Add-Stroke 5 19 5 13 8 13 8 19; Add-Stroke 10.5 19 10.5 9 13.5 9 13.5 19; Add-Stroke 16 19 16 4 19 4 19 19; Add-Stroke 3 20 21 20
Start-Glyph 25; Add-Stroke 8 3 16 3; Add-Stroke 10 3 10 9 4 19 5 21 19 21 20 19 14 9 14 3; Add-Stroke 8 13 16 13
Start-Glyph 26; Add-Box 3 5 18 16; Add-Stroke 3 10 21 10; Add-Stroke 8 2 8 7; Add-Stroke 16 2 16 7
Start-Glyph 27; Add-Box 3 8 13 13 1; Add-Stroke 8 8 8 3 21 3 21 16 16 16
Start-Glyph 28
$teeth = foreach ($tooth in 0..7) {
    foreach ($offset in -14,-8,8,14) {
        $angle = (45*$tooth + $offset)*[Math]::PI/180
        $radius = if ([Math]::Abs($offset) -eq 8) { 10 } else { 7.7 }
        [PointF]::new(12 + $radius*[Math]::Cos($angle),12 + $radius*[Math]::Sin($angle))
    }
}
$g.DrawPolygon($pen,[PointF[]]$teeth)
Add-Circle 12 12 3.25
Start-Glyph 29
$palette = [GraphicsPath]::new()
$palette.AddBeziers([PointF[]](Get-Vertices @(
    12,2.5, 17.6,2.5, 22,6.6, 22,11.7,
    22,14.5, 20.1,15.4, 17.3,15.1,
    14.4,14.8, 13.5,16.5, 14.4,18.4,
    15.3,20.3, 14.4,21.5, 12,21.5,
    6.3,21.5, 2,17.4, 2,12, 2,6.7, 6.6,2.5, 12,2.5
)))
$palette.CloseFigure()
$g.DrawPath($pen,$palette)
$palette.Dispose()
foreach ($point in @(@(6.7,13.5),@(8,8.5),@(12.7,6.8),@(17.2,9.5))) {
    $g.FillEllipse([Brushes]::White,[float]($point[0]-1.4),($point[1]-1.4),2.8,2.8)
}
Start-Glyph 30; Add-Stroke 4 8 4 4 20 4 20 8; Add-Stroke 12 4 12 20; Add-Stroke 8 20 16 20
Start-Glyph 31; $g.DrawArc($pen,3.5,3.5,17,17,12,320); Add-Stroke 14 8 20 8 20 2
Start-Glyph 32
$pin = [GraphicsPath]::new()
$pin.AddBeziers([PointF[]](Get-Vertices @(
    12,22.5, 10.8,21.6, 3.7,14.9, 3.7,9.6,
    3.7,5.1, 7.4,1.5, 12,1.5, 16.6,1.5, 20.3,5.1, 20.3,9.6,
    20.3,14.9, 13.2,21.6, 12,22.5
)))
$pin.CloseFigure()
$pin.AddEllipse(8.7,6.3,6.6,6.6)
$g.FillPath([Brushes]::White,$pin)
$pin.Dispose()
Start-Glyph 33; Add-Circle 10.5 10.5 7.5; Add-Stroke 16 16 21.5 21.5
Start-Glyph 34
foreach ($i in 5.5,12,18.5) {
    $g.FillEllipse([Brushes]::White,1.8,[float]($i-1.35),2.7,2.7)
    Add-Stroke 8 $i 21 $i
}
Start-Glyph 35; Add-Box 5 4 4 16 1; Add-Box 15 4 4 16 1
Start-Glyph 36; Add-Stroke 6 4 6 20 20 12 6 4
Start-Glyph 37
Add-Stroke 3 6 21 6
Add-Stroke 9 6 9 3.5 10 2.5 14 2.5 15 3.5 15 6
Add-Stroke 5 6 6 20 7.5 21.5 16.5 21.5 18 20 19 6
Add-Stroke 10 10 10 17; Add-Stroke 14 10 14 17
$g.Dispose()
$pen.Dispose()
$sheet.Save("$PSScriptRoot/../assets/glyphs.png",[Imaging.ImageFormat]::Png)
if ($SheetOnly) { $sheet.Dispose(); return }
$logo = $sheet.Clone([Rectangle]::new(0,0,96,96),$sheet.PixelFormat)
$image = [IO.MemoryStream]::new()
$logo.Save($image,[Imaging.ImageFormat]::Png)
$ico = [IO.BinaryWriter]::new([IO.File]::Create("$PSScriptRoot/../assets/app.ico"))
$ico.Write([byte[]](0,0,1,0,1,0,96,96,0,0,1,0,32,0))
$ico.Write([int]$image.Length)
$ico.Write(22)
$ico.Write($image.ToArray())
$ico.Dispose()
$image.Dispose()
$logo.Dispose()
$sheet.Dispose()
