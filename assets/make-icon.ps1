# logo.svg ile aynı geometriden çok boyutlu Windows ikonu (app.ico) üretir.
# Kullanım: powershell -ExecutionPolicy Bypass -File assets\make-icon.ps1
Add-Type -AssemblyName System.Drawing
$ErrorActionPreference = 'Stop'
$out = Join-Path $PSScriptRoot 'app.ico'
$sizes = 16, 24, 32, 48, 64, 128, 256

function New-Frame([int]$size) {
    $bmp = New-Object System.Drawing.Bitmap $size, $size, ([System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'
    $g.PixelOffsetMode = 'HighQuality'
    $g.Clear([System.Drawing.Color]::Transparent)
    $s = $size / 256.0
    $g.ScaleTransform($s, $s)

    $bg = New-Object System.Drawing.SolidBrush ([System.Drawing.ColorTranslator]::FromHtml('#1C1D1F'))
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $r = 28; $d = $r * 2
    $path.AddArc(0, 0, $d, $d, 180, 90); $path.AddArc(256 - $d, 0, $d, $d, 270, 90)
    $path.AddArc(256 - $d, 256 - $d, $d, $d, 0, 90); $path.AddArc(0, 256 - $d, $d, $d, 90, 90)
    $path.CloseFigure()
    $g.FillPath($bg, $path)
    if ($size -ge 48) {
        $pen = New-Object System.Drawing.Pen ([System.Drawing.ColorTranslator]::FromHtml('#3A3D42')), 4
        $g.DrawRectangle($pen, 14, 14, 228, 228)
    }
    $pts = @(
        @(188,76),@(156,48),@(100,48),@(56,92),@(56,164),@(100,208),@(156,208),@(188,180),
        @(162,160),@(146,176),@(112,176),@(88,152),@(88,104),@(112,80),@(146,80),@(162,96)
    ) | ForEach-Object { New-Object System.Drawing.PointF $_[0], $_[1] }
    $acid = [System.Drawing.ColorTranslator]::FromHtml('#A6FF00')
    $light = [System.Drawing.ColorTranslator]::FromHtml('#E4E6EA')
    $g.FillPolygon((New-Object System.Drawing.SolidBrush $acid), [System.Drawing.PointF[]]$pts)

    # Simge: C'nin iç boşluğunda ortalanıp büyütülür (logo.svg ile aynı dönüşüm)
    $st = $g.Save(); $g.TranslateTransform(-14.6, -13.35); $g.ScaleTransform(1.1, 1.1)
    # Zarf
    $env = New-Object System.Drawing.Pen $light, 6
    $env.LineJoin = 'Miter'
    $g.DrawRectangle($env, 99, 106, 48, 36)
    $flap = [System.Drawing.PointF[]]@((New-Object System.Drawing.PointF 99, 106), (New-Object System.Drawing.PointF 123, 127), (New-Object System.Drawing.PointF 147, 106))
    $g.DrawLines($env, $flap)

    # Büyüteç
    $g.FillEllipse($bg, 128, 126, 20, 20)
    $ring = New-Object System.Drawing.Pen $acid, 5
    $g.DrawEllipse($ring, 128, 126, 20, 20)
    $handle = New-Object System.Drawing.Pen $acid, 6
    $handle.StartCap = 'Round'; $handle.EndCap = 'Round'
    $g.DrawLine($handle, 146, 144, 153, 151)

    $g.Restore($st)
    $g.Dispose()
    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
    return ,$ms.ToArray()
}

$frames = foreach ($sz in $sizes) { ,(New-Frame $sz) }
$fs = [System.IO.File]::Create($out)
$bw = New-Object System.IO.BinaryWriter $fs
$bw.Write([UInt16]0); $bw.Write([UInt16]1); $bw.Write([UInt16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $sz = $sizes[$i]; $data = $frames[$i]
    $dim = if ($sz -ge 256) { 0 } else { $sz }
    $bw.Write([byte]$dim); $bw.Write([byte]$dim); $bw.Write([byte]0); $bw.Write([byte]0)
    $bw.Write([UInt16]1); $bw.Write([UInt16]32)
    $bw.Write([UInt32]$data.Length); $bw.Write([UInt32]$offset)
    $offset += $data.Length
}
foreach ($data in $frames) { $bw.Write([byte[]]$data) }
$bw.Close()
Write-Host "Oluşturuldu: $out"
