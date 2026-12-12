param(
    [string]$OutDir = "$PSScriptRoot\..\assets"
)

Add-Type -AssemblyName System.Drawing

$OutDir = [System.IO.Path]::GetFullPath($OutDir)
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$pageBg = [System.Drawing.Color]::FromArgb(20, 24, 29)
$iconPath = Join-Path $PSScriptRoot "..\icons\icon.png"

function Save-Bmp24 {
    param([System.Drawing.Bitmap]$Bitmap, [string]$Path, [System.Drawing.Color]$Bg)
    $clone = New-Object System.Drawing.Bitmap($Bitmap.Width, $Bitmap.Height, [System.Drawing.Imaging.PixelFormat]::Format24bppRgb)
    $g = [System.Drawing.Graphics]::FromImage($clone)
    $g.Clear($Bg)
    $g.DrawImageUnscaled($Bitmap, 0, 0)
    $g.Dispose()
    $clone.Save($Path, [System.Drawing.Imaging.ImageFormat]::Bmp)
    $clone.Dispose()
}

# ---------------------------------------------------------------- sidebar art
$W = 164; $H = 314
$bmp = New-Object System.Drawing.Bitmap($W, $H, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
$g.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::ClearTypeGridFit
$g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic

$rect = New-Object System.Drawing.Rectangle(0, 0, $W, $H)
$bg = New-Object System.Drawing.Drawing2D.LinearGradientBrush($rect, [System.Drawing.Color]::FromArgb(12, 18, 25), [System.Drawing.Color]::FromArgb(24, 36, 48), 90.0)
$g.FillRectangle($bg, $rect)

$glowPath = New-Object System.Drawing.Drawing2D.GraphicsPath
$glowPath.AddEllipse(-74, -86, 268, 268)
$glow = New-Object System.Drawing.Drawing2D.PathGradientBrush($glowPath)
$glow.CenterColor = [System.Drawing.Color]::FromArgb(60, 39, 163, 221)
$glow.SurroundColors = @([System.Drawing.Color]::FromArgb(0, 39, 163, 221))
$g.FillPath($glow, $glowPath)

$gridPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(15, 120, 180, 220), 1)
for ($x = 12; $x -lt $W; $x += 16) { $g.DrawLine($gridPen, $x, 0, $x, $H) }
for ($y = 12; $y -lt $H; $y += 16) { $g.DrawLine($gridPen, 0, $y, $W, $y) }

$streak = New-Object System.Drawing.Drawing2D.LinearGradientBrush((New-Object System.Drawing.Rectangle(0, 214, $W, 64)), [System.Drawing.Color]::FromArgb(0, 39, 163, 221), [System.Drawing.Color]::FromArgb(42, 39, 163, 221), 0.0)
$g.FillRectangle($streak, 0, 214, $W, 64)

if (Test-Path $iconPath) {
    $icon = [System.Drawing.Image]::FromFile($iconPath)
    $g.DrawImage($icon, 22, 30, 58, 58)
    $icon.Dispose()
}

$fontWord = New-Object System.Drawing.Font("Segoe UI Semibold", 19, [System.Drawing.FontStyle]::Regular, [System.Drawing.GraphicsUnit]::Pixel)
$fontVersion = New-Object System.Drawing.Font("Segoe UI", 11, [System.Drawing.FontStyle]::Regular, [System.Drawing.GraphicsUnit]::Pixel)
$fontTag = New-Object System.Drawing.Font("Segoe UI", 12, [System.Drawing.FontStyle]::Regular, [System.Drawing.GraphicsUnit]::Pixel)
$fontTiny = New-Object System.Drawing.Font("Segoe UI", 10, [System.Drawing.FontStyle]::Regular, [System.Drawing.GraphicsUnit]::Pixel)
$white = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(238, 245, 250))
$dim = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(150, 178, 198))
$faint = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(92, 112, 130))

$g.DrawString("CoreClean", $fontWord, $white, 19, 106)
$g.DrawString("v1.0.0", $fontVersion, $dim, 21, 138)
$g.DrawString("Disk intelligence", $fontTag, $dim, 21, 194)
$g.DrawString("Analyze. Visualize. Clean.", $fontTiny, $faint, 21, 212)
$lineBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush((New-Object System.Drawing.Rectangle(20, 0, 124, 3)), [System.Drawing.Color]::FromArgb(234, 244, 255), [System.Drawing.Color]::FromArgb(30, 156, 216), 0.0)
$g.FillRectangle($lineBrush, 20, 250, 124, 2)

$g.Dispose()
Save-Bmp24 -Bitmap $bmp -Path (Join-Path $OutDir "sidebar.bmp") -Bg $pageBg
$bmp.Dispose()

# ---------------------------------------------------------------- header art
$HW = 150; $HH = 57
$hdr = New-Object System.Drawing.Bitmap($HW, $HH, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
$g = [System.Drawing.Graphics]::FromImage($hdr)
$g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
$g.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::ClearTypeGridFit

$hRect = New-Object System.Drawing.Rectangle(0, 0, $HW, $HH)
$hBg = New-Object System.Drawing.Drawing2D.LinearGradientBrush($hRect, [System.Drawing.Color]::FromArgb(14, 21, 29), [System.Drawing.Color]::FromArgb(28, 43, 57), 0.0)
$g.FillRectangle($hBg, $hRect)

$hGlowPath = New-Object System.Drawing.Drawing2D.GraphicsPath
$hGlowPath.AddEllipse(66, -42, 120, 120)
$hGlow = New-Object System.Drawing.Drawing2D.PathGradientBrush($hGlowPath)
$hGlow.CenterColor = [System.Drawing.Color]::FromArgb(48, 39, 163, 221)
$hGlow.SurroundColors = @([System.Drawing.Color]::FromArgb(0, 39, 163, 221))
$g.FillPath($hGlow, $hGlowPath)

if (Test-Path $iconPath) {
    $icon = [System.Drawing.Image]::FromFile($iconPath)
    $g.DrawImage($icon, 12, 11, 34, 34)
    $icon.Dispose()
}

$hFontName = New-Object System.Drawing.Font("Segoe UI Semibold", 13, [System.Drawing.FontStyle]::Regular, [System.Drawing.GraphicsUnit]::Pixel)
$hFontVersion = New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Regular, [System.Drawing.GraphicsUnit]::Pixel)
$hWhite = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(238, 245, 250))
$hDim = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(140, 170, 190))
$g.DrawString("CoreClean", $hFontName, $hWhite, 52, 13)
$g.DrawString("v1.0.0", $hFontVersion, $hDim, 53, 31)

$hLine = New-Object System.Drawing.Drawing2D.LinearGradientBrush((New-Object System.Drawing.Rectangle(0, 0, $HW, 3)), [System.Drawing.Color]::FromArgb(244, 251, 255), [System.Drawing.Color]::FromArgb(22, 136, 193), 0.0)
$g.FillRectangle($hLine, 0, 54, $HW, 2)

$g.Dispose()
Save-Bmp24 -Bitmap $hdr -Path (Join-Path $OutDir "header.bmp") -Bg $pageBg
$hdr.Dispose()

Get-ChildItem $OutDir -Filter *.bmp | Select-Object Name, Length
