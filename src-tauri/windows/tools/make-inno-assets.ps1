param(
    [string]$OutDir = "$PSScriptRoot\..\assets"
)

Add-Type -AssemblyName System.Drawing

$OutDir = [System.IO.Path]::GetFullPath($OutDir)
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$iconPath = Join-Path $PSScriptRoot "..\..\icons\icon.png"
if (-not (Test-Path -LiteralPath $iconPath)) {
    throw "CoreClean icon not found: $iconPath"
}

function New-CoreCleanBackdrop {
    param(
        [int]$Scale,
        [string]$Path
    )

    $width = 690 * $Scale
    $height = 496 * $Scale
    $surface = [System.Drawing.Color]::FromArgb(26, 26, 26)
    $header = [System.Drawing.Color]::FromArgb(22, 22, 22)
    $white = [System.Drawing.Color]::FromArgb(250, 250, 250)

    $bitmap = New-Object System.Drawing.Bitmap(
        $width,
        $height,
        [System.Drawing.Imaging.PixelFormat]::Format24bppRgb
    )
    $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
    $graphics.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $graphics.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $graphics.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::AntiAliasGridFit
    $graphics.Clear($surface)

    $headerBrush = New-Object System.Drawing.SolidBrush($header)
    $graphics.FillRectangle($headerBrush, 0, 0, $width, 70 * $Scale)

    $icon = [System.Drawing.Image]::FromFile($iconPath)
    $graphics.DrawImage($icon, 26 * $Scale, 90 * $Scale, 120 * $Scale, 120 * $Scale)
    $icon.Dispose()

    $brandFont = New-Object System.Drawing.Font(
        "Segoe UI Semibold",
        (20 * $Scale),
        [System.Drawing.FontStyle]::Regular,
        [System.Drawing.GraphicsUnit]::Pixel
    )
    $brandBrush = New-Object System.Drawing.SolidBrush($white)
    $brandText = "CORECLEAN"
    $brandWidth = $graphics.MeasureString($brandText, $brandFont).Width
    $brandX = [Math]::Max((490 * $Scale), [int]($width - (30 * $Scale) - $brandWidth))
    $graphics.DrawString($brandText, $brandFont, $brandBrush, $brandX, (25 * $Scale))

    $graphics.Dispose()
    $bitmap.Save($Path, [System.Drawing.Imaging.ImageFormat]::Bmp)
    $bitmap.Dispose()
    $headerBrush.Dispose()
    $brandBrush.Dispose()
    $brandFont.Dispose()
}

New-CoreCleanBackdrop -Scale 1 -Path (Join-Path $OutDir "coreclean-wizard.bmp")
New-CoreCleanBackdrop -Scale 2 -Path (Join-Path $OutDir "coreclean-wizard-2x.bmp")

Get-ChildItem $OutDir -Filter "coreclean-wizard*.bmp" |
    Select-Object Name, Length
