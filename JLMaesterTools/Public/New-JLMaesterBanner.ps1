function New-JLMaesterBanner {
    <#
    .SYNOPSIS
        Draws a pack's assets/banner.png (1200x630) in IBM Plex Mono.
    .DESCRIPTION
        The title is the manifest Name as written, followed by v<Version> from the framework file. It wraps past 36
        characters. When the framework file has a Level such as L1, the subtitle says 'Every Level 1
        control'. An existing banner is left alone unless you pass -Force.

        Needs Windows (System.Drawing) and the IBM Plex Mono font, installed for you or for everyone.
    .PARAMETER Pack
        The pack folder, such as ncsc-win11-intune.
    .PARAMETER TitleLine
        The title lines, one to three, when you want other wording or line breaks than the pack's name gives. Keep each
        under about 50 characters or it runs off the image.
    .PARAMETER Force
        Replaces an existing banner, such as after a new benchmark version.
    .PARAMETER RepoPath
        The packs repository. Defaults to the current folder.
    .OUTPUTS
        System.IO.FileInfo
    .EXAMPLE
        New-JLMaesterBanner -Pack ncsc-win11-intune -WhatIf
    .EXAMPLE
        New-JLMaesterBanner -Pack ncsc-win11-intune -Force
    .EXAMPLE
        New-JLMaesterBanner -Pack asd-win11-intune -TitleLine 'ASD Blueprint for Secure Cloud', 'Windows Hardening v1.3.6' -Force
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([System.IO.FileInfo])]
    param(
        [Parameter(Mandatory)] [string] $Pack,
        [ValidateCount(1, 3)] [string[]] $TitleLine,
        [switch] $Force,
        [string] $RepoPath = (Get-Location).Path
    )

    $ErrorActionPreference = 'Stop'
    $repo = Resolve-JLPacksRepo -RepoPath $RepoPath
    $info = Resolve-JLPack -Repo $repo -Pack $Pack
    $outFile = Join-Path $info.Path 'assets/banner.png'
    if ((Test-Path -LiteralPath $outFile) -and -not $Force) { throw "$outFile already exists; pass -Force to replace it." }

    if (-not $TitleLine) {
        $TitleLine = @(
            $line = ''
            foreach ($word in ("$($info.Manifest.Name) v$($info.Framework.Version)" -split ' ')) {
                if ($line -and ($line.Length + $word.Length + 1) -gt 36) { $line; $line = $word }
                else { $line = "$line $word".Trim() }
            }
            $line
        )
        if ($TitleLine.Count -gt 3) { throw "'$($info.Manifest.Name)' needs more than three lines; pass -TitleLine." }
    }
    $level = if ($info.Framework.PSObject.Properties['Level'] -and "$($info.Framework.Level)" -match '^L(\d+)$') { "Level $($Matches[1]) " } else { '' }

    if (-not $PSCmdlet.ShouldProcess($outFile, "Draw banner '$($TitleLine -join ' / ')'")) { return }
    if (-not $IsWindows) { throw 'Drawing a banner needs Windows.' }
    Add-Type -AssemblyName System.Drawing
    $fontFile = @("$env:LOCALAPPDATA\Microsoft\Windows\Fonts", "$env:WINDIR\Fonts") |
        ForEach-Object { Join-Path $_ 'IBMPlexMono-Regular.ttf' } |
        Where-Object { Test-Path -LiteralPath $_ } |
        Select-Object -First 1
    if (-not $fontFile) { throw 'IBM Plex Mono (IBMPlexMono-Regular.ttf) is not installed.' }

    $fonts = [System.Drawing.Text.PrivateFontCollection]::new()
    $bitmap = [System.Drawing.Bitmap]::new(1200, 630)
    $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
    try {
        $fonts.AddFontFile($fontFile)
        $graphics.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::AntiAliasGridFit
        $graphics.Clear([System.Drawing.ColorTranslator]::FromHtml('#282828'))

        # Align is where X falls in the text: 0 its left edge, 0.5 its middle, 1 its right edge.
        $write = {
            param($Text, $Size, $Color, $X, $CenterY, $Align)
            $font = [System.Drawing.Font]::new($fonts.Families[0], $Size, [System.Drawing.FontStyle]::Regular, [System.Drawing.GraphicsUnit]::Pixel)
            $brush = [System.Drawing.SolidBrush]::new([System.Drawing.ColorTranslator]::FromHtml($Color))
            $format = [System.Drawing.StringFormat]::GenericTypographic
            $box = $graphics.MeasureString($Text, $font, [System.Drawing.PointF]::new(0, 0), $format)
            $graphics.DrawString($Text, $font, $brush, [single]($X - $box.Width * $Align), [single]($CenterY - $box.Height / 2), $format)
            $font.Dispose()
            $brush.Dispose()
        }

        & $write 'joeloveless.com' 20 '#a89984' 66 60 0
        & $write 'Maester Pack' 35 '#ebdbb2' 1138 57 1
        # The last title line sits just above the stripes.
        $y = 239 - 48 * ($TitleLine.Count - 1)
        foreach ($line in $TitleLine) {
            & $write $line 37 '#ebdbb2' 576 $y 0.5
            $y += 48
        }
        $top = 261
        foreach ($color in '#d79921', '#8ec07c', '#cc241d') {
            $brush = [System.Drawing.SolidBrush]::new([System.Drawing.ColorTranslator]::FromHtml($color))
            $graphics.FillRectangle($brush, 0, $top, 1200, 36)
            $brush.Dispose()
            $top += 36
        }
        & $write "Every ${level}control in one Maester report showing" 19 '#ebdbb2' 579 386 0.5
        & $write 'where there is drift or misconfiguration.' 19 '#ebdbb2' 579 410 0.5

        $null = New-Item -ItemType Directory -Path (Split-Path $outFile) -Force
        $bitmap.Save($outFile, [System.Drawing.Imaging.ImageFormat]::Png)
    } finally {
        $graphics.Dispose()
        $bitmap.Dispose()
        $fonts.Dispose()
    }
    Get-Item -LiteralPath $outFile
}
