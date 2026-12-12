function Get-JLPlatform {
    <#
    .SYNOPSIS
        The first platform of a settings catalog policy's comma-separated platforms; empty when it names none.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Text)

    [string]($Text -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -First 1)
}
