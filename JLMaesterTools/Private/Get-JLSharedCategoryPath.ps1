function Get-JLSharedCategoryPath {
    <#
    .SYNOPSIS
        The part of several category paths that they all start with, such as Energy Saver for Desktop Power, Laptop
        Battery Power and Laptop Power. Empty when they share nothing.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string[]] $Path)

    $paths = @($Path | ForEach-Object { , @($_ -split '\s*>\s*' | Where-Object { $_ }) })
    $shared = @()
    for ($i = 0; $i -lt $paths[0].Count; $i++) {
        $part = $paths[0][$i]
        if (@($paths | Where-Object { $_.Count -le $i -or $_[$i] -ne $part }).Count) { break }
        $shared += $part
    }
    $shared -join ' > '
}
