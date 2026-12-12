function Read-JLLine {
    <#
    .SYNOPSIS
        The lines of a text file, whatever its line endings, without the trailing empty ones.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $Path)

    ([System.IO.File]::ReadAllText($Path) -replace "`r`n", "`n").TrimEnd("`n").Split("`n")
}
