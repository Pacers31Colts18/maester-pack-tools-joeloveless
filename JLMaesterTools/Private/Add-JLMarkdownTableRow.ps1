function Add-JLMarkdownTableRow {
    <#
    .SYNOPSIS
        Adds a row at the end of the markdown table that starts with -Header in a file.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Path,
        # The table's header line, exactly as in the file, such as '| ID | Recommendation # | Title | Severity |'.
        [Parameter(Mandatory)] [string] $Header,
        [Parameter(Mandatory)] [string] $Row
    )

    $lines = [System.Collections.Generic.List[string]]::new([string[]]@(Read-JLLine -Path $Path))
    $headerIndex = $lines.IndexOf($Header)
    if ($headerIndex -lt 0) { throw "$Path has no table with the header line '$Header'." }
    $end = $headerIndex + 2
    while ($end -lt $lines.Count -and $lines[$end].StartsWith('|')) { $end++ }
    $lines.Insert($end, $Row)
    Write-JLTextFile -Path $Path -Text ($lines -join "`n")
}
