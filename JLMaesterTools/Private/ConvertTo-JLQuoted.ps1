function ConvertTo-JLQuoted {
    <#
    .SYNOPSIS
        A string as a PowerShell single-quoted literal, for the constant values of a test file.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Text)

    # Not .Replace("'", "''"): PowerShell also ends a single-quoted literal at a typographic quote.
    "'" + [System.Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($Text) + "'"
}
