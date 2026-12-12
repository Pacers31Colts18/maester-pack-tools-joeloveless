function ConvertTo-JLDisplayName {
    <#
    .SYNOPSIS
        A setting's name as titles and definitions show it. Intune names some settings with a trailing space
        ('Backup Directory ') and many children like a form field ('Protocol to use for outgoing RPC connections:').
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Text)

    ($Text -replace ':\s*$', '').Trim()
}
