function Invoke-JLGraphGet {
    <#
    .SYNOPSIS
        A Graph GET through the connected Microsoft Graph session: the items of a collection (every page) or the object.
    .DESCRIPTION
        While $script:JLGraphCache is a hashtable (a New-JLMaesterTest -Path run), each URI is read once and then
        answered from it. A failed read is not kept.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Uri)

    if ($null -ne $script:JLGraphCache -and $script:JLGraphCache.ContainsKey($Uri)) { return $script:JLGraphCache[$Uri] }
    $items = @(
        $response = Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType PSObject
        if ($null -eq $response.PSObject.Properties['value']) { $response }
        else {
            $response.value
            while ($response.'@odata.nextLink') {
                $response = Invoke-MgGraphRequest -Method GET -Uri $response.'@odata.nextLink' -OutputType PSObject
                $response.value
            }
        }
    )
    if ($null -ne $script:JLGraphCache) { $script:JLGraphCache[$Uri] = $items }
    $items
}
