function Resolve-JLPolicySetting {
    <#
    .SYNOPSIS
        New-JLMaesterTest -FromPolicy: fills in what was not passed from the settings catalog policies of the tenant.

    .DESCRIPTION
        Returns the setting ids, names, values, category, platform and children to build the test with. Parameters passed
        in are kept; the policies are read once, however many settings are asked for. Throws when the policies don't set
        what was asked for, or set it to different values.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [string] $FromPolicy,
        [string[]] $SettingDefinitionId = @(),
        [string] $SettingDisplayName,
        [string] $ValueDisplayName,
        [string] $CategoryPath,
        [string] $Platform,
        [string] $CspUrl,
        [string] $Operator,
        # The caller passed -Operator, so several values don't change it to in.
        [switch] $OperatorGiven,
        [string[]] $Expected,
        [switch] $NoChildren,
        [string[]] $ChildSettingDefinitionId = @(),
        [string[]] $ChildExpected = @(),
        [string[]] $ChildDisplayName = @(),
        [string[]] $ChildValueDisplayName = @()
    )

    $several = $SettingDefinitionId.Count -gt 1
    if (-not $several -and -not $SettingDisplayName -and -not $SettingDefinitionId.Count) { throw 'With -FromPolicy, pass -SettingDisplayName or -SettingDefinitionId to pick the setting.' }
    $templateFamily = ''
    $pickedChildren = $false
    $settingPaths = @()
    $all = @(Find-JLIntuneSetting -PolicyName $FromPolicy)
    $valued = @($all | Where-Object { $_.Value.Count -gt 0 })

    if ($several) {
        $hits = @(foreach ($settingId in $SettingDefinitionId) {
                $found = @($valued | Where-Object SettingDefinitionId -EQ $settingId)
                if (-not $found.Count) { throw "No policy named like '$FromPolicy' sets '$settingId'." }
                $found
            })
        $first = @(foreach ($settingId in $SettingDefinitionId) { $hits | Where-Object SettingDefinitionId -EQ $settingId | Select-Object -First 1 })
        $names = @($first | ForEach-Object { ConvertTo-JLDisplayName -Text $_.DisplayName } | Select-Object -Unique)
        if (-not $SettingDisplayName) { $SettingDisplayName = $names -join ', ' }
        $settingPaths = @($first | ForEach-Object { if ($_.CategoryPath) { "$($_.CategoryPath) > $(ConvertTo-JLDisplayName -Text $_.DisplayName)" } else { ConvertTo-JLDisplayName -Text $_.DisplayName } })
        # The category the settings share, such as Energy Saver for Desktop Power, Laptop Battery Power and Laptop Power.
        if (-not $CategoryPath) { $CategoryPath = Get-JLSharedCategoryPath -Path @($first | ForEach-Object { [string]$_.CategoryPath }) }
        if (-not $Platform) { $Platform = Get-JLPlatform -Text $first[0].Platform }
        $templateFamily = [string]$first[0].TemplateFamily
        if (-not $CspUrl -and $first[0].InfoUrls.Count) { $CspUrl = $first[0].InfoUrls[0] }
        if ($Operator -ne 'exists' -and -not $Expected) {
            # A choice setting's option ids differ per setting, so Expected is one value per setting, in order.
            $Expected = @(foreach ($hit in $first) {
                    $settingHits = @($hits | Where-Object SettingDefinitionId -EQ $hit.SettingDefinitionId)
                    if ($ValueDisplayName) {
                        $option = @($hit.Options | Where-Object DisplayName -EQ $ValueDisplayName)
                        if ($option.Count -ne 1) { throw "'$($hit.SettingDefinitionId)' has no option labelled '$ValueDisplayName'. Options: $(($hit.Options | ForEach-Object { "$($_.DisplayName) ($($_.ItemId))" }) -join ', ')." }
                        $option[0].ItemId
                    } else {
                        if (@($settingHits | ForEach-Object { $_.Value -join '|' } | Select-Object -Unique).Count -ne 1 -or $hit.Value.Count -ne 1) { throw "The matching policies set '$($hit.SettingDefinitionId)' to several values; pass -ValueDisplayName or -Expected." }
                        $hit.Value[0]
                    }
                })
            if (-not $ValueDisplayName) {
                $labels = @($first | ForEach-Object { $_.ValueDisplayName } | Select-Object -Unique)
                if ($labels.Count -ne 1) { throw "The settings have different values ($($labels -join ', ')); pass -ValueDisplayName." }
                $ValueDisplayName = $labels[0]
            }
        }
        Write-Verbose "From $FromPolicy`: $($SettingDefinitionId -join ', ') = $($Expected -join ', ') ($ValueDisplayName), category '$CategoryPath', platform $Platform."
    } else {
        # The id picks the setting on its own; a name given with it is only the title's (and may hold wildcard
        # characters, such as 'Windows 10 [Version 1511] and later').
        $hits = @(if ($SettingDefinitionId.Count) { $valued | Where-Object SettingDefinitionId -Like $SettingDefinitionId[0] }
            else { $valued | Where-Object DisplayName -Like $SettingDisplayName })
        $settingIds = @($hits | ForEach-Object { $_.SettingDefinitionId } | Select-Object -Unique)
        if ($settingIds.Count -ne 1) {
            $list = ($hits | ForEach-Object { "$($_.PolicyName): $($_.DisplayName) ($($_.SettingDefinitionId))" } | Select-Object -Unique) -join "`n - "
            throw "-FromPolicy found $($settingIds.Count) matching settings with a value$(if ($list) { ":`n - $list" } else { '.' })`nNarrow -SettingDisplayName or pass -SettingDefinitionId."
        }
        $hit = $hits[0]
        $SettingDefinitionId = @($hit.SettingDefinitionId)
        if (-not $SettingDisplayName -or [System.Management.Automation.WildcardPattern]::ContainsWildcardCharacters($SettingDisplayName)) { $SettingDisplayName = ConvertTo-JLDisplayName -Text $hit.DisplayName }
        if (-not $CategoryPath) { $CategoryPath = $hit.CategoryPath }
        if (-not $Platform) { $Platform = Get-JLPlatform -Text $hit.Platform }
        $templateFamily = [string]$hit.TemplateFamily
        if (-not $CspUrl -and $hit.InfoUrls.Count) { $CspUrl = $hit.InfoUrls[0] }
        # exists checks only that the setting has a value, so the policy's value is not read: it would end up in the
        # test file and .md (for a logon message, the tenant's own text).
        if ($Operator -ne 'exists' -and -not $Expected) {
            if ($ValueDisplayName) {
                $option = @($hit.Options | Where-Object DisplayName -EQ $ValueDisplayName)
                if ($option.Count -ne 1) { throw "'$SettingDisplayName' has no option labelled '$ValueDisplayName'. Options: $(($hit.Options | ForEach-Object { "$($_.DisplayName) ($($_.ItemId))" }) -join ', ')." }
                $Expected = $option[0].ItemId
            } else {
                $values = @($hits | ForEach-Object { $_.Value -join '|' } | Select-Object -Unique)
                if ($values.Count -ne 1) { throw "The matching policies set '$SettingDisplayName' to different values; pass -ValueDisplayName to pick the required one." }
                $Expected = $hit.Value
                $ValueDisplayName = $hit.ValueDisplayName
                # Several values (such as the accounts of a user right): every configured value must be one of them.
                if (@($Expected).Count -gt 1 -and -not $OperatorGiven) { $Operator = 'in' }
            }
        }
        Write-Verbose "From $($hit.PolicyName): $SettingDefinitionId = $($Expected -join ', ') ($ValueDisplayName), category '$CategoryPath', platform $Platform."

        # The children the same policy configures under the setting (any depth), with their values and names: all of
        # them, or only the ones -ChildSettingDefinitionId picks (one test per child of a parent with several, as CIS
        # numbers them). Values and names given with picked children replace the policy's (such as 16384 and
        # '16,384 KB or more' for a size 'or greater'); the policy must still configure each picked child.
        if (-not $NoChildren) {
            $pick = @($ChildSettingDefinitionId)
            $givenExpected = @($ChildExpected)
            $givenNames = @($ChildDisplayName)
            $givenValues = @($ChildValueDisplayName)
            if (-not $pick.Count -and ($givenExpected.Count -or $givenNames.Count -or $givenValues.Count)) { throw 'With -FromPolicy, -ChildExpected, -ChildDisplayName and -ChildValueDisplayName are for picked children: pass -ChildSettingDefinitionId too.' }
            foreach ($given in @(@{ Name = 'ChildExpected'; Value = $givenExpected }, @{ Name = 'ChildDisplayName'; Value = $givenNames }, @{ Name = 'ChildValueDisplayName'; Value = $givenValues })) {
                if ($given.Value.Count -and $given.Value.Count -ne $pick.Count) { throw "-ChildSettingDefinitionId has $($pick.Count) value(s) and -$($given.Name) $($given.Value.Count); pass one per picked child." }
            }
            $ChildExpected = @()
            $ChildDisplayName = @()
            $ChildValueDisplayName = @()
            $ChildSettingDefinitionId = @()
            $rows = @($all | Where-Object PolicyId -EQ $hit.PolicyId)
            $byId = @{}
            foreach ($row in $rows) { $byId[$row.SettingDefinitionId] = $row }
            $found = @(foreach ($row in $rows) {
                if ($row.SettingDefinitionId -eq $hit.SettingDefinitionId -or $row.Value.Count -eq 0) { continue }
                $parent = $row.ParentSettingDefinitionId
                for ($depth = 0; $parent -and $parent -ne $hit.SettingDefinitionId -and $depth -lt 10; $depth++) { $parent = if ($byId.ContainsKey($parent)) { $byId[$parent].ParentSettingDefinitionId } else { '' } }
                if ($parent -eq $hit.SettingDefinitionId) { $row }
            })
            if ($pick.Count) {
                $pickedChildren = $true
                $available = ($found | ForEach-Object { "$($_.SettingDefinitionId) ($(ConvertTo-JLDisplayName -Text $_.DisplayName))" } | Select-Object -Unique) -join ', '
                $found = @(foreach ($childId in $pick) {
                    $match = @($found | Where-Object SettingDefinitionId -EQ $childId | Select-Object -First 1)
                    if (-not $match.Count) { throw "-ChildSettingDefinitionId '$childId' is not one of the children $($hit.PolicyName) configures under '$SettingDisplayName'$(if ($available) { ": $available" } else { ' (it configures none)' })." }
                    $match[0]
                })
            }
            foreach ($row in $found) {
                # A list child (such as a deny list of setup classes) holds several values: only a picked child whose
                # values are given can be checked, as the policy's values alone don't say whether the list must
                # include them (contains) or be limited to them (in).
                if ($row.Value.Count -ne 1 -and -not ($pick.Count -and $givenExpected.Count)) { throw "The child setting '$($row.DisplayName)' has $($row.Value.Count) values; pick it with -ChildSettingDefinitionId and pass -ChildExpected (the values separated by '|') with -ChildOperator contains or in, or pass -NoChildren." }
                $ChildSettingDefinitionId += $row.SettingDefinitionId
                $ChildExpected += [string](@($row.Value) -join '|')
                $ChildDisplayName += $(if ($row.DisplayName) { ConvertTo-JLDisplayName -Text $row.DisplayName } else { $row.SettingDefinitionId })
                $ChildValueDisplayName += $row.ValueDisplayName
            }
            if ($givenExpected.Count) { $ChildExpected = $givenExpected }
            if ($givenNames.Count) { $ChildDisplayName = $givenNames }
            if ($givenValues.Count) { $ChildValueDisplayName = $givenValues }
            if ($ChildSettingDefinitionId.Count) { Write-Verbose "Children from $($hit.PolicyName): $(@(for ($i = 0; $i -lt $ChildSettingDefinitionId.Count; $i++) { "$($ChildDisplayName[$i]) = $($ChildValueDisplayName[$i])" }) -join '; ')." }
        }
    }

    [pscustomobject]@{
        SettingDefinitionId      = $SettingDefinitionId
        SettingDisplayName       = $SettingDisplayName
        ValueDisplayName         = $ValueDisplayName
        CategoryPath             = $CategoryPath
        Platform                 = $Platform
        CspUrl                   = $CspUrl
        Operator                 = $Operator
        Expected                 = $Expected
        ChildSettingDefinitionId = $ChildSettingDefinitionId
        ChildExpected            = $ChildExpected
        ChildDisplayName         = $ChildDisplayName
        ChildValueDisplayName    = $ChildValueDisplayName
        TemplateFamily           = $templateFamily
        SettingPath              = $settingPaths
        PickedChildren           = $pickedChildren
    }
}
