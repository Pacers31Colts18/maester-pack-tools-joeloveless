function ConvertFrom-JLDefinition {
    <#
    .SYNOPSIS
        Reads a JSON baseline definition into one set of New-JLMaesterTest parameters per test.

    .DESCRIPTION
        The format is EndpointBaseline's baseline file with a 'test' block per recommendation. What is wrong with one
        entry is in its Error, so a run can name every failing entry; only a file that can't be read at all throws.
        Recommendations that share a ref become one test of several settings. Field names are case-sensitive.

    .EXAMPLE
        ConvertFrom-JLDefinition -Path .\definitions\cis-win11-intune-l1.json
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)] [string] $Path)

    $ErrorActionPreference = 'Stop'
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "$Path does not exist." }
    try { $definition = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json -AsHashtable -Depth 30 }
    catch { throw "$Path is not valid JSON: $($_.Exception.Message)" }
    if ($definition['schemaVersion'] -ne 1) { throw "$Path has schemaVersion '$($definition['schemaVersion'])'; this module reads schemaVersion 1." }
    if ($definition['recommendations'] -isnot [System.Collections.IList]) { throw "$Path has no recommendations list." }

    $operators = @{
        equals = 'eq'; atLeast = 'ge'; atMost = 'le'; onlyFrom = 'in'; includes = 'contains'
        notEquals = 'ne'; notOneOf = 'notIn'; greaterThan = 'gt'; lessThan = 'lt'; matches = 'match'; exists = 'exists'
    }
    $listOps = 'onlyFrom', 'notOneOf', 'includes'
    # Test fields and the parameter each one sets.
    $testFields = [ordered]@{
        severity = 'Severity'; description = 'Description'; name = 'SettingDisplayName'; valueName = 'ValueDisplayName'
        categoryPath = 'CategoryPath'; platform = 'Platform'; title = 'Title'; functionName = 'FunctionName'
        area = 'Area'; feature = 'Feature'; product = 'Product'; level = 'Level'; remediation = 'Remediation'
        cspUrl = 'CspUrl'; cspTitle = 'CspTitle'; skipReason = 'SkipReason'
    }
    $allowed = @{
        recommendation = 'ref', 'target', 'rule', 'children', 'test', 'mixed'
        target         = 'type', 'id', 'odataType', 'property', 'category', 'name', 'ref'
        rule           = 'op', 'value', 'values'
        child          = 'id', 'rule', 'name', 'valueName', 'mixed'
        test           = @($testFields.Keys) + 'investigate', 'namedByChild', 'replace'
        investigate    = 'patterns', 'reason'
    }

    $checkFields = {
        param($Object, $Kind)
        if ($null -eq $Object) { return }
        foreach ($key in $Object.Keys) { if ($key -cnotin $allowed[$Kind]) { throw "unknown field '$key' in $Kind" } }
    }
    # A value as New-JLMaesterTest takes it: booleans lowercase and numbers without the machine's culture.
    $asText = {
        param($Value)
        if ($Value -is [bool]) { if ($Value) { 'true' } else { 'false' } }
        else { [System.Convert]::ToString($Value, [cultureinfo]::InvariantCulture) }
    }
    $readRule = {
        param($Rule)
        & $checkFields $Rule 'rule'
        $op = [string]$Rule['op']
        if ($op -cnotin @($operators.Keys)) { throw "rule op '$op' has no pack operator" }
        $values = @()
        if ($op -ne 'exists') {
            if ($null -ne $Rule['values']) {
                if ($op -cnotin $listOps) { throw "rule op '$op' takes one value, in 'value'" }
                $values = @($Rule['values'] | ForEach-Object { & $asText $_ })
            } elseif ($null -ne $Rule['value']) { $values = @(& $asText $Rule['value']) }
        }
        [pscustomobject]@{ Operator = $operators[$op]; Values = $values }
    }

    $index = 0
    $skipped = [System.Collections.Generic.List[string]]::new()
    $parsed = foreach ($recommendation in $definition['recommendations']) {
        $index++
        $params = @{}
        $ref = $null
        $problem = $null
        $isCatalogSetting = $false
        try {
            # The ref is read first, so every error after it can name the recommendation.
            $target = $recommendation['target']
            $test = $recommendation['test']
            $type = [string]$target['type']
            $ref = $recommendation['ref']
            if ($null -eq $ref -and $type -ceq 'manual') { $ref = $target['ref'] }
            # JSON reads 1.10 as the number 1.1, so a number is refused rather than guessed at.
            if ($null -ne $ref -and $ref -isnot [string]) { throw "ref must be text, such as `"1.10`", not the number $ref" }
            & $checkFields $recommendation 'recommendation'
            & $checkFields $target 'target'
            & $checkFields $test 'test'
            if ($null -eq $target) { throw 'there is no target' }

            foreach ($field in $testFields.Keys) {
                if ($null -ne $test -and $null -ne $test[$field] -and [string]$test[$field] -ne '') { $params[$testFields[$field]] = [string]$test[$field] }
            }
            if ($null -ne $test -and $null -ne $test['investigate']) {
                & $checkFields $test['investigate'] 'investigate'
                $params.InvestigateExpected = [string[]]@($test['investigate']['patterns'])
                $params.InvestigateReason = [string]$test['investigate']['reason']
            }
            if ($null -ne $test -and $test['namedByChild']) { $params.NamedByChild = [switch]$true }
            if ($null -ne $test -and $test['replace']) { $params.Replace = [switch]$true }

            switch -CaseSensitive ($type) {
                'settingsCatalog' { $params.SettingDefinitionId = [string[]]@([string]$target['id']) }
                'deviceConfiguration' {
                    $odataType = '#' + ([string]$target['odataType']).TrimStart('#')
                    $params.Source = if ($odataType -like '*CompliancePolicy') { 'compliance' } else { 'deviceConfiguration' }
                    $params.ODataType = $odataType
                    $params.Property = [string]$target['property']
                }
                'tenantSetting' {
                    $params.Source = 'tenantSetting'
                    $params.Property = [string]$target['property']
                }
                'manual' {
                    if (-not $params.SkipReason) { throw 'a manual target needs test.skipReason' }
                    $params.SettingDisplayName = [string]$target['name']
                    $params.ValueDisplayName = [string]$recommendation['rule']['value']
                    if (-not $params.Area) { $params.Area = [string]$target['category'] }
                }
                default { throw "target type '$type' is not known" }
            }

            if ($type -cne 'manual' -and $null -ne $recommendation['rule']) {
                $rule = & $readRule $recommendation['rule']
                $params.Operator = $rule.Operator
                if ($rule.Values.Count) { $params.Expected = [string[]]$rule.Values }
            }

            $children = @($recommendation['children'] | Where-Object { $null -ne $_ })
            if ($children.Count) {
                $read = @(foreach ($child in $children) {
                        & $checkFields $child 'child'
                        $childRule = & $readRule $child['rule']
                        [pscustomobject]@{ Id = [string]$child['id']; Operator = $childRule.Operator; Expected = $childRule.Values -join '|'; Name = [string]$child['name']; ValueName = [string]$child['valueName'] }
                    })
                $params.ChildSettingDefinitionId = [string[]]@($read.Id)
                $params.ChildOperator = [string[]]@($read.Operator)
                $params.ChildExpected = [string[]]@($read.Expected)
                $params.ChildDisplayName = [string[]]@($read.Name)
                $params.ChildValueDisplayName = [string[]]@($read.ValueName)
            }
            $isCatalogSetting = $type -ceq 'settingsCatalog' -and -not $children.Count
        } catch { $problem = $_.Exception.Message }

        if (-not $problem -and -not $ref) {
            $name = @($params.SettingDisplayName, $params.SettingDefinitionId, $params.Property | Where-Object { $_ })[0]
            $skipped.Add("entry $index ($name)")
            continue
        }
        if ($ref) { $params.Recommendation = [string]$ref }
        [pscustomobject]@{ Entry = $index; Ref = [string]$ref; Params = $params; Error = $problem; IsCatalogSetting = $isCatalogSetting }
    }

    # Recommendations that share a ref are one test of several settings. One without a usable ref stands alone.
    $groups = [ordered]@{}
    foreach ($item in @($parsed)) {
        $key = if ($item.Ref) { "ref:$($item.Ref)" } else { "entry:$($item.Entry)" }
        if (-not $groups.Contains($key)) { $groups[$key] = [System.Collections.Generic.List[object]]::new() }
        $groups[$key].Add($item)
    }

    # What may differ between the settings of one test; cspUrl is each setting's own page, and the first one is kept.
    $perSetting = 'SettingDefinitionId', 'SettingDisplayName', 'CategoryPath', 'Expected', 'CspUrl'
    $entries = foreach ($group in $groups.Values) {
        $first = $group[0]
        $problem = @($group | Where-Object Error | ForEach-Object { if ($_.Entry -eq $first.Entry) { $_.Error } else { "entry $($_.Entry): $($_.Error)" } }) -join '; '
        $params = $first.Params
        if ($group.Count -gt 1 -and -not $problem) {
            $numbers = @($group.Entry)
            $list = "$($numbers[0..($numbers.Count - 2)] -join ', ') and $($numbers[-1])"
            if (@($group | Where-Object { -not $_.IsCatalogSetting }).Count) { $problem = "ref $($first.Ref) is in entries $list; only settings catalog settings without children can share one test" }
            else {
                $names = @($group | ForEach-Object { $_.Params.Keys } | Select-Object -Unique | Where-Object { $_ -notin $perSetting })
                foreach ($name in $names) {
                    if (@($group | ForEach-Object { "$($_.Params[$name])" } | Select-Object -Unique).Count -le 1) { continue }
                    $field = @($testFields.Keys | Where-Object { $testFields[$_] -eq $name })
                    $field = if ($name -eq 'Operator') { 'rule.op' } elseif ($field.Count) { $field[0] } else { $name }
                    $problem = "entries $list differ in $field"
                    break
                }
            }
            if (-not $problem) {
                $params = @{} + $first.Params
                $params.SettingDefinitionId = [string[]]@($group | ForEach-Object { $_.Params.SettingDefinitionId })
                $unique = @($group | ForEach-Object { $_.Params.SettingDisplayName } | Where-Object { $_ } | Select-Object -Unique)
                $params.SettingDisplayName = $unique -join ', '
                $params.SettingPath = [string[]]@($group | ForEach-Object { if ($_.Params.CategoryPath) { "$($_.Params.CategoryPath) > $($_.Params.SettingDisplayName)" } else { [string]$_.Params.SettingDisplayName } })
                # The category the settings share, such as Energy Saver for the three power sources.
                $paths = @($group | ForEach-Object { , @([string]$_.Params.CategoryPath -split '\s*>\s*' | Where-Object { $_ }) })
                $shared = @()
                for ($i = 0; $i -lt $paths[0].Count; $i++) {
                    $part = $paths[0][$i]
                    if (@($paths | Where-Object { $_.Count -le $i -or $_[$i] -ne $part }).Count) { break }
                    $shared += $part
                }
                if ($shared.Count) { $params.CategoryPath = $shared -join ' > ' } else { $params.Remove('CategoryPath') }
                $expected = [string[]]@($group | ForEach-Object { @($_.Params.Expected) -join '|' })
                if (@($expected | Select-Object -Unique).Count -eq 1) { $expected = [string[]]@($expected[0]) }
                if (@($expected | Where-Object { $_ }).Count) { $params.Expected = $expected }
            }
        }
        [pscustomobject]@{ Entry = $first.Entry; Ref = $first.Ref; Params = $params; Error = $(if ($problem) { $problem } else { $null }) }
    }

    [pscustomobject]@{
        Pack    = [string]$definition['pack']
        Entries = @($entries)
        Skipped = [string[]]@($skipped)
    }
}
