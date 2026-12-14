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
    $json = @{ AsHashtable = $true; Depth = 30 }
    # Keeps text that looks like a date and time as text. PowerShell 7.4 has no such switch; there it is refused below.
    if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) { $json.DateKind = 'String' }
    try { $definition = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json @json }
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
        target         = 'type', 'id', 'odataType', 'property', 'category', 'name', 'ref', 'payloadType', 'key'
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
    # Anything else, such as a list or an object, would be written into the test as its type's name.
    $asText = {
        param($Value, $Field)
        if ($Value -is [datetime]) { throw "$Field looks like a date and time, which PowerShell 7.4 changes; use PowerShell 7.5 or later" }
        if ($Value -isnot [string] -and $Value -isnot [ValueType]) { throw "$Field must be one text, number or true/false" }
        if ($Value -is [bool]) { if ($Value) { 'true' } else { 'false' } }
        else { [System.Convert]::ToString($Value, [cultureinfo]::InvariantCulture) }
    }
    $readRule = {
        param($Rule)
        if ($null -eq $Rule) { throw 'there is no rule' }
        & $checkFields $Rule 'rule'
        $op = [string]$Rule['op']
        if ($op -cnotin @($operators.Keys)) { throw "rule op '$op' has no pack operator" }
        $values = @()
        if ($op -ne 'exists') {
            if ($null -ne $Rule['values']) {
                if ($op -cnotin $listOps) { throw "rule op '$op' takes one value, in 'value'" }
                $values = @(foreach ($value in $Rule['values']) { & $asText $value 'rule.values' })
            } elseif ($null -ne $Rule['value']) { $values = @(& $asText $Rule['value'] 'rule.value') }
        }
        # The test compares these as numbers, so one on anything else, such as a choice option id, could never pass.
        # A higher option is not always a stricter one either.
        $number = 0.0
        if ($op -cin 'atLeast', 'atMost', 'greaterThan', 'lessThan' -and -not [double]::TryParse("$values", [System.Globalization.NumberStyles]::Float, [cultureinfo]::InvariantCulture, [ref]$number)) {
            throw "rule op '$op' needs a number in 'value', not '$values'; list the allowed values with onlyFrom, or use equals"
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
        $isProfileSetting = $false
        try {
            # The ref is read first, so every error after it can name the recommendation.
            $target = $recommendation['target']
            $test = $recommendation['test']
            $type = if ($null -ne $target) { [string]$target['type'] } else { '' }
            $ref = $recommendation['ref']
            if ($null -eq $ref -and $type -ceq 'manual') { $ref = $target['ref'] }
            # JSON reads 1.10 as the number 1.1, so a number is refused rather than guessed at.
            if ($null -ne $ref -and $ref -isnot [string]) { throw "ref must be text, such as `"1.10`", not the number $ref" }
            & $checkFields $recommendation 'recommendation'
            & $checkFields $target 'target'
            & $checkFields $test 'test'
            if ($null -eq $target) { throw 'there is no target' }

            foreach ($field in $testFields.Keys) {
                if ($null -eq $test -or $null -eq $test[$field]) { continue }
                $text = [string](& $asText $test[$field] "test.$field")
                if ($text -ne '') { $params[$testFields[$field]] = $text }
            }
            if ($null -ne $test -and $null -ne $test['investigate']) {
                & $checkFields $test['investigate'] 'investigate'
                $params.InvestigateExpected = [string[]]@($test['investigate']['patterns'])
                $params.InvestigateReason = [string]$test['investigate']['reason']
            }
            foreach ($flag in @{ namedByChild = 'NamedByChild'; replace = 'Replace' }.GetEnumerator()) {
                if ($null -eq $test -or $null -eq $test[$flag.Key]) { continue }
                # The text "false" would count as true.
                if ($test[$flag.Key] -isnot [bool]) { throw "test.$($flag.Key) must be true or false, without quotes" }
                if ($test[$flag.Key]) { $params[$flag.Value] = [switch]$true }
            }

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
                'customProfile' { $params.Source = 'customProfile' }
                'manual' {
                    if (-not $params.SkipReason) { throw 'a manual target needs test.skipReason' }
                    $params.SettingDisplayName = [string]$target['name']
                    $params.ValueDisplayName = [string](& $asText $recommendation['rule']['value'] 'rule.value')
                    if (-not $params.Area) { $params.Area = [string]$target['category'] }
                }
                default { throw "target type '$type' is not known" }
            }

            if ($type -ceq 'customProfile') {
                # One setting of a macOS custom configuration profile: a payload type, a key (or the path to a value
                # inside a dictionary or list) and the rule.
                $payloadType = [string]$target['payloadType']
                if (-not $payloadType) { throw 'a customProfile target needs a payloadType' }
                $key = @(foreach ($part in @($target['key'])) { [string](& $asText $part 'target.key') })
                if (-not $key.Count -or @($key | Where-Object { $_ -eq '' }).Count) { throw 'a customProfile target needs a key: one name, or a list of names' }
                if (@($key | Where-Object { $_.Contains('/') }).Count) { throw "key name '$($key -join ', ')' holds a /, which the test reads as a step into a dictionary; write the path as a list" }
                if ($null -eq $recommendation['rule']) { throw 'a customProfile target needs a rule' }
                if (@($recommendation['children'] | Where-Object { $null -ne $_ }).Count) { throw 'a customProfile target has no children; give each key its own entry with the same ref' }
                $rule = & $readRule $recommendation['rule']
                if ($rule.Operator -ne 'exists' -and -not @($rule.Values | Where-Object { $_ -ne '' }).Count) { throw 'there is no rule value' }
                if ($rule.Operator -in 'in', 'notIn', 'contains' -and @($rule.Values | Where-Object { $_.Contains('|') }).Count) { throw "a list value holds a |, which separates values in the test" }
                $params.Operator = $rule.Operator
                $params.ProfileSetting = [hashtable[]]@(@{ PayloadType = $payloadType; Key = [string[]]$key; Operator = $rule.Operator; Expected = [string[]]@($rule.Values) })
            } elseif ($null -ne $target['payloadType'] -or $null -ne $target['key']) {
                throw "payloadType and key are for a customProfile target, not $type"
            }

            if ($type -cnotin 'manual', 'customProfile' -and $null -ne $recommendation['rule']) {
                $rule = & $readRule $recommendation['rule']
                $params.Operator = $rule.Operator
                if ($rule.Values.Count) { $params.Expected = [string[]]$rule.Values }
            }

            $children = @($recommendation['children'] | Where-Object { $null -ne $_ })
            if ($children.Count) {
                $read = @(foreach ($child in $children) {
                        & $checkFields $child 'child'
                        if ($null -eq $child['rule']) { throw "child $($child['id']) needs a rule" }
                        $childRule = & $readRule $child['rule']
                        # There is no policy to fill these from, and the title and .md would be left with gaps.
                        if (-not $child['name']) { throw "child $($child['id']) needs a name" }
                        if (-not $child['valueName'] -and $childRule.Operator -ne 'exists') { throw "child $($child['id']) needs a valueName" }
                        [pscustomobject]@{ Id = [string]$child['id']; Operator = $childRule.Operator; Expected = $childRule.Values -join '|'; Name = [string]$child['name']; ValueName = [string]$child['valueName'] }
                    })
                $params.ChildSettingDefinitionId = [string[]]@($read.Id)
                $params.ChildOperator = [string[]]@($read.Operator)
                $params.ChildExpected = [string[]]@($read.Expected)
                $params.ChildDisplayName = [string[]]@($read.Name)
                $params.ChildValueDisplayName = [string[]]@($read.ValueName)
            }
            $isCatalogSetting = $type -ceq 'settingsCatalog' -and -not $children.Count
            $isProfileSetting = $type -ceq 'customProfile'
        } catch { $problem = $_.Exception.Message }

        if (-not $problem -and -not $ref) {
            $name = @($params.SettingDisplayName, $params.SettingDefinitionId, $params.Property | Where-Object { $_ })[0]
            $skipped.Add("entry $index ($name)")
            continue
        }
        if ($ref) { $params.Recommendation = [string]$ref }
        [pscustomobject]@{ Entry = $index; Ref = [string]$ref; Params = $params; Error = $problem; IsCatalogSetting = $isCatalogSetting; IsProfileSetting = $isProfileSetting }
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
        $profileGroup = @($group | Where-Object IsProfileSetting).Count -eq $group.Count
        if ($group.Count -gt 1 -and -not $problem) {
            $numbers = @($group.Entry)
            $list = "$($numbers[0..($numbers.Count - 2)] -join ', ') and $($numbers[-1])"
            # What each entry checks: a settings catalog id, or a payload type and key.
            $repeated = @($group | Group-Object { if ($profileGroup) { "$($_.Params.ProfileSetting[0].PayloadType) $($_.Params.ProfileSetting[0].Key -join '/')" } else { "$($_.Params.SettingDefinitionId)" } } | Where-Object Count -GT 1)
            $empty = @($group | Where-Object { -not $profileGroup -and $_.Params.Operator -ne 'exists' -and -not @($_.Params.Expected | Where-Object { $_ }).Count })
            if (-not $profileGroup -and @($group | Where-Object { -not $_.IsCatalogSetting }).Count) { $problem = "ref $($first.Ref) is in entries $list; only settings catalog settings without children can share one test, or only customProfile settings" }
            elseif ($repeated.Count) { $problem = "entries $list repeat target $($repeated[0].Name); each entry of a shared ref checks its own setting" }
            elseif ($empty.Count) { $problem = "entry $($empty[0].Entry) has no rule value" }
            else {
                # Each custom profile setting has its own operator, and the test's name and value describe all of them.
                $own = if ($profileGroup) { 'ProfileSetting', 'Operator', 'CspUrl' } else { $perSetting }
                $names = @($group | ForEach-Object { $_.Params.Keys } | Select-Object -Unique | Where-Object { $_ -notin $own })
                foreach ($name in $names) {
                    if (@($group | ForEach-Object { "$($_.Params[$name])" } | Select-Object -Unique).Count -le 1) { continue }
                    $field = @($testFields.Keys | Where-Object { $testFields[$_] -eq $name })
                    $field = if ($name -eq 'Operator') { 'rule.op' } elseif ($field.Count) { $field[0] } else { $name }
                    $problem = "entries $list differ in $field"
                    break
                }
            }
            if (-not $problem -and $profileGroup) {
                $params = @{} + $first.Params
                $params.ProfileSetting = [hashtable[]]@($group | ForEach-Object { $_.Params.ProfileSetting })
            } elseif (-not $problem) {
                $params = @{} + $first.Params
                $params.SettingDefinitionId = [string[]]@($group | ForEach-Object { $_.Params.SettingDefinitionId })
                $unique = @($group | ForEach-Object { $_.Params.SettingDisplayName } | Where-Object { $_ } | Select-Object -Unique)
                $params.SettingDisplayName = $unique -join ', '
                $params.SettingPath = [string[]]@($group | ForEach-Object { if ($_.Params.CategoryPath) { "$($_.Params.CategoryPath) > $($_.Params.SettingDisplayName)" } else { [string]$_.Params.SettingDisplayName } })
                # The category the settings share, such as Energy Saver for the three power sources.
                $shared = Get-JLSharedCategoryPath -Path @($group | ForEach-Object { [string]$_.Params.CategoryPath })
                if ($shared) { $params.CategoryPath = $shared } else { $params.Remove('CategoryPath') }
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
