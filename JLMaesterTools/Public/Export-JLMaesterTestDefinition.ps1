function Export-JLMaesterTestDefinition {
    <#
    .SYNOPSIS
        Writes a JSON definition for New-JLMaesterTest -Path from the policies in the tenant, with every ref filled in
        and every severity left for you to fill in. Read-only in the tenant.

    .DESCRIPTION
        Reads the settings catalog policies, device configuration profiles (Device Restrictions, Device Features, ...)
        and compliance policies whose name matches -PolicyName and writes one recommendation each, in EndpointBaseline's
        baseline format with a 'test' block:

        - a setting, checked alone;
        - one more for each setting the policies configure under it, at any depth: 'children' lists the chain from the
          child of the setting down to that one, all checked in the same policy, with test.namedByChild. To check
          settings together instead, move them into one entry's 'children' and remove test.namedByChild;
        - a list (such as a user right's accounts) with the rule op onlyFrom, so every configured value must be one of
          them. Change it to includes when the benchmark says the list must include them;
        - a configured property of a profile or compliance policy, named after the Graph property.

        Every ref is Category.Number, such as Firewall.3, whatever the baseline: the last level of the category path
        without spaces or a trailing 'settings' (General when there is none), numbered in the order written, after the
        highest number the pack's framework file already has for that category.

        Fill in test.severity. Delete the entries you don't want tests for. The file is yours to keep and edit, so an
        existing one is replaced only with -Force.

        A setting that several policies set differently is written once, with the first value, and a warning names the
        others.

        Needs a Microsoft Graph connection (Connect-Maester or Connect-MgGraph) with
        DeviceManagementConfiguration.Read.All.

    .PARAMETER PolicyName
        The policy names, or wildcards such as 'W11_D_CISBL_*'. Written to the file's 'policies'.

    .PARAMETER Pack
        The pack folder the tests go in. Its framework file gives the benchmark name and version, and the settings it
        already tests are left out.

    .PARAMETER BaselineId
        The baseline's id in EndpointBaseline's tools/baselines.json, such as cis-win11-l1.

    .PARAMETER Path
        The file to write. Defaults to definitions\<Pack>.json in the packs repository.

    .PARAMETER Force
        Replace an existing file, including everything you filled into it.

    .EXAMPLE
        Export-JLMaesterTestDefinition -PolicyName 'W11_D_CISL1_*' -Pack cis-win11-intune-l1 -BaselineId cis-win11-l1

        Writes definitions\cis-win11-intune-l1.json with the settings the pack does not test yet.

    .EXAMPLE
        Export-JLMaesterTestDefinition -PolicyName 'IOS26_D_CISL1_*' -Pack cis-ios-intune-l1 -BaselineId cis-ios-l1 -WhatIf

        Reads the policies and reports how many entries it would write.

    .EXAMPLE
        Export-JLMaesterTestDefinition -PolicyName 'W11_D_CISBL_*', 'W11_U_CISBL_*' -Pack cis-win11-intune-bl -BaselineId cis-win11-bl -Path .\bl.json -Force

        Reads device and user policies into one file, replacing it.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [string[]] $PolicyName,
        [Parameter(Mandatory)] [string] $Pack,
        [Parameter(Mandatory)] [string] $BaselineId,
        [string] $Path,
        [string] $RepoPath = (Get-Location).Path,
        [switch] $Force
    )

    $ErrorActionPreference = 'Stop'
    $repo = Resolve-JLPacksRepo -RepoPath $RepoPath
    $info = Resolve-JLPack -Repo $repo -Pack $Pack
    if (-not $Path) { $Path = Join-Path $repo "definitions/$Pack.json" }
    # .NET writes the file, which would take a relative path from the process folder, not the current location.
    $Path = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($Path)
    if ((Test-Path -LiteralPath $Path) -and -not $Force) { throw "$Path already exists; pass -Force to replace it, with everything you filled into it." }

    # What the pack already tests
    $tested = @{}
    $testedProperties = @{}
    foreach ($file in @(Get-ChildItem -LiteralPath (Join-Path $info.Path 'tests') -Filter 'Test.*.ps1')) {
        $text = Get-Content -LiteralPath $file.FullName -Raw
        $property = [regex]::Match($text, "(?m)^\s*\[string\]\s*\`$Property\s*=\s*'((?:[^']|'')*)'").Groups[1].Value
        if ($property) {
            $policyType = [regex]::Match($text, "(?m)^\s*\[string\]\s*\`$ODataType\s*=\s*'((?:[^']|'')*)'").Groups[1].Value
            $testedProperties["$policyType|$property"] = $true
            continue
        }
        # One setting ([string]), or several that one test checks each on its own ([string[]]).
        $settingLine = [regex]::Match($text, "(?m)^\s*\[string(\[\])?\]\s*\`$SettingDefinitionId\s*=\s*(.+)$").Groups[2].Value
        $settings = @([regex]::Matches($settingLine, "'((?:[^']|'')*)'") | ForEach-Object { $_.Groups[1].Value.Replace("''", "'") } | Where-Object { $_ })
        if (-not $settings.Count) { continue }
        $childLine = [regex]::Match($text, "(?m)^\s*\[string\[\]\]\s*\`$ChildSettingDefinitionId\s*=\s*(.+)$").Groups[1].Value
        $children = @([regex]::Matches($childLine, "'([^']*)'") | ForEach-Object { $_.Groups[1].Value } | Where-Object { $_ })
        foreach ($setting in $settings) {
            if (-not $tested.ContainsKey($setting)) { $tested[$setting] = [System.Collections.Generic.List[object]]::new() }
            $tested[$setting].Add($children)
        }
    }

    # The settings and their children
    # Find-JLIntuneSetting warns when no settings catalog policy has the name, but the policies may be of the other kinds.
    $found = @(foreach ($name in $PolicyName) { Find-JLIntuneSetting -PolicyName $name -WarningAction SilentlyContinue })
    $profileSettings = @(foreach ($name in $PolicyName) { Get-JLIntuneProfileSetting -PolicyName $name })
    if ($found.Count -eq 0 -and $profileSettings.Count -eq 0) { throw "No setting found in the policies named like '$($PolicyName -join "', '")'." }

    $valueOf = {
        param($Setting)
        $values = @($Setting.Value | Where-Object { $_ -ne '' } | Select-Object -Unique)
        $labels = @($values | ForEach-Object {
                $v = $_
                $option = $Setting.Options | Where-Object ItemId -EQ $v | Select-Object -First 1
                if ($option) { $option.DisplayName } else { $v }
            })
        [pscustomobject]@{ Values = $values; Labels = $labels }
    }
    # Several values: every configured value must be one of them.
    $ruleOf = {
        param([string[]] $Values)
        if ($Values.Count -gt 1) { [ordered]@{ op = 'onlyFrom'; values = @($Values) } }
        else { [ordered]@{ op = 'equals'; value = [string]$Values[0] } }
    }

    # Put in the order the policy lists them.
    $inOrder = {
        param($Items, $Property)
        $order = [System.Collections.Generic.List[string]]::new()
        $map = @{}
        foreach ($item in @($Items)) {
            $k = [string]$item.$Property
            if (-not $map.ContainsKey($k)) { $map[$k] = [System.Collections.Generic.List[object]]::new(); $order.Add($k) }
            $map[$k].Add($item)
        }
        foreach ($k in $order) { [pscustomobject]@{ Name = $k; Group = $map[$k].ToArray() } }
    }

    $recommendations = [System.Collections.Generic.List[object]]::new()
    $seen = @{}
    $newEntry = {
        param($Setting, $Value, $Children, [switch] $NamedByChild)
        $test = [ordered]@{ severity = $null; name = ConvertTo-JLDisplayName -Text $Setting.DisplayName; valueName = $Value.Labels -join ', ' }
        if ($Setting.CategoryPath) { $test.categoryPath = $Setting.CategoryPath }
        $platform = Get-JLPlatform -Text $Setting.Platform
        if ($platform) { $test.platform = $platform }
        if (@($Setting.InfoUrls).Count) { $test.cspUrl = [string]@($Setting.InfoUrls)[0] }
        if ([string]$Setting.TemplateFamily -like 'endpointSecurity*') { $test.feature = 'Endpoint security' }
        if ($NamedByChild) { $test.namedByChild = $true }
        $entry = [ordered]@{
            ref    = $null
            target = [ordered]@{ type = 'settingsCatalog'; id = $Setting.SettingDefinitionId }
            rule   = & $ruleOf $Value.Values
        }
        if (@($Children).Count) { $entry.children = @($Children) }
        $entry.test = $test
        $entry
    }

    foreach ($policyGroup in @(& $inOrder $found PolicyId)) {
        $settings = @($policyGroup.Group)
        $byId = @{}
        foreach ($s in $settings) { if (-not $byId.ContainsKey($s.SettingDefinitionId)) { $byId[$s.SettingDefinitionId] = $s } }
        # The nearest parent with a value: a group setting (such as the entries of Hardened UNC Paths) has none,
        # so its entries belong to the setting above it, or stand alone at the top.
        $ownerOf = {
            param($Setting)
            $parent = $Setting.ParentSettingDefinitionId
            # Any depth; an id already passed would mean a loop.
            $passed = @{}
            while ($parent -and -not $passed.ContainsKey($parent)) {
                $passed[$parent] = $true
                if ($byId.ContainsKey($parent) -and @($byId[$parent].Value).Count) { return $parent }
                $parent = if ($byId.ContainsKey($parent)) { $byId[$parent].ParentSettingDefinitionId } else { '' }
            }
            ''
        }
        $valued = @($settings | Where-Object { @($_.Value).Count })
        $owners = @{}
        foreach ($s in $valued) { $owners[$s.SettingDefinitionId] = & $ownerOf $s }

        foreach ($top in @(& $inOrder @($valued | Where-Object { -not $owners[$_.SettingDefinitionId] }) SettingDefinitionId)) {
            $setting = $top.Group[0]
            $id = $setting.SettingDefinitionId
            if ($seen.ContainsKey($id)) { continue }
            $seen[$id] = $true
            # Every setting below this one, depth first in the order the policy lists them, each with the chain of
            # children from this setting down to it. Every row of a list child (one per entry of a group collection) is
            # one child with all its values.
            $nodes = [System.Collections.Generic.List[object]]::new()
            $walked = @{ $id = $true }
            $walk = {
                param([string] $Parent, [object[]] $Chain)
                foreach ($group in @(& $inOrder @($valued | Where-Object { $owners[$_.SettingDefinitionId] -eq $Parent }) SettingDefinitionId)) {
                    if ($walked.ContainsKey($group.Name)) { continue }
                    $walked[$group.Name] = $true
                    $child = $group.Group[0]
                    $merged = [pscustomobject]@{ Value = @($group.Group | ForEach-Object { $_.Value }); Options = $child.Options }
                    $childValue = & $valueOf $merged
                    $item = [ordered]@{ id = $group.Name; rule = & $ruleOf $childValue.Values; name = $(if ($child.DisplayName) { ConvertTo-JLDisplayName -Text $child.DisplayName } else { $group.Name }); valueName = $childValue.Labels -join ', ' }
                    $path = @($Chain) + $item
                    $nodes.Add([pscustomobject]@{ Id = $group.Name; Parent = $Parent; Chain = $path })
                    & $walk $group.Name $path
                }
            }
            & $walk $id @()

            # A test covers the deepest setting of each chain it checks, not the settings above it, which have their own
            # entries. A test of several branches with every setting below this one covers them all.
            $done = @()
            if ($tested.ContainsKey($id)) { $done = $tested[$id].ToArray() }
            $leaves = @($nodes | Where-Object { $_.Id -notin @($nodes | ForEach-Object { $_.Parent }) })
            $direct = @($nodes | Where-Object Parent -EQ $id | ForEach-Object { $_.Id })
            $deeper = @($nodes | Where-Object Parent -NE $id | ForEach-Object { $_.Id })
            $settingTested = $false
            $childTested = @{}
            foreach ($list in $done) {
                $names = @($list)
                if ($names.Count -eq 0) { $settingTested = $true; continue }
                if ($leaves.Count -gt 1 -and @($nodes | Where-Object { $_.Id -notin $names }).Count -eq 0) {
                    $settingTested = $true
                    foreach ($c in $names) { $childTested[$c] = $true }
                    continue
                }
                if ($direct.Count -and @($direct | Where-Object { $_ -notin $names }).Count -eq 0 -and @($deeper | Where-Object { $_ -in $names }).Count -eq 0) { $settingTested = $true }
                $above = @($nodes | Where-Object { $_.Id -in $names } | ForEach-Object { $_.Parent })
                foreach ($c in $names) { if ($c -notin $above) { $childTested[$c] = $true } }
            }

            $value = & $valueOf $setting
            # The setting alone, then one entry per setting below it, so a failing test names the one that is wrong.
            if (-not $settingTested) { $recommendations.Add((& $newEntry $setting $value @())) }
            foreach ($node in @($nodes | Where-Object { -not $childTested.ContainsKey($_.Id) })) {
                $recommendations.Add((& $newEntry $setting $value $node.Chain -NamedByChild))
            }
        }
    }

    # Configuration profiles and compliance policies: a property of a policy type is written once, like a setting.
    $hasCompliance = $false
    foreach ($setting in $profileSettings) {
        $key = "$($setting.ODataType)|$($setting.Property)"
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        if ($testedProperties.ContainsKey($key)) { continue }
        if ($setting.Source -eq 'compliance') { $hasCompliance = $true }
        $recommendations.Add([ordered]@{
                ref    = $null
                # EndpointBaseline writes the type without '#'.
                target = [ordered]@{ type = 'deviceConfiguration'; odataType = $setting.ODataType.TrimStart('#'); property = $setting.Property }
                rule   = & $ruleOf @($setting.Value)
                test   = [ordered]@{ severity = $null; name = $setting.Property; valueName = $setting.ValueDisplayName; categoryPath = $setting.CategoryPath }
            })
    }

    # A setting several policies set differently is written once, with the first policy's value: say so.
    $valuesOf = @{}
    $addValue = {
        param($Key, $Policy, [string[]] $Values, $Label)
        if (-not $valuesOf.ContainsKey($Key)) { $valuesOf[$Key] = [ordered]@{} }
        $value = @($Values | Sort-Object -Unique) -join '|'
        if (-not $valuesOf[$Key].Contains($value)) { $valuesOf[$Key][$value] = "$Label ($Policy)" }
    }
    foreach ($group in @($found | Group-Object PolicyId, SettingDefinitionId)) {
        $rows = @($group.Group)
        $values = @($rows | ForEach-Object { $_.Value } | Where-Object { $_ -ne '' })
        if ($values.Count) { & $addValue $rows[0].SettingDefinitionId $rows[0].PolicyName $values (@($rows | ForEach-Object { $_.ValueDisplayName } | Select-Object -Unique) -join ', ') }
    }
    foreach ($setting in $profileSettings) { & $addValue "$($setting.ODataType.TrimStart('#'))|$($setting.Property)" $setting.PolicyName @($setting.Value) $setting.ValueDisplayName }
    $warned = @{}
    foreach ($recommendation in $recommendations) {
        $target = $recommendation.target
        $checked = @([pscustomobject]@{ Key = $(if ($target.type -eq 'settingsCatalog') { $target.id } else { "$($target.odataType)|$($target.property)" }); Name = $recommendation.test.name })
        $checked += @($recommendation.children | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Key = $_.id; Name = $_.name } })
        foreach ($item in $checked) {
            if ($warned.ContainsKey($item.Key) -or -not $valuesOf.ContainsKey($item.Key) -or $valuesOf[$item.Key].Count -lt 2) { continue }
            $warned[$item.Key] = $true
            Write-Warning "'$($item.Name)' is set differently: $(@($valuesOf[$item.Key].Values) -join '; '). The definition has the first value; check it."
        }
    }

    # Category.Number, continuing after what the pack already numbers so a later export cannot reuse a ref.
    $lastNumber = @{}
    foreach ($requirement in @($info.Framework.Requirements)) {
        if ([string]$requirement.Id -match '^(.+)\.(\d{1,9})$') {
            $lastNumber[$Matches[1]] = [Math]::Max([int]$lastNumber[$Matches[1]], [int]$Matches[2])
        }
    }
    foreach ($recommendation in $recommendations) {
        $leaf = @([string]$recommendation.test.categoryPath -split '>')[-1] -replace '\s+settings\s*$', ''
        $category = if ($leaf -match '[A-Za-z0-9]') { ConvertTo-JLPascalCase -Text $leaf } else { 'General' }
        $lastNumber[$category] = [int]$lastNumber[$category] + 1
        $recommendation.ref = "$category.$($lastNumber[$category])"
    }

    $definition = [ordered]@{
        schemaVersion = 1
        baseline      = [ordered]@{
            id        = $BaselineId
            name      = [string]$info.Framework.Name -replace '\s*\([^)]*\)\s*$', ''
            version   = [string]$info.Framework.Version
            sourceUrl = $null
            license   = $null
            retrieved = [datetime]::Now.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture)
        }
        pack          = $Pack
        policies      = @($PolicyName)
    }
    if ($hasCompliance) { $definition.compliancePolicies = @($PolicyName) }
    $definition.recommendations = $recommendations.ToArray()

    if ($PSCmdlet.ShouldProcess($Path, "Write $($recommendations.Count) recommendation(s)")) {
        Write-JLTextFile -Path $Path -Text (ConvertTo-Json -InputObject $definition -Depth 20)
    }
    [pscustomobject]@{ Path = $Path; Entries = $recommendations.Count; Settings = $seen.Count }
}
