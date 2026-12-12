function New-JLMaesterTest {
    <#
    .SYNOPSIS
        Adds a setting test to a pack: Test.<ID>.ps1 and .md, the framework requirement, the README row, the CHANGELOG
        line and, when the pack's current version is already released, a version bump.
    .DESCRIPTION
        The test ID is MP.<pack Code>.<number>: tests are numbered in the order they are added (001, 002, ...), the
        next free number in the pack. The recommendation is in the test's Control (the framework requirement) and in
        the .md. The .ps1 follows the repository's template: what the test checks in param() with the recommendation's
        values as defaults, the operator as a literal, and a body that calls the shared helper Test-JlIntuneSetting.
        The title is '<setting> is set to <value>' and the function is named after the setting definition id. The .md
        opens with a Description section: -Description, which you write in your own words (never paste benchmark text),
        then '<benchmark>, recommendation <n> (Level <n>).' and what passes; then remediation steps and links.

        With -FromPolicy the setting definition id, display name, category, platform and value are read from a settings
        catalog policy in the connected tenant (Find-JLIntuneSetting); pass -ValueDisplayName to require another option
        than the one that policy sets.

        After writing, Get-MtTest and Test-MtPack must accept the pack; otherwise every change is undone. -WhatIf
        writes nothing and returns both drafts in Ps1 and Markdown, to review before writing.
    .PARAMETER Path
        A JSON definition with one test per recommendation, as Export-JLMaesterTestDefinition writes it: EndpointBaseline's
        baseline format with a 'test' block (severity, description, name, valueName, ...). Parameters passed with -Path
        are defaults for every entry and an entry's values override them, except -Pack, which overrides the file's
        'pack'. Entries that share a ref are one test of several settings. An entry without a ref is skipped and listed
        in a warning. All or nothing: every entry is drafted first, and if any fails nothing is written. Get-MtTest and
        Test-MtPack then run once; if they reject the result, every file is put back. With -WhatIf it returns every
        draft. The tenant is not read: the file is the definition.
    .PARAMETER Pack
        The pack folder, such as cis-win11-intune-l1.
    .PARAMETER Recommendation
        The recommendation number as the benchmark writes it, such as 1.1 or 18.4.1. It links the test to the
        framework requirement (Control) and is named in the .md's Description section; the test ID is a number.
    .PARAMETER Description
        What the setting does and why it matters, in your own words (markdown). The first paragraph of the .md's
        Description section, before the recommendation line. Optional.
    .PARAMETER SettingDisplayName
        The setting's name as Intune shows it, such as 'Allow Cortana Above Lock'. With -FromPolicy it may be a
        wildcard that picks the setting.
    .PARAMETER Source
        Where the setting lives: settingsCatalog (the default), compliance or deviceConfiguration with -ODataType and
        -Property, or tenantSetting with -Property: the tenant's Compliance policy settings, such as secureByDefault
        and deviceComplianceCheckinThresholdDays, which apply to every device.
    .PARAMETER Property
        The property to check, dots for nested, name[key=value] to keep the items of a list that match. A compliance
        policy's Mark device noncompliant, in hours, is
        scheduledActionsForRule.scheduledActionConfigurations[actionType=block].gracePeriodHours.
    .PARAMETER SettingDefinitionId
        The settings catalog setting definition id. With -FromPolicy, several when one recommendation needs each of
        them, such as the same timer under Desktop Power, Laptop Battery Power and Laptop Power (in a definition, entries
        that share a ref): one test that passes only when every one passes on its own, without child settings. Their
        names and categories come from the policy; -SettingDisplayName names them in the title.
    .PARAMETER ValueDisplayName
        The required value's label, such as 'Block'. With -FromPolicy it picks the option by label (of every setting,
        when there are several).
    .PARAMETER Expected
        The required value: the option id for a choice setting (..._0), the value for others. Several for in/notIn.
        With several settings: one value for all of them (such as a match pattern) or one per setting in the same
        order, a setting's values for in, notIn and contains separated by '|'.
    .PARAMETER ChildSettingDefinitionId
        Child settings that must also be set, in the same policy (such as the options under an Administrative
        Templates setting's Enabled). With -FromPolicy, every child the policy configures under the setting is
        checked unless -NoChildren is set; -ChildSettingDefinitionId alone picks which of them, with their values and
        names from the policy. Use that for a parent with several children that the benchmark numbers separately,
        such as Configure RPC connection settings; the title and function then name the parent and the child:
        '<setting>: <child> is set to Enabled: <child value>'; -ChildExpected, -ChildDisplayName and
        -ChildValueDisplayName given with it replace the policy's values and names. Without -FromPolicy, pairs with
        -ChildExpected, -ChildDisplayName and -ChildValueDisplayName, in the same order.
    .PARAMETER ChildExpected
        The value each child setting requires (the option id for a choice setting), compared with -ChildOperator (eq
        when left out).
    .PARAMETER ChildDisplayName
        Each child setting's name as Intune shows it, such as 'Configure MrxSmb10 driver'.
    .PARAMETER ChildValueDisplayName
        Each child's required value label, such as 'Disable driver (recommended)'. Added to the title after the
        setting's value: '<setting> is set to Enabled: Disable driver (recommended)'.
    .PARAMETER ChildOperator
        How each child setting is compared, in the same order as the children: eq when left out. ge for a size 'or
        greater', in for one of several values (separated by '|' in -ChildExpected), exists for any value (no -ChildExpected needed). With -FromPolicy, -ChildDisplayName and
        -ChildValueDisplayName replace the policy's names in the title and .md, such as '32,768 or more'.
    .PARAMETER NoChildren
        With -FromPolicy, check only the setting, not the children the policy configures under it.
    .PARAMETER InvestigateExpected
        One setting only: regular expressions (case-insensitive) for values the recommendation asks for only in some
        cases, such as the domain groups of a STIG user right that only domain-joined devices have. When the test
        passes but a pattern matches none of the passing policies' values, the result is Investigate instead of Passed;
        a failing test still fails. Needs -InvestigateReason.
    .PARAMETER InvestigateReason
        With -InvestigateExpected: why a missing value needs a look rather than a fail, shown with the result and in
        the .md.
    .PARAMETER Replace
        Rewrites the test that already checks -Recommendation, under the same ID: its files, README row and CHANGELOG
        line (the framework requirement stays). -Severity and -Description default to the old test's.
    .PARAMETER Level
        The requirement's level fact, such as L1. Defaults to the framework file's Level, or the level every existing
        requirement shares.
    .PARAMETER Product
        The product the Maester report groups the test under (its Category). Defaults to Product in the pack's
        framework file, such as Intune.
    .PARAMETER Feature
        The Intune feature the setting is in, as Maester's own Intune tests name it. Defaults to where the setting
        lives: Device configuration for settingsCatalog and deviceConfiguration (Endpoint security when -FromPolicy
        reads it from an Endpoint security policy), Device compliance for compliance, Tenant administration for
        tenantSetting, and Device configuration for a -SkipReason test.
    .PARAMETER Area
        The section the setting is in, such as Above Lock; the report filters on it. Defaults to the setting's own
        Intune category, the last level of its category path (-CategoryPath, or read by -FromPolicy): Sleep Settings
        for Administrative Templates > System > Power Management > Sleep Settings. The .md names the whole path. Pass
        it when the test has no category path (compliance and deviceConfiguration sources).

    .PARAMETER SkipReason
        Writes a test that is always skipped, with this reason, for a recommendation no Intune policy setting can show,
        such as a service set by a script. It needs -SettingDisplayName, -ValueDisplayName and -Area, and takes no
        setting (-FromPolicy, -SettingDefinitionId, -Expected, ...). The test still links to its recommendation, so
        the report lists it as skipped.
    .PARAMETER NoVersionBump
        Do not bump the pack version even when its current version is released.
    .EXAMPLE
        New-JLMaesterTest -Pack cis-win11-intune-l1 -Recommendation 1.1 -Severity High `
            -FromPolicy 'W11_D_CISL1_*' -SettingDisplayName 'Allow Cortana Above Lock' -ValueDisplayName Block `
            -Description 'Cortana should not answer voice requests while the device is locked.' -WhatIf

        Takes Area from the setting's Intune category, Product from the framework file and Feature from the source
        (Device configuration), then returns both
        drafts without writing.
    .EXAMPLE
        New-JLMaesterTest -Path .\definitions\cis-win11-intune-l1.json -WhatIf

        Drafts one test per recommendation of the definition and writes nothing. Without -WhatIf it writes them all,
        or none.
    .EXAMPLE
        New-JLMaesterTest -Pack cis-win11-intune-l1 -Recommendation 1.1 -Severity High -Platform windows10 -Area 'Above Lock' `
            -SettingDefinitionId device_vendor_msft_policy_config_abovelock_allowcortanaabovelock `
            -Expected device_vendor_msft_policy_config_abovelock_allowcortanaabovelock_0 `
            -SettingDisplayName 'Allow Cortana Above Lock' -ValueDisplayName Block -CategoryPath 'Above Lock' `
            -Description 'Cortana should not answer voice requests while the device is locked.'
    #>
    [CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Single')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Definition')] [string] $Path,
        [Parameter(Mandatory, ParameterSetName = 'Single')] [Parameter(ParameterSetName = 'Definition')] [string] $Pack,
        [Parameter(Mandatory, ParameterSetName = 'Single')] [ValidatePattern('^[A-Za-z0-9]+([.-][A-Za-z0-9]+)*$')] [string] $Recommendation,
        # Required, except with -Replace (the old test's); checked in the body so -Replace can leave it out.
        [ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info')] [string] $Severity,
        [string] $Description,
        [ValidateSet('settingsCatalog', 'compliance', 'deviceConfiguration', 'tenantSetting', 'customProfile')] [string] $Source = 'settingsCatalog',
        [string[]] $SettingDefinitionId = @(),
        [string] $Platform,
        [string] $Property,
        [string] $ODataType,
        [string[]] $Expected,
        [ValidateSet('eq', 'ne', 'gt', 'ge', 'lt', 'le', 'in', 'notIn', 'contains', 'match', 'exists')] [string] $Operator = 'eq',
        [string] $SettingDisplayName,
        [string] $ValueDisplayName,
        [string] $CategoryPath,
        [string] $FromPolicy,
        [string[]] $ChildSettingDefinitionId = @(),
        [string[]] $ChildExpected = @(),
        [string[]] $ChildDisplayName = @(),
        [string[]] $ChildValueDisplayName = @(),
        [ValidateSet('eq', 'ne', 'gt', 'ge', 'lt', 'le', 'in', 'notIn', 'contains', 'match', 'exists')] [string[]] $ChildOperator = @(),
        [switch] $NoChildren,
        [string[]] $InvestigateExpected = @(),
        [string] $InvestigateReason,
        [Parameter(ParameterSetName = 'Single')] [switch] $Replace,
        [string] $Level,
        [string] $Title,
        [ValidatePattern('^Test-[A-Za-z][A-Za-z0-9]*$')] [string] $FunctionName,
        [ValidateLength(1, 40)] [string] $Product,
        [ValidateLength(1, 60)] [string] $Feature,
        [ValidateLength(1, 60)] [string] $Area,
        [string] $Remediation,
        [string] $CspUrl,
        [string] $CspTitle,
        [string] $Author = 'Pacers31Colts18',
        [string] $SkipReason,
        [switch] $NoVersionBump,
        [string] $RepoPath = (Get-Location).Path,
        # From a definition: the title and function name the child (test.namedByChild), as picking one with
        # -FromPolicy does.
        [Parameter(DontShow, ParameterSetName = 'Single')] [switch] $NamedByChild,
        # From a definition: each of several -SettingDefinitionId as the .md names it, in place of -FromPolicy.
        [Parameter(DontShow, ParameterSetName = 'Single')] [string[]] $SettingPath = @(),
        # From a definition (target type customProfile): each setting's PayloadType, Key, Operator and Expected.
        [Parameter(DontShow, ParameterSetName = 'Single')] [hashtable[]] $ProfileSetting = @(),
        # Used by the -Path run: return the draft, numbered this (0 with -Replace, which keeps the test's number),
        # without writing. Its drafts are not on disk yet, so it can't take the next free number itself.
        [Parameter(DontShow, ParameterSetName = 'Single')] [ValidateRange(0, 999999)] [int] $DraftNumber
    )

    $ErrorActionPreference = 'Stop'
    Assert-JLMaester
    if ($PSCmdlet.ParameterSetName -eq 'Definition') {
        foreach ($name in 'FromPolicy', 'NoChildren') {
            if ($PSBoundParameters.ContainsKey($name)) { throw "-Path builds from the file alone, with the children it lists; leave out -$name." }
        }
        $defaults = @{}
        $runOnly = @('Path', 'RepoPath', 'WhatIf', 'Confirm') + [System.Management.Automation.PSCmdlet]::CommonParameters
        foreach ($key in $PSBoundParameters.Keys) { if ($key -notin $runOnly) { $defaults[$key] = $PSBoundParameters[$key] } }
        return New-JLMaesterTestBatch -Path $Path -Defaults $defaults -RepoPath $RepoPath
    }
    $repo = Resolve-JLPacksRepo -RepoPath $RepoPath
    $info = Resolve-JLPack -Repo $repo -Pack $Pack
    $code = [string]$info.Manifest.Code
    $benchmark = ([string]$info.Framework.Name -replace '\s*\([^)]*\)\s*$', '')
    # Tests are numbered in the order they are added (001, 002, ...); the recommendation is in Control and the .md.
    $testsDir = Join-Path $info.Path 'tests'
    # -Replace rewrites the test that checks the recommendation under its own number, keeping its Severity and
    # Description unless they are passed.
    $draftOnly = $PSBoundParameters.ContainsKey('DraftNumber')
    $number = $DraftNumber
    $existing = $null
    $oldTitle = ''
    if ($Replace) {
        $controlLine = "^\s*Control\s*=\s*'$([regex]::Escape("$($info.FrameworkKey):$Recommendation"))'"
        $found = @(Get-ChildItem -LiteralPath $testsDir -Filter 'Test.*.ps1' | Where-Object { Select-String -LiteralPath $_.FullName -Pattern $controlLine -Quiet })
        if ($found.Count -ne 1) { throw "-Replace needs exactly one test of recommendation $Recommendation in $Pack; found $($found.Count)." }
        $existing = $found[0]
        $number = [int][regex]::Match($existing.Name, '\.(\d+)\.ps1$').Groups[1].Value
        $oldPs1 = [System.IO.File]::ReadAllText($existing.FullName) -replace "`r`n", "`n"
        # ConvertTo-JLQuoted doubled every kind of single quote.
        $oldTitle = [regex]::Match($oldPs1, "(?m)^\s*Title\s*=\s*'((?:[^']|'')*)'").Groups[1].Value -replace "(['\u2018\u2019\u201A\u201B])\1", '$1'
        if (-not $Severity) { $Severity = [regex]::Match($oldPs1, "(?m)^\s*Severity\s*=\s*'([^']+)'").Groups[1].Value }
        $oldMdPath = $existing.FullName -replace '\.ps1$', '.md'
        if (-not $PSBoundParameters.ContainsKey('Description') -and (Test-Path -LiteralPath $oldMdPath)) {
            # The Description section is the description, if any, then '<benchmark>, recommendation <n>'.
            $oldMd = [System.IO.File]::ReadAllText($oldMdPath) -replace "`r`n", "`n"
            $marker = "`n`n$benchmark, recommendation $Recommendation"
            $head = "#### Description`n`n"
            $at = $oldMd.IndexOf($marker)
            if ($oldMd.StartsWith($head) -and $at -gt $head.Length) { $Description = $oldMd.Substring($head.Length, $at - $head.Length) }
        }
    }
    if (-not $Severity) { throw 'Pass -Severity.' }
    if (-not $number) { $number = Get-JLNextTestNumber -TestsDir $testsDir -Code $code }
    $id = 'MP.{0}.{1:D3}' -f $code, $number
    $ps1Path = Join-Path $testsDir "Test.$id.ps1"
    $mdPath = Join-Path $testsDir "Test.$id.md"
    if (-not $Replace) {
        if (Test-Path -LiteralPath $ps1Path) { throw "$id already exists: $ps1Path." }
        if (@($info.Framework.Requirements | Where-Object { [string]$_.Id -eq $Recommendation }).Count) { throw "Recommendation $Recommendation is already in tests/frameworks/$($info.FrameworkKey).json; pass -Replace to rewrite its test." }
    }

    # The pack's level: the framework file's Level, else the level every requirement shares.
    $packLevel = if ($info.Framework.PSObject.Properties['Level'] -and $info.Framework.Level) { [string]$info.Framework.Level }
    else {
        $levels = @($info.Framework.Requirements | ForEach-Object { [string]$_.Level } | Where-Object { $_ } | Select-Object -Unique)
        if ($levels.Count -eq 1) { $levels[0] } else { '' }
    }
    if (-not $Level) { $Level = $packLevel }

    # Product is the same for every test of a pack, from the framework file. Feature is set below, from the source.
    if (-not $Product) {
        if ($info.Framework.PSObject.Properties['Product'] -and $info.Framework.Product) { $Product = [string]$info.Framework.Product }
        else { throw "tests/frameworks/$($info.FrameworkKey).json has no Product; add one (such as `"Product`": `"Intune`") or pass -Product." }
    }
    if ($Product.Length -gt 40) { throw "Product '$Product' is longer than 40 characters." }

    # A skipped test checks no setting: it only names the recommendation and why the pack can't check it.
    if ($SkipReason) {
        $settingParams = @('FromPolicy', 'SettingDefinitionId', 'Platform', 'Property', 'ODataType', 'Expected', 'Operator', 'ChildSettingDefinitionId', 'ChildExpected', 'ChildDisplayName', 'ChildValueDisplayName', 'ChildOperator', 'NoChildren', 'InvestigateExpected', 'InvestigateReason', 'CspUrl', 'CspTitle', 'ProfileSetting')
        $given = @($settingParams | Where-Object { $PSBoundParameters.ContainsKey($_) })
        if ($given.Count) { throw "-SkipReason writes a test that checks no setting; leave out -$($given -join ', -')." }
        if ($PSBoundParameters.ContainsKey('Source')) { throw '-SkipReason writes a test that checks no setting; leave out -Source.' }
        if (-not $SettingDisplayName) { throw 'With -SkipReason, pass -SettingDisplayName: what the recommendation configures, such as IIS Admin Service (IISADMIN).' }
        if (-not $ValueDisplayName) { throw 'With -SkipReason, pass -ValueDisplayName: the value the recommendation requires, such as Disabled.' }
        if (-not $Area) { throw 'With -SkipReason, pass -Area, such as System Services.' }
    }

    # Read the setting from a policy in the tenant; its template family tells an Endpoint security policy (Feature).
    $templateFamily = ''
    $pickedChildren = $false
    $SettingDefinitionId = @($SettingDefinitionId | Where-Object { $_ })
    # Several settings that one recommendation needs, each checked on its own (Test-JlIntuneSetting): the same timer
    # under Desktop Power, Laptop Battery Power and Laptop Power.
    $several = $SettingDefinitionId.Count -gt 1
    # Each setting as the .md names it: its category path and name, from the policy or the definition.
    $settingPaths = @()
    if ($several) {
        if (-not $FromPolicy -and $SettingPath.Count -ne $SettingDefinitionId.Count) { throw 'Several -SettingDefinitionId need -FromPolicy: their names and categories come from the policy.' }
        if ($Source -ne 'settingsCatalog') { throw 'Several -SettingDefinitionId are settings catalog settings; use -Source settingsCatalog.' }
        if ($ChildSettingDefinitionId.Count -or $ChildExpected.Count -or $ChildDisplayName.Count -or $ChildValueDisplayName.Count -or $ChildOperator.Count) { throw 'Child settings go with one -SettingDefinitionId.' }
    }
    if ($several -and -not $FromPolicy) {
        $settingPaths = $SettingPath
    } elseif ($FromPolicy) {
        if ($Source -ne 'settingsCatalog') { throw '-FromPolicy reads settings catalog policies; use -Source settingsCatalog.' }
        $asked = @{
            FromPolicy = $FromPolicy; SettingDefinitionId = $SettingDefinitionId; SettingDisplayName = $SettingDisplayName
            ValueDisplayName = $ValueDisplayName; CategoryPath = $CategoryPath; Platform = $Platform; CspUrl = $CspUrl
            Operator = $Operator; OperatorGiven = $PSBoundParameters.ContainsKey('Operator'); Expected = $Expected
            NoChildren = $NoChildren; ChildSettingDefinitionId = $ChildSettingDefinitionId; ChildExpected = $ChildExpected
            ChildDisplayName = $ChildDisplayName; ChildValueDisplayName = $ChildValueDisplayName
        }
        $policy = Resolve-JLPolicySetting @asked
        $SettingDefinitionId = @($policy.SettingDefinitionId)
        $SettingDisplayName = $policy.SettingDisplayName
        $ValueDisplayName = $policy.ValueDisplayName
        $CategoryPath = $policy.CategoryPath
        $Platform = $policy.Platform
        $CspUrl = $policy.CspUrl
        $Operator = $policy.Operator
        $Expected = $policy.Expected
        $ChildSettingDefinitionId = @($policy.ChildSettingDefinitionId)
        $ChildExpected = @($policy.ChildExpected)
        $ChildDisplayName = @($policy.ChildDisplayName)
        $ChildValueDisplayName = @($policy.ChildValueDisplayName)
        $templateFamily = $policy.TemplateFamily
        $settingPaths = @($policy.SettingPath)
        $pickedChildren = $policy.PickedChildren
    }

    # Check the inputs
    $childCount = $ChildSettingDefinitionId.Count
    if ($NamedByChild) {
        if (-not $childCount) { throw 'test.namedByChild needs the child it names, in children.' }
        $pickedChildren = $true
    }
    $custom = $Source -eq 'customProfile'
    if ($custom) {
        if (-not $ProfileSetting.Count) { throw 'Source customProfile is built from a definition (-Path) with customProfile targets.' }
        if ($SettingDefinitionId.Count -or $Property -or $ODataType -or $Platform -or $Expected -or $childCount -or $InvestigateExpected.Count -or $InvestigateReason) { throw 'Source customProfile takes its settings from -ProfileSetting only.' }
        if (-not (Test-Path -LiteralPath (Join-Path $info.Path 'helpers-local/Test-JlIntuneCustomProfileSetting.ps1'))) { throw "$Pack has no custom profile helper: helpers-local/Test-JlIntuneCustomProfileSetting.ps1." }
        if (-not $SettingDisplayName) { throw 'Pass -SettingDisplayName: what the settings configure.' }
        if (-not $ValueDisplayName -and @($ProfileSetting | Where-Object { $_.Operator -ne 'exists' }).Count) { throw 'Pass -ValueDisplayName: the required value''s label, such as False.' }
    } elseif ($ProfileSetting.Count) { throw '-ProfileSetting is for the customProfile source.' }
    if (-not $SkipReason -and -not $custom) {
        if ($Source -eq 'settingsCatalog') {
            if (-not $SettingDefinitionId.Count) { throw 'Source settingsCatalog needs -SettingDefinitionId (or -FromPolicy).' }
            if (-not $Platform) { $Platform = 'windows10' }
            if ($Property -or $ODataType) { throw '-Property and -ODataType are for the compliance and deviceConfiguration sources.' }
        } else {
            if ($Source -eq 'tenantSetting') {
                if (-not $Property) { throw 'Source tenantSetting needs -Property.' }
                if ($ODataType) { throw '-ODataType is for the compliance and deviceConfiguration sources.' }
            } elseif (-not $Property -or -not $ODataType) { throw "Source $Source needs -Property and -ODataType." }
            if ($SettingDefinitionId.Count -or $Platform) { throw '-SettingDefinitionId and -Platform are for the settingsCatalog source.' }
        }
        if ($Operator -ne 'exists' -and -not $Expected) { throw "Operator $Operator needs -Expected (or -FromPolicy)." }
        if ($several) {
            if ($Operator -ne 'exists' -and @($Expected).Count -notin 1, $SettingDefinitionId.Count) { throw "-SettingDefinitionId has $($SettingDefinitionId.Count) settings and -Expected $(@($Expected).Count) values; pass one value for all of them, or one per setting (a setting's values for in, notIn and contains separated by '|')." }
        } elseif ($Operator -notin 'in', 'notIn', 'contains' -and @($Expected).Count -gt 1) { throw "Operator $Operator takes one expected value; in, notIn and contains take several." }
        if (-not $SettingDisplayName) { throw 'Pass -SettingDisplayName: the setting''s name as Intune shows it.' }
        if ($Operator -ne 'exists' -and -not $ValueDisplayName) { throw 'Pass -ValueDisplayName: the required value''s label, such as Block.' }
        if ($ChildOperator.Count -and $ChildOperator.Count -ne $childCount) { throw "-ChildSettingDefinitionId has $childCount value(s) and -ChildOperator $($ChildOperator.Count); pass one operator per child setting, or none for eq." }
        if ($childCount) {
            if ($Source -ne 'settingsCatalog') { throw 'Child settings are for the settingsCatalog source.' }
            # An exists child needs no value: it is written empty, whatever the policy sets.
            if ($ChildOperator.Count) {
                if (-not $ChildExpected.Count) { $ChildExpected = @($ChildOperator | ForEach-Object { '' }) }
                $ChildExpected = @(for ($i = 0; $i -lt $childCount; $i++) { if ($ChildOperator[$i] -eq 'exists') { '' } else { $ChildExpected[$i] } })
                # The policy's value is not named either (read with -FromPolicy, it would be its own value).
                $namedByHand = $PSBoundParameters.ContainsKey('ChildValueDisplayName')
                $ChildValueDisplayName = @(for ($i = 0; $i -lt $childCount; $i++) { if ($ChildOperator[$i] -eq 'exists' -and -not ($namedByHand -and $ChildValueDisplayName[$i])) { 'any value' } else { $ChildValueDisplayName[$i] } })
            }
            foreach ($pair in @{ ChildExpected = $ChildExpected; ChildDisplayName = $ChildDisplayName; ChildValueDisplayName = $ChildValueDisplayName }.GetEnumerator()) {
                if (@($pair.Value).Count -ne $childCount) { throw "-ChildSettingDefinitionId has $childCount value(s) and -$($pair.Key) $(@($pair.Value).Count); pass one of each per child setting." }
            }
        } elseif ($ChildExpected.Count -or $ChildDisplayName.Count -or $ChildValueDisplayName.Count) { throw 'Pass -ChildSettingDefinitionId with the other -Child parameters.' }
        $InvestigateExpected = @($InvestigateExpected | Where-Object { $_ })
        if ($InvestigateExpected.Count) {
            if ($several) { throw '-InvestigateExpected goes with one setting.' }
            if (-not $InvestigateReason -or -not $InvestigateReason.Trim()) { throw '-InvestigateExpected needs -InvestigateReason: why a missing value needs a look rather than a fail.' }
            foreach ($pattern in $InvestigateExpected) {
                try { $null = [regex]::new($pattern) } catch { throw "-InvestigateExpected '$pattern' is not a valid regular expression: $($_.Exception.InnerException.Message)" }
            }
        } elseif ($InvestigateReason) { throw '-InvestigateReason goes with -InvestigateExpected.' }
    }
    # Feature is the Intune feature, as Maester's own Intune tests name it (Device configuration, Device compliance, ...).
    if (-not $Feature) {
        $Feature = if ($SkipReason) { 'Device configuration' }
        else {
            switch ($Source) {
                'settingsCatalog' { if ($templateFamily -like 'endpointSecurity*') { 'Endpoint security' } else { 'Device configuration' } }
                { $_ -in 'deviceConfiguration', 'customProfile' } { 'Device configuration' }
                'compliance' { 'Device compliance' }
                'tenantSetting' { 'Tenant administration' }
            }
        }
    }
    if ($Feature.Length -gt 60) { throw "Feature '$Feature' is longer than 60 characters." }
    # Area defaults to the setting's own Intune category, the last level of the path: 'Administrative Templates >
    # System > Power Management > Sleep Settings' becomes 'Sleep Settings'. The .md keeps the whole path.
    if (-not $Area) {
        if (-not $CategoryPath) { throw 'Pass -Area: there is no Intune category path to take it from (-CategoryPath, or read by -FromPolicy).' }
        $fromCategory = @($CategoryPath -split '\s*>\s*' | ForEach-Object { $_.Trim() } | Where-Object { $_ })[-1]
        if ($fromCategory.Length -gt 60) { throw "Pass -Area: '$fromCategory', the Intune category, is longer than Maester's 60 characters." }
        $Area = $fromCategory
    }

    # Picked children (-FromPolicy -ChildDisplayName) are named in the title and the function, as CIS writes them:
    # '<setting>: <child> is set to Enabled: <child value>', so the tests of a parent's children don't collide.
    $settingName = if ($pickedChildren) { "${SettingDisplayName}: $($ChildDisplayName -join ', ')" } else { $SettingDisplayName }
    if (-not $Title) {
        # The title says what passes in words: 'includes Guests', 'is at least 180', not the operator.
        $Title = switch ($Operator) {
            'exists' { "$settingName is configured" }
            { $_ -in 'ne', 'notIn' } { "$settingName is not set to $ValueDisplayName" }
            'contains' { "$settingName includes $ValueDisplayName" }
            'ge' { "$settingName is at least $ValueDisplayName" }
            'gt' { "$settingName is more than $ValueDisplayName" }
            'le' { "$settingName is at most $ValueDisplayName" }
            'lt' { "$settingName is less than $ValueDisplayName" }
            default { "$settingName is set to $ValueDisplayName" }
        }
        if ($childCount) { $Title += ": $($ChildValueDisplayName -join ', ')" }
    }
    # The function is named after what the test checks, so it is unique in the pack even when two settings share a
    # display name (the four event logs): the setting definition id without the prefix every id shares
    # (device_vendor_msft_policy_config_), or the picked child's id; for compliance and deviceConfiguration the
    # policy type and property; a skipped test's display name. abovelock_allowtoasts gives Test-JLAbovelockAllowtoasts.
    if (-not $FunctionName) {
        $stripId = { param($Id) $user = $Id -like 'user_*'; $rest = $Id -replace '^(device_|user_)?vendor_msft_(policy_config_)?', ''; if ($user) { "user_$rest" } else { $rest } }
        $nameSource = if ($SkipReason) { $SettingDisplayName }
        elseif ($custom) {
            # The payload types without com.apple., every key, and what a list must include: several rules check one
            # list, each for its own item.
            @(@($ProfileSetting | ForEach-Object { $_.PayloadType -replace '^com\.apple\.', '' } | Select-Object -Unique) +
                @($ProfileSetting | ForEach-Object { $_.Key }) +
                @($ProfileSetting | Where-Object { $_.Operator -eq 'contains' } | ForEach-Object { $_.Expected })) -join ' '
        }
        elseif ($Source -ne 'settingsCatalog') { "$($ODataType -replace '^#?microsoft\.graph\.', '') $Property" }
        elseif ($pickedChildren) { (@($ChildSettingDefinitionId) | ForEach-Object { & $stripId $_ }) -join ' ' }
        elseif ($several) {
            # The '_' parts every id shares at its start and end: com.apple.mcx_..._display sleep timer under the three
            # power sources gives com.apple.mcx display sleep timer.
            $parts = @($SettingDefinitionId | ForEach-Object { , @((& $stripId $_) -split '_') })
            $shortest = ($parts | ForEach-Object { $_.Count } | Measure-Object -Minimum).Minimum
            $head = @(for ($i = 0; $i -lt $shortest; $i++) { $part = $parts[0][$i]; if (@($parts | Where-Object { $_[$i] -ne $part }).Count) { break }; $part })
            $tail = @(for ($i = 1; $i -le $shortest - $head.Count; $i++) { $part = $parts[0][-$i]; if (@($parts | Where-Object { $_[-$i] -ne $part }).Count) { break }; $part })
            [array]::Reverse($tail)
            $common = @($head) + @($tail)
            if ($common.Count) { $common -join ' ' } else { & $stripId $SettingDefinitionId[0] }
        }
        else { & $stripId $SettingDefinitionId[0] }
        $FunctionName = 'Test-JL' + (ConvertTo-JLPascalCase -Text $nameSource)
    }
    foreach ($file in (Get-ChildItem -LiteralPath $testsDir -Filter 'Test.*.ps1')) {
        if ($existing -and $file.FullName -eq $existing.FullName) { continue }
        if (Select-String -LiteralPath $file.FullName -Pattern "^function $([regex]::Escape($FunctionName))\b" -Quiet) { throw "$($file.Name) already defines $FunctionName; pass -FunctionName." }
    }

    # The test file
    $attribute = [ordered]@{
        Id           = $id
        Title        = $Title
        Product      = $Product
        Feature      = $Feature
        Area         = $Area
        ResourceType = 'Policy'
        Severity     = $Severity
        Control      = "$($info.FrameworkKey):$Recommendation"
        Service      = 'Graph'
        License      = 'INTUNE_A'
        Permission   = 'Graph:Scope:DeviceManagementConfiguration.Read.All'
        Author       = $Author
    }
    $testScript = @{
        FunctionName = $FunctionName; Attribute = $attribute; SkipReason = $SkipReason; ProfileSetting = $ProfileSetting
        Source = $Source; Platform = $Platform; SettingDefinitionId = $SettingDefinitionId; ODataType = $ODataType; Property = $Property
        Operator = $Operator; Expected = $Expected; ChildSettingDefinitionId = $ChildSettingDefinitionId; ChildExpected = $ChildExpected
        ChildOperator = $ChildOperator; InvestigateExpected = $InvestigateExpected; InvestigateReason = $InvestigateReason
    }
    $ps1Text = ConvertTo-JLTestScript @testScript

    $markdown = @{
        SettingDisplayName = $SettingDisplayName; ValueDisplayName = $ValueDisplayName; ChildDisplayName = $ChildDisplayName
        ChildValueDisplayName = $ChildValueDisplayName; CategoryPath = $CategoryPath; Operator = $Operator; Source = $Source
        Platform = $Platform; SettingPaths = $settingPaths; ProfileSetting = $ProfileSetting; InvestigateExpected = $InvestigateExpected
        InvestigateReason = $InvestigateReason; SkipReason = $SkipReason; Remediation = $Remediation; Level = $Level; CspUrl = $CspUrl
        CspTitle = $CspTitle; Description = $Description; Benchmark = $benchmark; Recommendation = $Recommendation
    }
    $mdText = ConvertTo-JLTestMarkdown @markdown

    # Version and records
    $current = [string]$info.Manifest.Version
    $released = Test-JLPackReleased -Repo $repo -Folder $Pack -Version $current
    $version = $current
    if ($released -and -not $NoVersionBump) {
        $parts = $current.Split('.')
        $version = "$($parts[0]).$([int]$parts[1] + 1).0"
    }
    $result = [pscustomobject]@{
        Pack                = $Pack
        Recommendation      = $Recommendation
        Severity            = $Severity
        Replace             = [bool]$Replace
        Id                  = $id
        Title               = $Title
        FunctionName        = $FunctionName
        Area                = $Area
        SettingDefinitionId = $(if ($SkipReason) { '' } elseif ($Source -ne 'settingsCatalog') { $Property } elseif ($several) { , @($SettingDefinitionId) } else { $SettingDefinitionId[0] })
        Expected            = @($Expected | Where-Object { $null -ne $_ })
        InvestigateExpected = @($InvestigateExpected)
        Children            = @(for ($i = 0; $i -lt $childCount; $i++) { [pscustomobject]@{ SettingDefinitionId = $ChildSettingDefinitionId[$i]; Operator = $(if ($ChildOperator.Count) { $ChildOperator[$i] } else { 'eq' }); Expected = $ChildExpected[$i]; DisplayName = $ChildDisplayName[$i]; ValueDisplayName = $ChildValueDisplayName[$i] } })
        # With -Replace, the title of the test it rewrites.
        Replaces            = $oldTitle
        Level               = $Level
        PackVersion         = $version
        Files               = @($ps1Path, $mdPath)
        Ps1                 = $ps1Text
        Markdown            = $mdText
    }
    if ($draftOnly) { return $result }
    $action = if ($Replace) { "Replace test $id '$oldTitle' with '$Title'" } else { "Create test $id '$Title'" }
    if (-not $PSCmdlet.ShouldProcess($ps1Path, "$action (pack version $version)")) { return $result }
    Save-JLMaesterTest -Draft $result -Repo $repo
    $result
}
