function ConvertTo-JLTestScript {
    <#
    .SYNOPSIS
        The text of a test's .ps1: its MaesterTest attribute, its parameters with the required values as defaults, and
        the call to the pack's helper.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [string] $FunctionName,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Attribute,
        [string] $SkipReason,
        [hashtable[]] $ProfileSetting = @(),
        [string] $Source,
        [string] $Platform,
        [string[]] $SettingDefinitionId = @(),
        [string] $ODataType,
        [string] $Property,
        [string] $Operator,
        [string[]] $Expected,
        [string[]] $ChildSettingDefinitionId = @(),
        [string[]] $ChildExpected = @(),
        [string[]] $ChildOperator = @(),
        [string[]] $InvestigateExpected = @(),
        [string] $InvestigateReason
    )

    $custom = $Source -eq 'customProfile'
    $several = $SettingDefinitionId.Count -gt 1
    $childCount = $ChildSettingDefinitionId.Count
    $attributeLines = @($Attribute.Keys | ForEach-Object { '        {0,-12} = {1}' -f $_, (ConvertTo-JLQuoted -Text ([string]$Attribute[$_])) })

    # @($null) is one item; an exists test has no expected value and gets none.
    $expectedLiteral = (@($Expected | Where-Object { $null -ne $_ }) | ForEach-Object { ConvertTo-JLQuoted -Text ([string]$_) }) -join ', '
    # Inside param() a bare comma starts the next parameter, so a list default needs parentheses.
    if (@($Expected).Count -gt 1) { $expectedLiteral = "($expectedLiteral)" }
    $expectedLine = if ($expectedLiteral) { "        [string[]] `$Expected = $expectedLiteral," } else { '        [string[]] $Expected,' }
    $listLiteral = {
        param([string[]] $Values)
        $text = (@($Values) | ForEach-Object { ConvertTo-JLQuoted -Text ([string]$_) }) -join ', '
        if (@($Values).Count -gt 1) { "($text)" } else { $text }
    }

    # ChildOperator is written only when a child is not compared with eq, so eq-only tests keep the plain template.
    $childOperators = @($ChildOperator | Where-Object { $_ -ne 'eq' }).Count -gt 0
    $ps1 = [System.Collections.Generic.List[string]]::new()
    $ps1.Add("function $FunctionName {")
    $ps1.Add('    [MaesterTest(')
    $ps1.Add(($attributeLines -join ",`n"))
    $ps1.Add('    )]')
    $ps1.Add('    [CmdletBinding()]')
    $ps1.Add('    [OutputType([bool])]')
    if ($SkipReason) {
        $ps1.Add('    param(')
        $ps1.Add('        # Why the pack can''t check this recommendation; the report shows it as the skip reason.')
        $ps1.Add("        [string] `$SkipReason = $(ConvertTo-JLQuoted -Text $SkipReason)")
        $ps1.Add('    )')
        $ps1.Add('')
        $ps1.Add('    Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $SkipReason')
        $ps1.Add('    return $null')
        $ps1.Add('}')
    } elseif ($custom) {
        # Four lists, one item per setting: Maester takes no parameter of grouped values.
        $columns = [ordered]@{
            PayloadType = @($ProfileSetting | ForEach-Object { $_.PayloadType })
            Key         = @($ProfileSetting | ForEach-Object { $_.Key -join '/' })
            Operator    = @($ProfileSetting | ForEach-Object { $_.Operator })
            Expected    = @($ProfileSetting | ForEach-Object { @($_.Expected) -join '|' })
        }
        $ps1.Add('    param(')
        $ps1.Add('        # Per setting, same position in each list: the payload type, the key (/ goes into a dictionary or list), how it')
        $ps1.Add('        # is compared, and the required value.')
        foreach ($name in $columns.Keys) { $ps1.Add("        [string[]] `$$name = $(& $listLiteral $columns[$name]),") }
        $ps1.Add('')
        $ps1.Add("        # Only profiles whose name matches this wildcard count, such as 'STIG-macOS-*'. Empty uses the JLIntune.PolicyNameFilter setting.")
        $ps1.Add('        [string] $PolicyNameFilter,')
        $ps1.Add('')
        $ps1.Add('        # Count profiles that are not assigned to anything.')
        $ps1.Add('        [bool] $IncludeUnassigned = $false,')
        $ps1.Add('')
        $ps1.Add('        # Pass even when a counted profile sets a value that does not meet the requirement.')
        $ps1.Add('        [bool] $AllowConflicts = $false')
        $ps1.Add('    )')
        $ps1.Add('')
        $ps1.Add('    $Params = @{')
        foreach ($name in @($columns.Keys) + 'PolicyNameFilter', 'IncludeUnassigned', 'AllowConflicts') { $ps1.Add(("        {0,-19} = {1}" -f $name, "`$$name")) }
        $ps1.Add('    }')
        $ps1.Add('')
        $ps1.Add('    Test-JlIntuneCustomProfileSetting @Params')
        $ps1.Add('}')
    } else {
        $ps1.Add('    param(')
        $ps1.Add('        # Where the setting lives: settingsCatalog, compliance, deviceConfiguration or tenantSetting.')
        $ps1.Add("        [ValidateSet('settingsCatalog', 'compliance', 'deviceConfiguration', 'tenantSetting')]")
        $ps1.Add("        [string] `$Source = '$Source',")
        $ps1.Add('')
        if ($Source -eq 'settingsCatalog') {
            $ps1.Add('        # settingsCatalog only: the platform the policy targets.')
            $ps1.Add("        [string] `$Platform = $(ConvertTo-JLQuoted -Text $Platform),")
            $ps1.Add('')
            if ($several) {
                $ps1.Add('        # The settings catalog setting definition ids to check; each must pass on its own.')
                $ps1.Add("        [string[]] `$SettingDefinitionId = $(& $listLiteral $SettingDefinitionId),")
            } else {
                $ps1.Add('        # The settings catalog setting definition id to check.')
                $ps1.Add("        [string] `$SettingDefinitionId = $(ConvertTo-JLQuoted -Text $SettingDefinitionId[0]),")
            }
        } else {
            if ($ODataType) {
                $ps1.Add('        # compliance / deviceConfiguration only: the policy type, such as #microsoft.graph.windows10CompliancePolicy.')
                $ps1.Add("        [string] `$ODataType = $(ConvertTo-JLQuoted -Text $ODataType),")
                $ps1.Add('')
            }
            $ps1.Add('        # The property to check, dots for nested.')
            $ps1.Add("        [string] `$Property = $(ConvertTo-JLQuoted -Text $Property),")
        }
        $ps1.Add('')
        if ($several) { $ps1.Add('        # The value each setting requires, in the same order, or one value for all of them (the option id for a choice setting).') }
        else { $ps1.Add('        # The value the recommendation requires (the option id for a choice setting).') }
        $ps1.Add($expectedLine)
        $ps1.Add('')
        if ($childCount) {
            $ps1.Add('        # Child settings that must be set in the same policy, each to the ChildExpected value in the same position.')
            $ps1.Add("        [string[]] `$ChildSettingDefinitionId = $(& $listLiteral $ChildSettingDefinitionId),")
            $ps1.Add('')
            $ps1.Add('        # The value each child setting requires (the option id for a choice setting).')
            $ps1.Add("        [string[]] `$ChildExpected = $(& $listLiteral $ChildExpected),")
            $ps1.Add('')
            if ($childOperators) {
                $ps1.Add("        # How each child setting is compared with its ChildExpected: eq, ge, in (values separated by |), exists, ...")
                $ps1.Add("        [string[]] `$ChildOperator = $(& $listLiteral $ChildOperator),")
                $ps1.Add('')
            }
        }
        if ($InvestigateExpected.Count) {
            $ps1.Add('        # Values asked for only in some cases (regular expressions): when one matches no value, a pass is Investigate.')
            $ps1.Add("        [string[]] `$InvestigateExpected = $(& $listLiteral $InvestigateExpected),")
            $ps1.Add('')
            $ps1.Add('        # Why a missing InvestigateExpected value needs a look rather than a fail.')
            $ps1.Add("        [string] `$InvestigateReason = $(ConvertTo-JLQuoted -Text $InvestigateReason.Trim()),")
            $ps1.Add('')
        }
        $ps1.Add("        # Only policies whose name matches this wildcard count, such as 'W11-CIS-*'. Empty uses the JLIntune.PolicyNameFilter setting.")
        $ps1.Add('        [string] $PolicyNameFilter,')
        $ps1.Add('')
        $ps1.Add('        # Count policies that are not assigned to anything.')
        $ps1.Add('        [bool] $IncludeUnassigned = $false,')
        $ps1.Add('')
        $ps1.Add('        # Pass even when a counted policy sets a value that does not meet the requirement.')
        $ps1.Add('        [bool] $AllowConflicts = $false')
        $ps1.Add('    )')
        $ps1.Add('')
        # The splat's = signs line up under its longest key.
        $splat = [ordered]@{ Source = '$Source' }
        if ($Source -eq 'settingsCatalog') { $splat.Platform = '$Platform'; $splat.SettingDefinitionId = '$SettingDefinitionId' }
        else {
            if ($ODataType) { $splat.ODataType = '$ODataType' }
            $splat.Property = '$Property'
        }
        $splat.Operator = "'$Operator'"
        $splat.Expected = '$Expected'
        if ($childCount) { $splat.ChildSettingDefinitionId = '$ChildSettingDefinitionId'; $splat.ChildExpected = '$ChildExpected' }
        if ($childOperators) { $splat.ChildOperator = '$ChildOperator' }
        if ($InvestigateExpected.Count) { $splat.InvestigateExpected = '$InvestigateExpected'; $splat.InvestigateReason = '$InvestigateReason' }
        $splat.PolicyNameFilter = '$PolicyNameFilter'
        $splat.IncludeUnassigned = '$IncludeUnassigned'
        $splat.AllowConflicts = '$AllowConflicts'
        # A plain loop: ForEach-Object <property> asks ShouldProcess, so -WhatIf would print a line per key.
        $width = 19
        foreach ($key in $splat.Keys) { if ($key.Length -gt $width) { $width = $key.Length } }
        $ps1.Add('    $Params = @{')
        foreach ($key in $splat.Keys) { $ps1.Add(("        {0,-$width} = {1}" -f $key, $splat[$key])) }
        $ps1.Add('    }')
        $ps1.Add('')
        $ps1.Add('    Test-JlIntuneSetting @Params')
        $ps1.Add('}')
    }
    $ps1 -join "`n"
}
