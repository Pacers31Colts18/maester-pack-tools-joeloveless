function ConvertTo-JLTestMarkdown {
    <#
    .SYNOPSIS
        The text of a test's .md: the description and recommendation, what passes, the remediation steps and links.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [string] $SettingDisplayName,
        [string] $ValueDisplayName,
        [string[]] $ChildDisplayName = @(),
        [string[]] $ChildValueDisplayName = @(),
        [string] $CategoryPath,
        [string] $Operator,
        [string] $Source,
        [string] $Platform,
        # With several settings, each one's category path and name.
        [string[]] $SettingPaths = @(),
        [hashtable[]] $ProfileSetting = @(),
        [string[]] $InvestigateExpected = @(),
        [string] $InvestigateReason,
        [string] $SkipReason,
        [string] $Remediation,
        [string] $Level,
        [string] $CspUrl,
        [string] $CspTitle,
        [string] $Description,
        [string] $Benchmark,
        [string] $Recommendation
    )

    $custom = $Source -eq 'customProfile'
    $several = $SettingPaths.Count -gt 1
    $childCount = $ChildDisplayName.Count

    $platformShort = switch ($Platform) { 'windows10' { 'Windows' } '' { '' } default { $Platform } }
    $platformLong = switch ($Platform) { 'windows10' { 'Windows 10 and later' } default { $Platform } }
    # Names and values are written as Markdown, so its characters are escaped: \\*\NETLOGON would show as \*\NETLOGON.
    $esc = { param($Text) [string]$Text -replace '([\\`*_])', '\$1' }
    $mdSetting = & $esc $SettingDisplayName
    $mdValue = & $esc $ValueDisplayName
    $mdChildName = @($ChildDisplayName | ForEach-Object { & $esc $_ })
    $mdChildValue = @($ChildValueDisplayName | ForEach-Object { & $esc $_ })
    $settingPath = if ($CategoryPath) { "$(& $esc $CategoryPath) > $mdSetting" } else { $mdSetting }
    # In remediation steps each part of the path is bold on its own, as the Intune UI shows them: **Above Lock** > **Allow Cortana Above Lock**.
    $settingSteps = (@($settingPath -split ' > ') | ForEach-Object { "**$_**" }) -join ' > '
    $valueText = switch ($Operator) {
        'exists' { 'any value' }
        { $_ -in 'ne', 'notIn' } { "any value other than **$mdValue**" }
        'contains' { "a list that includes **$mdValue**" }
        'ge' { "**$mdValue** or more" }
        'gt' { "more than **$mdValue**" }
        'le' { "**$mdValue** or less" }
        'lt' { "less than **$mdValue**" }
        default { "**$mdValue**" }
    }
    $policyKind = switch ($Source) { 'settingsCatalog' { "settings catalog policy for $platformShort" } 'compliance' { 'compliance policy' } 'deviceConfiguration' { 'configuration profile' } 'tenantSetting' { 'tenant setting' } }
    # Child settings, as the Intune UI shows them under the setting: **Configure MrxSmb10 driver** set to **Disable driver**.
    $childPasses = ''
    $childSteps = ''
    if ($childCount) {
        $childPasses = ", with $(@(for ($i = 0; $i -lt $childCount; $i++) { "**$($mdChildName[$i])** set to **$($mdChildValue[$i])**" }) -join ' and ') in the same policy"
        $childSteps = ", then set $(@(for ($i = 0; $i -lt $childCount; $i++) { "**$($mdChildName[$i])** to **$($mdChildValue[$i])**" }) -join ' and ')"
    }
    $passes = "The test passes when an assigned $policyKind sets **$settingPath** to $valueText$childPasses, and no other assigned policy sets it to something else."
    if ($several) {
        # Each setting by its own path, as the Intune UI shows it: **Energy Saver** > **Desktop Power** > **Display Sleep Timer**.
        $joinAnd = { param([string[]] $Items) if ($Items.Count -le 1) { $Items -join '' } else { "$($Items[0..($Items.Count - 2)] -join ', ') and $($Items[-1])" } }
        $mdPaths = @($SettingPaths | ForEach-Object { & $esc $_ })
        $settingSteps = & $joinAnd @($mdPaths | ForEach-Object { (@($_ -split ' > ') | ForEach-Object { "**$_**" }) -join ' > ' })
        $passes = "The test passes when assigned $($policyKind -replace '^settings catalog policy', 'settings catalog policies') set each of $(& $joinAnd @($mdPaths | ForEach-Object { "**$_**" })) to $valueText, and no other assigned policy sets one of them to something else."
    }
    if ($Source -eq 'tenantSetting') { $passes = "The test passes when the tenant's Compliance policy settings set **$settingPath** to $valueText." }
    if ($InvestigateExpected.Count) {
        # Code spans show a pattern as written, with no Markdown escaping.
        $patterns = @($InvestigateExpected | ForEach-Object { '`' + $_ + '`' }) -join ', '
        $passes += " When it passes but no passing policy also sets a value matching $patterns, the result is Investigate: $($InvestigateReason.Trim())"
    }
    if ($custom) {
        # Each setting as the profile writes it, in code spans, so no Markdown escaping is needed.
        $span = { param($Text) '`' + $Text + '`' }
        $where = @($ProfileSetting | ForEach-Object { "$(& $span ($_.Key -join '/')) in $(& $span $_.PayloadType)" })
        $words = @(for ($i = 0; $i -lt $ProfileSetting.Count; $i++) {
                $setting = $ProfileSetting[$i]
                $values = @($setting.Expected | ForEach-Object { & $span $_ }) -join ', '
                switch ($setting.Operator) {
                    'exists' { @{ Passes = "$($where[$i]) is set"; Step = "set $($where[$i])" } }
                    'ne' { @{ Passes = "$($where[$i]) is not $values"; Step = "set $($where[$i]) to something other than $values" } }
                    'notIn' { @{ Passes = "$($where[$i]) is none of $values"; Step = "set $($where[$i]) to none of $values" } }
                    'in' { @{ Passes = "$($where[$i]) is one of $values"; Step = "set $($where[$i]) to one of $values" } }
                    'contains' { @{ Passes = "$($where[$i]) includes $values"; Step = "include $values in $($where[$i])" } }
                    'match' { @{ Passes = "$($where[$i]) matches $values"; Step = "set $($where[$i]) to a value matching $values" } }
                    'ge' { @{ Passes = "$($where[$i]) is at least $values"; Step = "set $($where[$i]) to $values or more" } }
                    'gt' { @{ Passes = "$($where[$i]) is more than $values"; Step = "set $($where[$i]) to more than $values" } }
                    'le' { @{ Passes = "$($where[$i]) is at most $values"; Step = "set $($where[$i]) to $values or less" } }
                    'lt' { @{ Passes = "$($where[$i]) is less than $values"; Step = "set $($where[$i]) to less than $values" } }
                    default { @{ Passes = "$($where[$i]) is $values"; Step = "set $($where[$i]) to $values" } }
                }
            })
        $passes = "The test passes when assigned macOS custom configuration profiles show that $(@($words | ForEach-Object { $_.Passes }) -join ' and '), and no other assigned profile sets otherwise."
        if (-not $Remediation) {
            $Remediation = "1. Create or edit a ``.mobileconfig`` file: $(@($words | ForEach-Object { $_.Step }) -join ', and ').`n2. In the [Microsoft Intune admin center](https://intune.microsoft.com), go to **Devices** > **Configuration**, create a macOS`n   profile from **Templates** > **Custom** and upload the file.`n3. Assign the profile to your devices, and remove any other assigned profile that sets otherwise."
        }
    }
    if ($SkipReason) { $passes = "This test is always skipped: $($SkipReason.Trim().TrimEnd('.')). Check **$mdSetting** on the devices$(if (-not $Remediation) { ', or in the results of the script that sets it' })." }
    $levelText = if ($Level -match '^L(\d+)$') { " (Level $($Matches[1]))" } elseif ($Level) { " ($Level)" } else { '' }
    if (-not $Remediation -and $SkipReason) {
        $Remediation = "1. In the [Microsoft Intune admin center](https://intune.microsoft.com), go to **Devices** > **Scripts and remediations**.`n2. Set **$mdSetting** to **$mdValue** with a remediation or platform script, and assign it to your devices."
    } elseif (-not $Remediation) {
        $Remediation = switch ($Source) {
            'settingsCatalog' {
                "1. In the [Microsoft Intune admin center](https://intune.microsoft.com), go to **Devices** > **Configuration** and open`n   (or create) a settings catalog policy for $platformLong.`n2. Add $settingSteps and set $(if ($several) { 'each' } else { 'it' }) to $valueText$childSteps.`n3. Assign the policy to your $(if ($platformShort) { "$platformShort " })devices, and remove any other assigned policy that sets $(if ($several) { 'one of them' } else { 'it' }) to something else."
            }
            'compliance' {
                "1. In the [Microsoft Intune admin center](https://intune.microsoft.com), go to **Devices** > **Compliance** and open (or create)`n   the compliance policy.`n2. Set $settingSteps to $valueText.`n3. Assign the policy to your devices, and remove any other assigned compliance policy that sets it to something else."
            }
            'tenantSetting' {
                "1. In the [Microsoft Intune admin center](https://intune.microsoft.com), go to **Devices** > **Compliance** > **Compliance policy settings**.`n2. Set $settingSteps to $valueText."
            }
            'deviceConfiguration' {
                "1. In the [Microsoft Intune admin center](https://intune.microsoft.com), go to **Devices** > **Configuration** and open the`n   configuration profile.`n2. Set $settingSteps to $valueText.`n3. Assign the profile to your devices, and remove any other assigned profile that sets it to something else."
            }
        }
    }
    # Related links is the Microsoft Learn page only (remediation step 1 already links the admin center); without one
    # the section is left out.
    $links = if ($CspUrl) { @('#### Related links', '', "- [$(if ($CspTitle) { $CspTitle } else { 'Microsoft Learn' })]($CspUrl)", '') } else { @() }
    # The Description section names the recommendation (the test ID is only a number), after -Description when given.
    $intro = @('#### Description', '')
    if ($Description -and $Description.Trim()) { $intro += @($Description.Trim(), '') }
    $intro += @("$benchmark, recommendation $Recommendation$levelText.", '', $passes)
    @(
        $intro
        ''
        '#### Remediation action'
        ''
        $Remediation.Trim()
        ''
        $links
        '<!--- Results --->'
        '%TestResult%'
    ) -join "`n"
}
