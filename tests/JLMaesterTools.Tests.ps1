# Pester tests of JLMaesterTools. Each test builds a packs repository in TestDrive and runs the real Maester checks
# (Test-MtPack, Get-MtTest, Invoke-MtTest) on what the module writes. Graph calls are mocked. Run: Invoke-Pester ./tests

BeforeAll {
    Import-Module Maester -MinimumVersion 3.0.0
    Import-Module Microsoft.Graph.Authentication
    Import-Module (Join-Path $PSScriptRoot '../JLMaesterTools/JLMaesterTools.psd1') -Force

    function New-FixtureRepo {
        $repo = Join-Path $TestDrive ([guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -ItemType Directory -Path (Join-Path $repo 'shared/helpers') -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $repo 'shared/helpers/Test-JlIntuneSetting.ps1') -Value @'
function Test-JlIntuneSetting {
    [CmdletBinding()]
    param([Parameter(ValueFromRemainingArguments)] $Rest)
    $true
}
'@
        Set-Content -LiteralPath (Join-Path $repo 'README.md') -Value "# Fixture packs`n`n## Packs`n`n| Pack | Folder | Code | Checks |`n| --- | --- | --- | --- |`n"
        Set-Content -LiteralPath (Join-Path $repo 'CHANGELOG.md') -Value "# Changelog`n"
        $repo
    }

    function New-FixturePack([string] $Repo) {
        New-JLMaesterPack -RepoPath $Repo -Folder cis-win11-intune-l1 -Code JL.CISW11INT.L1 `
            -FrameworkKey cis-intune-win11-l1 -BenchmarkName 'CIS Microsoft Intune for Windows 11 Benchmark' -BenchmarkVersion 5.0.0 `
            -BenchmarkUrl https://www.cisecurity.org/benchmark/intune -Level L1 -Tags CIS-Intune, L1 -InformationAction SilentlyContinue
    }

    $script:Cortana = @{
        Pack                = 'cis-win11-intune-l1'
        Recommendation      = '1.1'
        Severity            = 'High'
        Platform            = 'windows10'
        SettingDefinitionId = 'device_vendor_msft_policy_config_abovelock_allowcortanaabovelock'
        Expected            = 'device_vendor_msft_policy_config_abovelock_allowcortanaabovelock_0'
        SettingDisplayName  = 'Allow Cortana Above Lock'
        ValueDisplayName    = 'Block'
        CategoryPath        = 'Above Lock'
        Description         = 'Cortana should not answer voice requests while the device is locked.'
        # Product comes from the framework file, Feature from the source (Device configuration).
        Area                = 'Above Lock'
    }

    # The test file of the pack repository's first test, as the template writes it.
    $script:CortanaPs1 = @'
function Test-JLAbovelockAllowcortanaabovelock {
    [MaesterTest(
        Id           = 'MP.JL.CISW11INT.L1.001',
        Title        = 'Allow Cortana Above Lock is set to Block',
        Product      = 'Intune',
        Feature      = 'Device configuration',
        Area         = 'Above Lock',
        ResourceType = 'Policy',
        Severity     = 'High',
        Control      = 'cis-intune-win11-l1:1.1',
        Service      = 'Graph',
        License      = 'INTUNE_A',
        Permission   = 'Graph:Scope:DeviceManagementConfiguration.Read.All',
        Author       = 'Pacers31Colts18'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Where the setting lives: settingsCatalog, compliance, deviceConfiguration or tenantSetting.
        [ValidateSet('settingsCatalog', 'compliance', 'deviceConfiguration', 'tenantSetting')]
        [string] $Source = 'settingsCatalog',

        # settingsCatalog only: the platform the policy targets.
        [string] $Platform = 'windows10',

        # The settings catalog setting definition id to check.
        [string] $SettingDefinitionId = 'device_vendor_msft_policy_config_abovelock_allowcortanaabovelock',

        # The value the recommendation requires (the option id for a choice setting).
        [string[]] $Expected = 'device_vendor_msft_policy_config_abovelock_allowcortanaabovelock_0',

        # Only policies whose name matches this wildcard count, such as 'W11-CIS-*'. Empty uses the JLIntune.PolicyNameFilter setting.
        [string] $PolicyNameFilter,

        # Count policies that are not assigned to anything.
        [bool] $IncludeUnassigned = $false,

        # Pass even when a counted policy sets a value that does not meet the requirement.
        [bool] $AllowConflicts = $false
    )

    $Params = @{
        Source              = $Source
        Platform            = $Platform
        SettingDefinitionId = $SettingDefinitionId
        Operator            = 'eq'
        Expected            = $Expected
        PolicyNameFilter    = $PolicyNameFilter
        IncludeUnassigned   = $IncludeUnassigned
        AllowConflicts      = $AllowConflicts
    }

    Test-JlIntuneSetting @Params
}

'@ -replace "`r`n", "`n"

    function Set-Definition([string] $Path, [object[]] $Recommendations, [string] $Pack = 'cis-win11-intune-l1') {
        $folder = Split-Path -Parent $Path
        if (-not (Test-Path $folder)) { $null = New-Item -ItemType Directory -Path $folder -Force }
        @{ schemaVersion = 1; pack = $Pack; recommendations = @($Recommendations) } | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $Path
    }

    function New-Entry($Ref, [string] $Id, $Value, [hashtable] $Test = @{}) {
        $fields = @{ severity = 'High'; name = "Setting $Id"; valueName = 'Block'; categoryPath = 'Above Lock' }
        foreach ($key in $Test.Keys) { $fields[$key] = $Test[$key] }
        @{ ref = $Ref; target = @{ type = 'settingsCatalog'; id = $Id }; rule = @{ op = 'equals'; value = $Value }; test = $fields }
    }

    function New-ManualEntry([string] $Ref, [string] $Name, [string] $Value, [hashtable] $Test = @{}) {
        $fields = @{ skipReason = 'Set by script' }
        foreach ($key in $Test.Keys) { $fields[$key] = $Test[$key] }
        @{ ref = $Ref; target = @{ type = 'manual'; category = 'System Services'; name = $Name }; rule = @{ op = 'equals'; value = $Value }; test = $fields }
    }

    # The test and .md files of a pack, by name, to compare two repositories.
    function Get-TestText([string] $Repo) {
        Get-ChildItem (Join-Path $Repo 'cis-win11-intune-l1/tests') -Filter 'Test.*' | Sort-Object Name | ForEach-Object { "$($_.Name)`n$([System.IO.File]::ReadAllText($_.FullName))" }
    }

    function Read-Text([string] $Path) { [System.IO.File]::ReadAllText($Path) -replace "`r`n", "`n" }
}

Describe 'ConvertFrom-JLDefinition' {
    BeforeAll {
        function Read-Definition([object[]] $Recommendations) {
            $path = Join-Path $TestDrive "$([guid]::NewGuid().ToString('N')).json"
            Set-Definition $path $Recommendations
            InModuleScope JLMaesterTools -Parameters @{ Path = $path } { ConvertFrom-JLDefinition -Path $Path }
        }
    }

    It 'maps an entry to New-JLMaesterTest parameters' {
        $out = Read-Definition (New-Entry '1.1' x x_0 @{ description = 'd'; platform = 'windows10'; investigate = @{ patterns = 'a$', 'b$'; reason = 'r' }; replace = $true })
        $out.Pack | Should -Be 'cis-win11-intune-l1'
        $entry = $out.Entries[0]
        $entry.Error | Should -BeNullOrEmpty
        $entry.Entry | Should -Be 1
        $p = $entry.Params
        $p.Recommendation | Should -Be '1.1'
        $p.Operator | Should -Be 'eq'
        $p.Expected | Should -Be 'x_0'
        $p.SettingDefinitionId | Should -Be 'x'
        $p.SettingDisplayName | Should -Be 'Setting x'
        $p.ValueDisplayName | Should -Be 'Block'
        $p.Severity | Should -Be 'High'
        $p.Description | Should -Be 'd'
        $p.CategoryPath | Should -Be 'Above Lock'
        $p.Platform | Should -Be 'windows10'
        $p.InvestigateExpected | Should -Be 'a$', 'b$'
        $p.InvestigateReason | Should -Be 'r'
        $p.Replace | Should -BeTrue
    }

    It 'maps every rule op' {
        $ops = [ordered]@{ equals = 'eq'; atLeast = 'ge'; atMost = 'le'; onlyFrom = 'in'; includes = 'contains'; notEquals = 'ne'; notOneOf = 'notIn'; greaterThan = 'gt'; lessThan = 'lt'; matches = 'match'; exists = 'exists' }
        $n = 0
        $entries = foreach ($op in $ops.Keys) { $n++; $e = New-Entry "1.$n" "s$n" v; $e.rule = if ($op -eq 'exists') { @{ op = $op } } else { @{ op = $op; value = $(if ($op -cin 'atLeast', 'atMost', 'greaterThan', 'lessThan') { '1' } else { 'v' }) } }; $e }
        $out = Read-Definition $entries
        @($out.Entries | Where-Object Error).Count | Should -Be 0
        @($out.Entries | ForEach-Object { $_.Params.Operator }) | Should -Be @($ops.Values)
        $out.Entries[10].Params.ContainsKey('Expected') | Should -BeFalse
    }

    It 'refuses <Op> on a value that is not a number, such as a choice option id' -ForEach @(
        @{ Op = 'atLeast' }, @{ Op = 'atMost' }, @{ Op = 'greaterThan' }, @{ Op = 'lessThan' }
    ) {
        $setting = New-Entry '1.1' s x
        $setting.rule = @{ op = $Op; value = 's_1' }
        $child = New-Entry '1.2' p p_1
        $child.children = @(@{ id = 'c'; name = 'C'; valueName = 'One'; rule = @{ op = $Op; value = 'c_1' } })
        $out = Read-Definition @($setting, $child)
        $out.Entries[0].Error | Should -BeLike "rule op '$Op' needs a number in 'value', not 's_1'*"
        $out.Entries[1].Error | Should -BeLike "rule op '$Op' needs a number in 'value', not 'c_1'*"
    }

    It 'takes atLeast on a number, written as a number or as text' {
        $number = New-Entry '1.1' n x
        $number.rule = @{ op = 'atLeast'; value = 14 }
        $text = New-Entry '1.2' t x
        $text.rule = @{ op = 'atLeast'; value = '1.5' }
        $out = Read-Definition @($number, $text)
        @($out.Entries | Where-Object Error).Count | Should -Be 0
        @($out.Entries | ForEach-Object { $_.Params.Expected }) | Should -Be '14', '1.5'
    }

    It 'keeps ; and | and writes booleans and numbers as text' {
        $list = New-Entry '1.4' l x
        $list.rule = @{ op = 'onlyFrom'; values = @('a', 'b') }
        $out = Read-Definition @((New-Entry '1.1' s 'O:BAG:(A;;RC;;;BA)|z'), (New-Entry '1.2' b $true), (New-Entry '1.3' n 6), $list)
        @($out.Entries[0].Params.Expected).Count | Should -Be 1
        $out.Entries[0].Params.Expected | Should -BeExactly 'O:BAG:(A;;RC;;;BA)|z'
        $out.Entries[1].Params.Expected | Should -BeExactly 'true'
        $out.Entries[2].Params.Expected | Should -BeExactly '6'
        $out.Entries[3].Params.Expected | Should -Be 'a', 'b'
    }

    It 'maps compliance, profile, tenantSetting and manual targets' {
        $out = Read-Definition @(
            @{ ref = '4.1'; target = @{ type = 'deviceConfiguration'; odataType = 'microsoft.graph.iosCompliancePolicy'; property = 'p' }; rule = @{ op = 'equals'; value = 'true' }; test = @{ severity = 'High' } }
            @{ ref = '3.1'; target = @{ type = 'deviceConfiguration'; odataType = '#microsoft.graph.iosGeneralDeviceConfiguration'; property = 'q' }; rule = @{ op = 'equals'; value = 'true' } }
            @{ ref = '5.1'; target = @{ type = 'tenantSetting'; property = 'secureByDefault' }; rule = @{ op = 'equals'; value = 'true' } }
            @{ ref = $null; target = @{ type = 'manual'; category = 'System Services'; name = 'IIS'; ref = '82.7' }; rule = @{ op = 'equals'; value = 'Disabled' }; test = @{ severity = 'Medium'; skipReason = 'Script' } }
        )
        @($out.Entries | Where-Object Error).Count | Should -Be 0
        $p = @($out.Entries.Params)
        $p[0].Source | Should -Be 'compliance'
        $p[0].ODataType | Should -Be '#microsoft.graph.iosCompliancePolicy'
        $p[0].Property | Should -Be 'p'
        $p[1].Source | Should -Be 'deviceConfiguration'
        $p[1].ODataType | Should -Be '#microsoft.graph.iosGeneralDeviceConfiguration'
        $p[2].Source | Should -Be 'tenantSetting'
        $p[3].Recommendation | Should -Be '82.7'
        $p[3].SettingDisplayName | Should -Be 'IIS'
        $p[3].ValueDisplayName | Should -Be 'Disabled'
        $p[3].Area | Should -Be 'System Services'
        $p[3].SkipReason | Should -Be 'Script'
        foreach ($name in 'Operator', 'Expected', 'SettingDefinitionId') { $p[3].ContainsKey($name) | Should -BeFalse }
    }

    It 'maps children in order' {
        $e = New-Entry '1.1' parent p_1 @{ namedByChild = $true }
        $e.children = @(
            @{ id = 'c1'; rule = @{ op = 'equals'; value = 'c1_0' }; name = 'One'; valueName = 'Zero' }
            @{ id = 'c2'; rule = @{ op = 'onlyFrom'; values = @('a', 'b') }; name = 'Two'; valueName = 'A, B' }
        )
        $p = (Read-Definition $e).Entries[0].Params
        $p.NamedByChild | Should -BeTrue
        $p.ChildSettingDefinitionId | Should -Be 'c1', 'c2'
        $p.ChildOperator | Should -Be 'eq', 'in'
        $p.ChildExpected | Should -Be 'c1_0', 'a|b'
        $p.ChildDisplayName | Should -Be 'One', 'Two'
        $p.ChildValueDisplayName | Should -Be 'Zero', 'A, B'
    }

    It 'groups entries that share a ref' {
        $out = Read-Definition @(
            (New-Entry '2.1' desktop 10 @{ name = 'Timer'; categoryPath = 'Energy Saver > Desktop Power'; cspUrl = 'https://learn.microsoft.com/a' })
            (New-Entry '2.1' battery 10 @{ name = 'Timer'; categoryPath = 'Energy Saver > Battery'; cspUrl = 'https://learn.microsoft.com/b' })
        )
        $out.Entries.Count | Should -Be 1
        $out.Entries[0].Error | Should -BeNullOrEmpty
        $p = $out.Entries[0].Params
        $p.SettingDefinitionId | Should -Be 'desktop', 'battery'
        $p.SettingDisplayName | Should -Be 'Timer'
        $p.SettingPath | Should -Be 'Energy Saver > Desktop Power > Timer', 'Energy Saver > Battery > Timer'
        $p.CategoryPath | Should -Be 'Energy Saver'
        @($p.Expected).Count | Should -Be 1
        $p.CspUrl | Should -Be 'https://learn.microsoft.com/a'
    }

    It 'skips entries without a ref and lists them' {
        $out = Read-Definition @((New-Entry '1.1' x x_0), (New-Entry $null y y_0))
        $out.Entries.Count | Should -Be 1
        $out.Skipped | Should -Be 'entry 2 (Setting y)'
    }

    It 'says what is wrong with an entry: <Name>' -ForEach @(
        @{ Name = 'a numeric ref'; Want = '*ref must be text*'; Edit = { param($a, $b) $a.ref = 1.10 } }
        @{ Name = 'a misspelled field'; Want = "*unknown field 'severty'*"; Edit = { param($a, $b) $a.test.severty = 'High' } }
        @{ Name = 'a group that disagrees'; Want = '*entries 1 and 2 differ in severity*'; Edit = { param($a, $b) $b.ref = $a.ref; $b.test.severity = 'Low' } }
        @{ Name = 'an exactly rule'; Want = '*has no pack operator*'; Edit = { param($a, $b) $a.rule = @{ op = 'exactly'; values = @('x') } } }
        @{ Name = 'several values for equals'; Want = '*takes one value*'; Edit = { param($a, $b) $a.rule = @{ op = 'equals'; values = @('x', 'y') } } }
        @{ Name = 'a ref shared with a child entry'; Want = '*is in entries 1 and 2*'; Edit = { param($a, $b) $b.ref = $a.ref; $b.children = @(@{ id = 'c'; rule = @{ op = 'equals'; value = '1' }; name = 'C'; valueName = 'One' }) } }
        @{ Name = 'replace written as text'; Want = '*test.replace must be true or false*'; Edit = { param($a, $b) $a.test.replace = 'false' } }
        @{ Name = 'namedByChild written as text'; Want = '*test.namedByChild must be true or false*'; Edit = { param($a, $b) $a.test.namedByChild = 'false' } }
        @{ Name = 'a list in rule.value'; Want = "*rule.value must be one text, number or true/false*"; Edit = { param($a, $b) $a.rule.value = @('x', 'y') } }
        @{ Name = 'an object in rule.value'; Want = "*rule.value must be one text, number or true/false*"; Edit = { param($a, $b) $a.rule.value = @{ x = 1 } } }
        @{ Name = 'a null in rule.values'; Want = "*rule.values must be one text, number or true/false*"; Edit = { param($a, $b) $a.rule = @{ op = 'onlyFrom'; values = @('x', $null) } } }
        @{ Name = 'a list in a test field'; Want = "*test.description must be one text, number or true/false*"; Edit = { param($a, $b) $a.test.description = @('one', 'two') } }
        @{ Name = 'a grouped entry with no value'; Want = '*entry 2 has no rule value*'; Edit = { param($a, $b) $b.ref = $a.ref; $b.rule = @{ op = 'equals' } } }
        @{ Name = 'a copied entry with the same target'; Want = '*entries 1 and 2 repeat target x*'; Edit = { param($a, $b) $b.ref = $a.ref; $b.target.id = 'x' } }
        @{ Name = 'a child without a name'; Want = '*child c needs a name*'; Edit = { param($a, $b) $a.children = @(@{ id = 'c'; rule = @{ op = 'equals'; value = '1' }; valueName = 'One' }) } }
        @{ Name = 'a child without a valueName'; Want = '*child c needs a valueName*'; Edit = { param($a, $b) $a.children = @(@{ id = 'c'; rule = @{ op = 'equals'; value = '1' }; name = 'C' }) } }
    ) {
        $a = New-Entry '1.1' x x_0
        $b = New-Entry '1.2' y y_0
        & $Edit $a $b
        (Read-Definition @($a, $b)).Entries.Error -join '; ' | Should -BeLike $Want
    }

    It 'keeps text that looks like a date and time as written' {
        $entry = New-Entry '1.1' x '2025-06-01T08:00:00' @{ description = '2025-06-01T08:00:00Z' }
        $params = (Read-Definition $entry).Entries[0].Params
        $params.Expected | Should -BeExactly '2025-06-01T08:00:00'
        $params.Description | Should -BeExactly '2025-06-01T08:00:00Z'
    }

    It 'stops on a missing file, bad JSON or another schemaVersion' {
        $path = Join-Path $TestDrive 'bad.json'
        { InModuleScope JLMaesterTools -Parameters @{ Path = $path } { ConvertFrom-JLDefinition -Path $Path } } | Should -Throw '*does not exist*'
        Set-Content $path '{ nope'
        { InModuleScope JLMaesterTools -Parameters @{ Path = $path } { ConvertFrom-JLDefinition -Path $Path } } | Should -Throw '*not valid JSON*'
        Set-Content $path '{ "schemaVersion": 2, "recommendations": [] }'
        { InModuleScope JLMaesterTools -Parameters @{ Path = $path } { ConvertFrom-JLDefinition -Path $Path } } | Should -Throw '*schemaVersion*'
        Set-Content $path '{ "schemaVersion": 1 }'
        { InModuleScope JLMaesterTools -Parameters @{ Path = $path } { ConvertFrom-JLDefinition -Path $Path } } | Should -Throw '*recommendations*'
    }
}

Describe 'New-JLMaesterPack' {
    BeforeAll {
        $script:repo = New-FixtureRepo
        $script:pack = New-FixturePack -Repo $script:repo
        $script:packPath = Join-Path $script:repo 'cis-win11-intune-l1'
    }

    It 'writes a pack that passes Test-JLMaesterPack with no tests yet' {
        { Test-JLMaesterPack -RepoPath $script:repo -InformationAction SilentlyContinue } | Should -Not -Throw
        $script:pack.Code | Should -Be 'JL.CISW11INT.L1'
        $script:pack.Guid | Should -Match '^[0-9a-f-]{36}$'
    }

    It 'writes the manifest, suite and framework file' {
        $manifest = Get-Content (Join-Path $script:packPath 'maester-pack.json') -Raw | ConvertFrom-Json
        $manifest.Id | Should -Be 'pacers31colts18.cis-win11-intune-l1'
        $manifest.Version | Should -Be '0.1.0'
        $manifest.Description | Should -Be 'Checks that Intune policies configure the Level 1 recommendations of the CIS Microsoft Intune for Windows 11 Benchmark v5.0.0. One test per setting.'
        $manifest.Uses.GraphScopes | Should -Be 'DeviceManagementConfiguration.Read.All', 'GroupMember.Read.All'
        $manifest.Name | Should -Be 'CIS Microsoft Intune for Windows 11 Benchmark'
        $manifest.Banner | Should -Be 'assets/banner.png'
        Test-Path (Join-Path $script:packPath 'assets') -PathType Container | Should -BeTrue
        $suite = Get-Content (Join-Path $script:packPath 'tests/suite.json') -Raw | ConvertFrom-Json
        $suite.Tags | Should -Be 'CIS-Intune', 'L1'
        $suite.Frameworks[0].Key | Should -Be 'cis-intune-win11-l1'
        $framework = Get-Content (Join-Path $script:packPath 'tests/frameworks/cis-intune-win11-l1.json') -Raw | ConvertFrom-Json
        $framework.Name | Should -Be 'CIS Microsoft Intune for Windows 11 Benchmark (Level 1)'
        $framework.Version | Should -Be '5.0.0'
        $framework.Level | Should -Be 'L1'
        $framework.Product | Should -Be 'Intune'
        @($framework.Requirements).Count | Should -Be 0
        Get-ChildItem (Join-Path $script:packPath 'tests') -Filter 'Test.*' | Should -BeNullOrEmpty
        Test-Path (Join-Path $script:packPath 'helpers/Test-JlIntuneSetting.ps1') | Should -BeTrue
    }

    It 'adds the README row and the CHANGELOG section' {
        Read-Text (Join-Path $script:repo 'README.md') | Should -Match ([regex]::Escape('| CIS Microsoft Intune for Windows 11 Benchmark | [cis-win11-intune-l1](cis-win11-intune-l1/README.md) | `JL.CISW11INT.L1` | CIS Microsoft Intune for Windows 11 Benchmark v5.0.0, Level 1 |'))
        Read-Text (Join-Path $script:repo 'CHANGELOG.md') | Should -Be "# Changelog`n`n## cis-win11-intune-l1 0.1.0`n`nFirst version.`n"
    }

    It 'refuses a reserved tag, an overlapping Code and a framework key in use, and leaves nothing behind' {
        $readme = Read-Text (Join-Path $script:repo 'README.md')
        { New-JLMaesterPack -RepoPath $script:repo -Folder p2 -Code JL.P2 -FrameworkKey p2 -BenchmarkName B -BenchmarkVersion 1.0 -Tags CIS } | Should -Throw '*reserved*'
        { New-JLMaesterPack -RepoPath $script:repo -Folder p2 -Code JL.CISW11INT -FrameworkKey p2 -BenchmarkName B -BenchmarkVersion 1.0 } | Should -Throw '*overlaps*'
        { New-JLMaesterPack -RepoPath $script:repo -Folder p2 -Code JL.P2 -FrameworkKey cis-intune-win11-l1 -BenchmarkName B -BenchmarkVersion 1.0 } | Should -Throw '*already declared*'
        Test-Path (Join-Path $script:repo 'p2') | Should -BeFalse
        Read-Text (Join-Path $script:repo 'README.md') | Should -Be $readme
    }

    It 'writes nothing with -WhatIf' {
        New-JLMaesterPack -RepoPath $script:repo -Folder p3 -Code JL.P3 -FrameworkKey p3 -BenchmarkName B -BenchmarkVersion 1.0 -WhatIf
        Test-Path (Join-Path $script:repo 'p3') | Should -BeFalse
    }
}

Describe 'New-JLMaesterTest' {
    BeforeEach {
        $script:repo = New-FixtureRepo
        $null = New-FixturePack -Repo $script:repo
        $script:packPath = Join-Path $script:repo 'cis-win11-intune-l1'
    }

    It 'writes the settings catalog test file exactly as the template' {
        $out = New-JLMaesterTest -RepoPath $script:repo @script:Cortana
        $out.Id | Should -Be 'MP.JL.CISW11INT.L1.001'
        $out.FunctionName | Should -Be 'Test-JLAbovelockAllowcortanaabovelock'
        Read-Text (Join-Path $script:packPath 'tests/Test.MP.JL.CISW11INT.L1.001.ps1') | Should -BeExactly $script:CortanaPs1
    }

    It 'writes the markdown with the description, what passes, the recommendation and the remediation' {
        $null = New-JLMaesterTest -RepoPath $script:repo @script:Cortana -CspUrl https://learn.microsoft.com/windows/client-management/mdm/policy-csp-abovelock -CspTitle 'Policy CSP - AboveLock'
        $md = Read-Text (Join-Path $script:packPath 'tests/Test.MP.JL.CISW11INT.L1.001.md')
        $md | Should -Match ('^' + [regex]::Escape("#### Description`n`nCortana should not answer"))
        $md | Should -Match ([regex]::Escape('sets **Above Lock > Allow Cortana Above Lock** to **Block**'))
        $md | Should -Match ([regex]::Escape('CIS Microsoft Intune for Windows 11 Benchmark, recommendation 1.1 (Level 1).'))
        $md | Should -Match ([regex]::Escape('2. Add **Above Lock** > **Allow Cortana Above Lock** and set it to **Block**.'))
        $md | Should -Match ([regex]::Escape("#### Related links`n`n- [Policy CSP - AboveLock](https://learn.microsoft.com/windows/client-management/mdm/policy-csp-abovelock)`n`n<!--- Results --->"))
        $md | Should -Not -Match 'Intune - Configuration'
        $md | Should -Match "<!--- Results --->`n%TestResult%`n$"
    }

    It 'leaves out Related links when there is no Microsoft Learn link' {
        $null = New-JLMaesterTest -RepoPath $script:repo @script:Cortana
        $md = Read-Text (Join-Path $script:packPath 'tests/Test.MP.JL.CISW11INT.L1.001.md')
        $md | Should -Not -Match 'Related links'
        $md | Should -Match "devices, and remove any other assigned policy that sets it to something else\.`n`n<!--- Results --->"
        { Test-JLMaesterPack -RepoPath $script:repo -InformationAction SilentlyContinue } | Should -Not -Throw
    }

    It 'opens the Description section with the recommendation without -Description, and the pack still passes every check' {
        $params = $script:Cortana.Clone()
        $params.Remove('Description')
        $null = New-JLMaesterTest -RepoPath $script:repo @params
        $md = Read-Text (Join-Path $script:packPath 'tests/Test.MP.JL.CISW11INT.L1.001.md')
        $md | Should -Match ('^' + [regex]::Escape("#### Description`n`nCIS Microsoft Intune for Windows 11 Benchmark, recommendation 1.1 (Level 1).`n`nThe test passes when"))
        (Get-MtTest -Path $script:packPath | Where-Object Id -EQ 'MP.JL.CISW11INT.L1.001').IsValid | Should -BeTrue
        { Test-JLMaesterPack -RepoPath $script:repo -InformationAction SilentlyContinue } | Should -Not -Throw
    }

    It 'records the requirement, README row and CHANGELOG line, and the pack still passes every check' {
        $null = New-JLMaesterTest -RepoPath $script:repo @script:Cortana
        $framework = Get-Content (Join-Path $script:packPath 'tests/frameworks/cis-intune-win11-l1.json') -Raw | ConvertFrom-Json
        $framework.Requirements[0].Id | Should -Be '1.1'
        $framework.Requirements[0].Level | Should -Be 'L1'
        Read-Text (Join-Path $script:packPath 'README.md') | Should -Match ([regex]::Escape('| MP.JL.CISW11INT.L1.001 | 1.1 | Allow Cortana Above Lock is set to Block | High |'))
        Read-Text (Join-Path $script:repo 'CHANGELOG.md') | Should -Be "# Changelog`n`n## cis-win11-intune-l1 0.1.0`n`nFirst version.`n`n- **MP.JL.CISW11INT.L1.001** Allow Cortana Above Lock is set to Block`n"
        $test = Get-MtTest -Path $script:packPath
        $test.Control | Should -Be 'cis-intune-win11-l1:1.1'
        $test.Benchmark.Requirement | Should -Be '1.1'
        $test.Benchmark.Version | Should -Be '5.0.0'
        { Test-JLMaesterPack -RepoPath $script:repo -InformationAction SilentlyContinue } | Should -Not -Throw
    }

    It 'numbers tests in the order they are added, and keeps requirements in benchmark order' {
        foreach ($rec in '1.10', '1.2', '2.1') {
            $null = New-JLMaesterTest -RepoPath $script:repo @script:Cortana -Recommendation $rec -SettingDisplayName "Setting $rec" -FunctionName "Test-JLSetting$($rec -replace '\.')"
        }
        $rows = @(Get-Content (Join-Path $script:packPath 'README.md') | Where-Object { $_ -like '| MP.*' } | ForEach-Object { ($_ -split '\|')[1].Trim() })
        $rows | Should -Be 'MP.JL.CISW11INT.L1.001', 'MP.JL.CISW11INT.L1.002', 'MP.JL.CISW11INT.L1.003'
        (Get-MtTest -Path $script:packPath | Sort-Object Id).Control | Should -Be 'cis-intune-win11-l1:1.10', 'cis-intune-win11-l1:1.2', 'cis-intune-win11-l1:2.1'
        (Get-Content (Join-Path $script:packPath 'tests/frameworks/cis-intune-win11-l1.json') -Raw | ConvertFrom-Json).Requirements.Id | Should -Be '1.2', '1.10', '2.1'
        # The next number is one more than the highest, whatever the gaps.
        Remove-Item (Join-Path $script:packPath 'tests/Test.MP.JL.CISW11INT.L1.002.*')
        (New-JLMaesterTest -RepoPath $script:repo @script:Cortana -Recommendation 3.1 -FunctionName Test-JLThree -WhatIf).Id | Should -Be 'MP.JL.CISW11INT.L1.004'
    }

    It 'refuses a recommendation that exists and changes nothing' {
        $null = New-JLMaesterTest -RepoPath $script:repo @script:Cortana
        $before = Get-ChildItem $script:repo -Recurse -File | ForEach-Object { "$($_.FullName)|$((Get-FileHash $_.FullName).Hash)" }
        { New-JLMaesterTest -RepoPath $script:repo @script:Cortana } | Should -Throw '*Recommendation 1.1 is already in tests/frameworks/cis-intune-win11-l1.json*'
        Get-ChildItem $script:repo -Recurse -File | ForEach-Object { "$($_.FullName)|$((Get-FileHash $_.FullName).Hash)" } | Should -Be $before
    }

    It 'undoes everything when the run is stopped partway (Ctrl+C), alone or from a definition' {
        $before = Get-ChildItem $script:repo -Recurse -File | ForEach-Object { "$($_.FullName)|$((Get-FileHash $_.FullName).Hash)" }
        $definition = Join-Path $TestDrive 'stop.json'
        Set-Definition $definition (New-ManualEntry '82.7' 'IIS Admin Service (IISADMIN)' Disabled)
        $runs = @(
            @{ RepoPath = $script:repo } + $script:Cortana
            @{ RepoPath = $script:repo; Path = $definition; Severity = 'Medium' }
        )
        foreach ($run in $runs) {
            # In its own PowerShell, the run pauses after writing the test files; Stop() is what Ctrl+C does.
            $ps = [powershell]::Create()
            $null = $ps.AddScript({
                param($Module, $Run)
                Import-Module Maester -MinimumVersion 3.0.0
                Import-Module $Module -Force
                & (Get-Module JLMaesterTools) { function script:Add-JLChangelogLine { Start-Sleep -Seconds 60 } }
                New-JLMaesterTest @Run
            }).AddArgument((Join-Path $PSScriptRoot '../JLMaesterTools/JLMaesterTools.psd1')).AddArgument($run)
            $async = $ps.BeginInvoke()
            $deadline = (Get-Date).AddSeconds(60)
            while (-not (Test-Path (Join-Path $script:packPath 'tests/Test.MP.JL.CISW11INT.L1.001.md')) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 100 }
            Test-Path (Join-Path $script:packPath 'tests/Test.MP.JL.CISW11INT.L1.001.md') | Should -BeTrue
            $ps.Stop()
            $ps.Dispose()
            Get-ChildItem $script:repo -Recurse -File | ForEach-Object { "$($_.FullName)|$((Get-FileHash $_.FullName).Hash)" } | Should -Be $before
        }
    }

    It 'refuses a function name another test of the pack uses' {
        $null = New-JLMaesterTest -RepoPath $script:repo @script:Cortana
        { New-JLMaesterTest -RepoPath $script:repo @script:Cortana -Recommendation 1.2 } | Should -Throw '*already defines Test-JLAbovelockAllowcortanaabovelock*'
    }

    It 'returns the drafts and writes nothing with -WhatIf' {
        $out = New-JLMaesterTest -RepoPath $script:repo @script:Cortana -WhatIf
        $out.Ps1 + "`n" | Should -BeExactly $script:CortanaPs1
        $out.Markdown | Should -Match 'recommendation 1.1'
        Test-Path (Join-Path $script:packPath 'tests/Test.MP.JL.CISW11INT.L1.001.ps1') | Should -BeFalse
        Read-Text (Join-Path $script:repo 'CHANGELOG.md') | Should -Not -Match 'MP.JL'
    }

    It 'writes a valid compliance test' {
        $out = New-JLMaesterTest -RepoPath $script:repo -Pack cis-win11-intune-l1 -Recommendation 9.1 -Severity Medium -Source compliance `
            -ODataType '#microsoft.graph.windows10CompliancePolicy' -Property bitLockerEnabled -Expected True `
            -SettingDisplayName 'Require BitLocker' -ValueDisplayName Require -Description 'BitLocker protects data at rest.' -Area 'System Security'
        $ps1 = Read-Text (Join-Path $script:packPath "tests/Test.$($out.Id).ps1")
        $ps1 | Should -Match ([regex]::Escape("Feature      = 'Device compliance',"))
        $ps1 | Should -Match ([regex]::Escape('        ODataType           = $ODataType'))
        $ps1 | Should -Match ([regex]::Escape('        Property            = $Property'))
        $ps1 | Should -Not -Match 'SettingDefinitionId'
        { Test-JLMaesterPack -RepoPath $script:repo -InformationAction SilentlyContinue } | Should -Not -Throw
    }

    It 'does not send the reader to a script when a skipped test has its own remediation' {
        $skip = @{ RepoPath = $script:repo; Pack = 'cis-win11-intune-l1'; Recommendation = '82.9'; Severity = 'Medium'; SettingDisplayName = 'Secure Boot'; ValueDisplayName = 'Full'; Area = 'System Services'; SkipReason = 'A device state'; Remediation = '1. Enable it in Recovery mode.' }
        $out = New-JLMaesterTest @skip
        $md = Read-Text (Join-Path $script:packPath "tests/Test.$($out.Id).md")
        $md | Should -Match ([regex]::Escape("Check **Secure Boot** on the devices.`n"))
        $md | Should -Match ([regex]::Escape('1. Enable it in Recovery mode.'))
        $md | Should -Not -Match 'script that sets it'
    }

    It 'writes an always-skipped test with -SkipReason, from a manual entry too, and the pack still passes every check' {
        $skip = @{ RepoPath = $script:repo; Pack = 'cis-win11-intune-l1'; Recommendation = '82.7'; Severity = 'Medium'; SettingDisplayName = 'IIS Admin Service (IISADMIN)'; ValueDisplayName = 'Disabled or Not Installed'; Area = 'System Services'; SkipReason = 'Set by script outside the Intune Settings Catalog' }
        $out = New-JLMaesterTest @skip
        $out.Title | Should -Be 'IIS Admin Service (IISADMIN) is set to Disabled or Not Installed'
        $out.FunctionName | Should -Be 'Test-JLIISAdminServiceIISADMIN'
        $ps1 = Read-Text (Join-Path $script:packPath "tests/Test.$($out.Id).ps1")
        $ps1 | Should -Match ([regex]::Escape("Control      = 'cis-intune-win11-l1:82.7',"))
        $ps1 | Should -Match ([regex]::Escape("        [string] `$SkipReason = 'Set by script outside the Intune Settings Catalog'`n    )`n`n    Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason `$SkipReason`n    return `$null`n}"))
        $ps1 | Should -Not -Match 'Test-JlIntuneSetting|SettingDefinitionId'
        $md = Read-Text (Join-Path $script:packPath "tests/Test.$($out.Id).md")
        $md | Should -Match ([regex]::Escape("recommendation 82.7 (Level 1).`n`nThis test is always skipped: Set by script outside the Intune Settings Catalog. Check **IIS Admin Service (IISADMIN)** on the devices"))
        $md | Should -Match ([regex]::Escape('**Devices** > **Scripts and remediations**'))
        { New-JLMaesterTest @skip -Recommendation 82.8 -SettingDefinitionId x -WhatIf } | Should -Throw '*checks no setting; leave out -SettingDefinitionId*'
        { New-JLMaesterTest @skip -Recommendation 82.8 -ValueDisplayName '' -WhatIf } | Should -Throw '*pass -ValueDisplayName*'
        $definition = Join-Path $script:repo 'skip.json'
        Set-Definition $definition (New-ManualEntry '82.8' 'Infrared monitor service (irmon)' 'Disabled or Not Installed' @{ severity = 'Medium' })
        (@(New-JLMaesterTest -RepoPath $script:repo -Path $definition)).Id | Should -Be 'MP.JL.CISW11INT.L1.002'
        { Test-JLMaesterPack -RepoPath $script:repo -InformationAction SilentlyContinue } | Should -Not -Throw
    }

    It 'writes -InvestigateExpected and -InvestigateReason into the test and .md, from a definition too, and the pack still passes every check' {
        $deny = @{
            RepoPath = $script:repo; Pack = 'cis-win11-intune-l1'; Recommendation = '2.2.17'; Severity = 'Medium'; Platform = 'windows10'
            SettingDefinitionId = 'device_vendor_msft_policy_config_userrights_denyaccessfromnetwork'; Operator = 'contains'; Expected = 'Guests'
            SettingDisplayName = 'Deny Access From Network'; ValueDisplayName = 'Guests'; Area = 'User Rights'
            InvestigateExpected = '^(?!ADD YOUR\b).*\bDomain Admins$|-512$', '^Local account$'; InvestigateReason = "Domain systems only; it's not a fail."
        }
        $out = New-JLMaesterTest @deny
        $out.InvestigateExpected | Should -Be $deny.InvestigateExpected
        $ps1 = Read-Text (Join-Path $script:packPath "tests/Test.$($out.Id).ps1")
        $ps1 | Should -Match ([regex]::Escape("        [string[]] `$InvestigateExpected = ('^(?!ADD YOUR\b).*\bDomain Admins$|-512$', '^Local account$'),"))
        $ps1 | Should -Match ([regex]::Escape("        [string] `$InvestigateReason = 'Domain systems only; it''s not a fail.',"))
        $ps1 | Should -Match ([regex]::Escape('        InvestigateExpected = $InvestigateExpected'))
        $ps1 | Should -Match ([regex]::Escape('        InvestigateReason   = $InvestigateReason'))
        $md = Read-Text (Join-Path $script:packPath "tests/Test.$($out.Id).md")
        $md | Should -Match ([regex]::Escape("no passing policy also sets a value matching ``^(?!ADD YOUR\b).*\bDomain Admins$|-512$``, ``^Local account$``, the result is Investigate: Domain systems only; it's not a fail."))
        { Test-JLMaesterPack -RepoPath $script:repo -InformationAction SilentlyContinue } | Should -Not -Throw

        { New-JLMaesterTest @deny -Recommendation 2.2.18 -FunctionName Test-JLTwo -InvestigateReason '' -WhatIf } | Should -Throw '*needs -InvestigateReason*'
        { New-JLMaesterTest @deny -Recommendation 2.2.18 -FunctionName Test-JLTwo -InvestigateExpected '(' -WhatIf } | Should -Throw '*not a valid regular expression*'
        $plain = @{} + $deny; $plain.Remove('InvestigateExpected')
        { New-JLMaesterTest @plain -Recommendation 2.2.18 -FunctionName Test-JLTwo -WhatIf } | Should -Throw '*goes with -InvestigateExpected*'

        $definition = Join-Path $script:repo 'investigate.json'
        $entry = New-Entry '2.2.19' device_vendor_msft_policy_config_userrights_denylocallogon Guests @{ severity = 'Medium'; name = 'Deny Local Log On'; valueName = 'Guests'; categoryPath = 'User Rights'
            investigate = @{ patterns = 'Enterprise Admins$', 'Domain Admins$'; reason = 'Domain systems only.' } }
        $entry.rule.op = 'includes'
        Set-Definition $definition $entry
        $rows = @(New-JLMaesterTest -RepoPath $script:repo -Path $definition -WhatIf)
        $rows[0].Ps1 | Should -Match ([regex]::Escape("        [string[]] `$InvestigateExpected = ('Enterprise Admins$', 'Domain Admins$'),"))
    }

    It 'words the title and .md for each operator' {
        $cases = @(
            @{ Operator = 'ne'; Title = 'Allow Cortana Above Lock is not set to Allow'; Md = 'to any value other than **Allow**' }
            @{ Operator = 'contains'; Title = 'Allow Cortana Above Lock includes Allow'; Md = 'to a list that includes **Allow**' }
            @{ Operator = 'ge'; Title = 'Allow Cortana Above Lock is at least Allow'; Md = 'to **Allow** or more' }
            @{ Operator = 'le'; Title = 'Allow Cortana Above Lock is at most Allow'; Md = 'to **Allow** or less' }
            @{ Operator = 'in'; Title = 'Allow Cortana Above Lock is set to Allow'; Md = 'to **Allow**,' }
        )
        foreach ($case in $cases) {
            $out = New-JLMaesterTest -RepoPath $script:repo @script:Cortana -Operator $case.Operator -ValueDisplayName Allow -WhatIf
            $out.Title | Should -Be $case.Title
            $out.Markdown | Should -Match ([regex]::Escape($case.Md))
        }
    }

    It 'rewrites a test under its own ID with -Replace, alone or from a definition, keeping its Severity and Description' {
        $null = New-JLMaesterTest -RepoPath $script:repo @script:Cortana
        $null = New-JLMaesterTest -RepoPath $script:repo @script:Cortana -Recommendation 1.2 -SettingDisplayName 'Setting 1.2' -FunctionName Test-JLSetting12 -Severity Low
        $replace = @{} + $script:Cortana
        $replace.Remove('Severity'); $replace.Remove('Description')
        $out = New-JLMaesterTest -RepoPath $script:repo @replace -Replace -Operator in -Expected 'a_0', 'a_1' -ValueDisplayName 'Block or Allow'
        $out.Id | Should -Be 'MP.JL.CISW11INT.L1.001'
        $out.Replaces | Should -Be 'Allow Cortana Above Lock is set to Block'
        $ps1 = Read-Text (Join-Path $script:packPath 'tests/Test.MP.JL.CISW11INT.L1.001.ps1')
        $ps1 | Should -Match "Severity     = 'High',"
        $ps1 | Should -Match ([regex]::Escape("        Operator            = 'in'"))
        Read-Text (Join-Path $script:packPath 'tests/Test.MP.JL.CISW11INT.L1.001.md') | Should -Match ('^' + [regex]::Escape("#### Description`n`nCortana should not answer"))
        $readme = @(Get-Content (Join-Path $script:packPath 'README.md') | Where-Object { $_ -like '| MP.*' })
        $readme | Should -Be '| MP.JL.CISW11INT.L1.001 | 1.1 | Allow Cortana Above Lock is set to Block or Allow | High |', '| MP.JL.CISW11INT.L1.002 | 1.2 | Setting 1.2 is set to Block | Low |'
        $changelog = @(Get-Content (Join-Path $script:repo 'CHANGELOG.md') | Where-Object { $_ -like '- **MP.*' })
        $changelog | Should -Be '- **MP.JL.CISW11INT.L1.001** Allow Cortana Above Lock is set to Block or Allow', '- **MP.JL.CISW11INT.L1.002** Setting 1.2 is set to Block'
        (Get-Content (Join-Path $script:packPath 'tests/frameworks/cis-intune-win11-l1.json') -Raw | ConvertFrom-Json).Requirements.Id | Should -Be '1.1', '1.2'
        { Test-JLMaesterPack -RepoPath $script:repo -InformationAction SilentlyContinue } | Should -Not -Throw
        { New-JLMaesterTest -RepoPath $script:repo @replace -Recommendation 9.9 -Replace -WhatIf } | Should -Throw '*exactly one test of recommendation 9.9*'
        # From a definition: the replace entry keeps 002 and its Low severity; a new one takes the next number.
        $definition = Join-Path $script:repo 'replace.json'
        $first = New-Entry '1.2' x x_1 @{ name = 'Setting 1.2'; valueName = 'Allow'; area = 'Above Lock'; functionName = 'Test-JLSetting12'; replace = $true; severity = $null }
        $first.rule.op = 'notEquals'
        $second = New-Entry '1.3' y y_0 @{ severity = 'Medium'; name = 'Setting 1.3'; area = 'Above Lock' }
        Set-Definition $definition $first, $second
        $rows = @(New-JLMaesterTest -RepoPath $script:repo -Path $definition)
        $rows.Id | Should -Be 'MP.JL.CISW11INT.L1.002', 'MP.JL.CISW11INT.L1.003'
        $rows[0].Replaces | Should -Be 'Setting 1.2 is set to Block'
        Read-Text (Join-Path $script:packPath 'tests/Test.MP.JL.CISW11INT.L1.002.ps1') | Should -Match "Severity     = 'Low',"
        @(Get-Content (Join-Path $script:packPath 'README.md') | Where-Object { $_ -like '| MP.*' }).Count | Should -Be 3
    }

    It 'writes a valid test with several expected values' {
        $out = New-JLMaesterTest -RepoPath $script:repo @script:Cortana -Recommendation 1.3 -FunctionName Test-JLMulti -Operator in -Expected 'a_0', 'a_1' -ValueDisplayName 'Block or Disabled'
        Read-Text (Join-Path $script:packPath "tests/Test.$($out.Id).ps1") | Should -Match ([regex]::Escape("[string[]] `$Expected = ('a_0', 'a_1'),"))
        (Get-MtTest -Path $script:packPath | Where-Object Id -EQ $out.Id).IsValid | Should -BeTrue
    }

    It 'makes Area, Product and Feature optional' {
        $parameters = (Get-Command New-JLMaesterTest).Parameters
        foreach ($name in 'Area', 'Product', 'Feature') {
            $parameters[$name].Attributes.Where({ $_ -is [System.Management.Automation.ParameterAttribute] }).Mandatory | Should -Not -Contain $true
        }
    }

    It 'takes Area from the Intune category path, and lets -Area override it' {
        $noArea = @{} + $script:Cortana
        $noArea.Remove('Area')
        $out = New-JLMaesterTest -RepoPath $script:repo @noArea -CategoryPath 'Administrative Templates > Control Panel > Personalization' -WhatIf
        $out.Area | Should -Be 'Personalization'
        $out.Ps1 | Should -Match ([regex]::Escape("Area         = 'Personalization',"))
        # The .md keeps the whole path.
        $out.Markdown | Should -Match ([regex]::Escape('**Administrative Templates > Control Panel > Personalization > Allow Cortana Above Lock**'))
        (New-JLMaesterTest -RepoPath $script:repo @noArea -WhatIf).Area | Should -Be 'Above Lock'
        (New-JLMaesterTest -RepoPath $script:repo @noArea -CategoryPath 'Administrative Templates > Control Panel' -Area 'My section' -WhatIf).Area | Should -Be 'My section'
    }

    It 'asks for -Area when there is no category path, or it is longer than 60 characters' {
        $noArea = @{} + $script:Cortana
        $noArea.Remove('Area')
        $noArea.Remove('CategoryPath')
        { New-JLMaesterTest -RepoPath $script:repo @noArea -WhatIf } | Should -Throw '*Pass -Area: there is no Intune category path*'
        { New-JLMaesterTest -RepoPath $script:repo @noArea -CategoryPath ('A > ' + 'B' * 61) -WhatIf } | Should -Throw '*Pass -Area:*longer than*60 characters*'
        { New-JLMaesterTest -RepoPath $script:repo -Pack cis-win11-intune-l1 -Recommendation 9.2 -Severity Medium -Source compliance `
            -ODataType '#microsoft.graph.windows10CompliancePolicy' -Property bitLockerEnabled -Expected True `
            -SettingDisplayName 'Require BitLocker' -ValueDisplayName Require -WhatIf } | Should -Throw '*Pass -Area*'
    }

    It 'takes Product from the framework file and Feature from the source, and lets -Product and -Feature override them' {
        $out = New-JLMaesterTest -RepoPath $script:repo @script:Cortana -WhatIf
        $out.Ps1 | Should -Match ([regex]::Escape("Product      = 'Intune',"))
        $out.Ps1 | Should -Match ([regex]::Escape("Feature      = 'Device configuration',"))
        $out = New-JLMaesterTest -RepoPath $script:repo @script:Cortana -Product Windows -Feature 'Other feature' -WhatIf
        $out.Ps1 | Should -Match ([regex]::Escape("Product      = 'Windows',"))
        $out.Ps1 | Should -Match ([regex]::Escape("Feature      = 'Other feature',"))
        $compliance = @{ RepoPath = $script:repo; Pack = 'cis-win11-intune-l1'; Recommendation = '9.9'; Severity = 'Medium'; SettingDisplayName = 'Require BitLocker'; ValueDisplayName = 'Require'; Area = 'System Security'; WhatIf = $true }
        (New-JLMaesterTest @compliance -Source compliance -ODataType '#microsoft.graph.windows10CompliancePolicy' -Property bitLockerEnabled -Expected True).Ps1 | Should -Match ([regex]::Escape("Feature      = 'Device compliance',"))
        (New-JLMaesterTest @compliance -Source deviceConfiguration -ODataType '#microsoft.graph.windows10GeneralConfiguration' -Property bitLockerEnabled -Expected True).Ps1 | Should -Match ([regex]::Escape("Feature      = 'Device configuration',"))
        (New-JLMaesterTest @compliance -Source tenantSetting -Property secureByDefault -Expected True).Ps1 | Should -Match ([regex]::Escape("Feature      = 'Tenant administration',"))
        (New-JLMaesterTest @compliance -SkipReason 'Set by script').Ps1 | Should -Match ([regex]::Escape("Feature      = 'Device configuration',"))
    }

    It 'stops when the framework file has no Product and -Product is not passed' {
        $path = Join-Path $script:packPath 'tests/frameworks/cis-intune-win11-l1.json'
        $framework = Get-Content $path -Raw | ConvertFrom-Json
        $framework.PSObject.Properties.Remove('Product')
        $framework | ConvertTo-Json -Depth 5 | Set-Content $path
        { New-JLMaesterTest -RepoPath $script:repo @script:Cortana -WhatIf } | Should -Throw '*has no Product*'
        (New-JLMaesterTest -RepoPath $script:repo @script:Cortana -Product Intune -WhatIf).Ps1 | Should -Match "Product      = 'Intune',"
    }

    It 'bumps the minor version once the current version is released' {
        Push-Location $script:repo
        try {
            git init -q -b main; git -c user.name=t -c user.email=t@t commit -q --allow-empty -m init; git tag cis-win11-intune-l1-v0.1.0
        } finally { Pop-Location }
        $out = New-JLMaesterTest -RepoPath $script:repo @script:Cortana
        $out.PackVersion | Should -Be '0.2.0'
        (Get-Content (Join-Path $script:packPath 'maester-pack.json') -Raw | ConvertFrom-Json).Version | Should -Be '0.2.0'
        Read-Text (Join-Path $script:repo 'CHANGELOG.md') | Should -Match "## cis-win11-intune-l1 0.2.0`n`n- \*\*MP.JL.CISW11INT.L1.001\*\*"
    }

    It 'does not bump an unreleased version' {
        (New-JLMaesterTest -RepoPath $script:repo @script:Cortana).PackVersion | Should -Be '0.1.0'
    }
}

Describe 'New-JLMaesterTest -Path' {
    BeforeAll {
        function Get-RepoHash([string] $Repo) { Get-ChildItem $Repo -Recurse -File | ForEach-Object { "$($_.FullName)|$((Get-FileHash $_.FullName).Hash)" } }
        function New-CortanaEntry {
            $entry = New-Entry '1.1' device_vendor_msft_policy_config_abovelock_allowcortanaabovelock device_vendor_msft_policy_config_abovelock_allowcortanaabovelock_0 @{
                name = 'Allow Cortana Above Lock'; area = 'Above Lock'; description = 'Cortana should not answer voice requests while the device is locked.' }
            $entry
        }
        function New-ThreeEntry {
            New-CortanaEntry
            New-Entry '1.2' device_vendor_msft_policy_config_abovelock_allowtoasts device_vendor_msft_policy_config_abovelock_allowtoasts_0 @{ name = 'Allow Toasts' }
            $list = New-Entry '1.3' some_setting a_0 @{ severity = 'Medium'; name = 'Some Setting'; valueName = 'Block or Disabled' }
            $list.rule = @{ op = 'onlyFrom'; values = @('a_0', 'a_1') }
            $list
        }
    }
    BeforeEach {
        $script:repo = New-FixtureRepo
        $null = New-FixturePack -Repo $script:repo
        $script:packPath = Join-Path $script:repo 'cis-win11-intune-l1'
        $script:definition = Join-Path $script:repo 'definitions/cis-win11-intune-l1.json'
    }

    It 'writes a test per entry, and the pack passes every check' {
        Set-Definition $script:definition @(New-ThreeEntry)
        $out = @(New-JLMaesterTest -RepoPath $script:repo -Path $script:definition)
        $out.Id | Should -Be 'MP.JL.CISW11INT.L1.001', 'MP.JL.CISW11INT.L1.002', 'MP.JL.CISW11INT.L1.003'
        $out.Entry | Should -Be 1, 2, 3
        # The first entry writes the same file as a single run.
        Read-Text (Join-Path $script:packPath 'tests/Test.MP.JL.CISW11INT.L1.001.ps1') | Should -BeExactly $script:CortanaPs1
        Read-Text (Join-Path $script:packPath 'tests/Test.MP.JL.CISW11INT.L1.002.md') | Should -Match ('^' + [regex]::Escape("#### Description`n`nCIS Microsoft Intune for Windows 11 Benchmark, recommendation 1.2 (Level 1)."))
        Read-Text (Join-Path $script:packPath 'tests/Test.MP.JL.CISW11INT.L1.003.ps1') | Should -Match ([regex]::Escape("[string[]] `$Expected = ('a_0', 'a_1'),"))
        (Get-Content (Join-Path $script:packPath 'tests/frameworks/cis-intune-win11-l1.json') -Raw | ConvertFrom-Json).Requirements.Id | Should -Be '1.1', '1.2', '1.3'
        @(Get-Content (Join-Path $script:repo 'CHANGELOG.md') | Where-Object { $_ -like '- **MP.*' }).Count | Should -Be 3
        { Test-JLMaesterPack -RepoPath $script:repo -InformationAction SilentlyContinue } | Should -Not -Throw
    }

    It 'numbers the entries on from the tests the pack already has' {
        $null = New-JLMaesterTest -RepoPath $script:repo @script:Cortana
        Set-Definition $script:definition @(New-ThreeEntry | Select-Object -Skip 1)
        $out = @(New-JLMaesterTest -RepoPath $script:repo -Path $script:definition -WhatIf)
        $out.Id | Should -Be 'MP.JL.CISW11INT.L1.002', 'MP.JL.CISW11INT.L1.003'
    }

    It 'returns every draft and writes nothing with -WhatIf' {
        Set-Definition $script:definition @(New-ThreeEntry)
        $before = Get-RepoHash $script:repo
        $out = @(New-JLMaesterTest -RepoPath $script:repo -Path $script:definition -WhatIf)
        $out.Count | Should -Be 3
        $out[0].Ps1 + "`n" | Should -BeExactly $script:CortanaPs1
        Get-RepoHash $script:repo | Should -Be $before
    }

    It 'writes nothing when an entry fails, and names every failing entry' {
        Set-Definition $script:definition @((New-CortanaEntry), (New-Entry '1.2' x x_0 @{ severity = $null }), (New-Entry '1.4' y y_0 @{ severity = 'Bad' }))
        $before = Get-RepoHash $script:repo
        { New-JLMaesterTest -RepoPath $script:repo -Path $script:definition } | Should -Throw '*2 of 3 test(s)*nothing was written*Entry 2 (1.2): missing Severity*Entry 3 (1.4):*'
        Get-RepoHash $script:repo | Should -Be $before
    }

    It 'writes nothing for a misspelled field, and refuses two tests with one function name' {
        Set-Definition $script:definition (New-Entry '1.1' x x_0 @{ severty = 'High' })
        { New-JLMaesterTest -RepoPath $script:repo -Path $script:definition } | Should -Throw "*Entry 1 (1.1): unknown field 'severty'*"
        Set-Definition $script:definition @((New-Entry '1.1' x x_0), (New-Entry '1.2' x x_0))
        { New-JLMaesterTest -RepoPath $script:repo -Path $script:definition } | Should -Throw '*Test-JLX is the function of entries 1 and 2*'
    }

    It 'takes parameters passed with -Path as defaults, and -Pack over the file''s pack' {
        Set-Definition $script:definition (New-Entry '1.1' a a_0 @{ severity = $null }) -Pack other-pack
        $out = @(New-JLMaesterTest -RepoPath $script:repo -Path $script:definition -Pack cis-win11-intune-l1 -Severity Low -WhatIf)
        $out[0].Ps1 | Should -Match "Severity     = 'Low',"
    }

    It 'refuses -FromPolicy and -NoChildren with -Path, which would read the tenant' {
        Set-Definition $script:definition (New-CortanaEntry)
        { New-JLMaesterTest -RepoPath $script:repo -Path $script:definition -FromPolicy 'W11*' -WhatIf } | Should -Throw '*leave out -FromPolicy*'
        { New-JLMaesterTest -RepoPath $script:repo -Path $script:definition -NoChildren -WhatIf } | Should -Throw '*leave out -NoChildren*'
    }

    It 'lists the entries without a ref, and stops when none has one' {
        Set-Definition $script:definition @((New-CortanaEntry), (New-Entry $null y y_0))
        $null = New-JLMaesterTest -RepoPath $script:repo -Path $script:definition -WhatIf -WarningVariable warned -WarningAction SilentlyContinue
        "$warned" | Should -Match 'Skipped 1 entries without a ref: entry 2 \(Setting y\)'
        Set-Definition $script:definition (New-Entry $null y y_0)
        { New-JLMaesterTest -RepoPath $script:repo -Path $script:definition -WarningAction SilentlyContinue } | Should -Throw '*has no entry with a ref*'
        { New-JLMaesterTest -RepoPath $script:repo -Path (Join-Path $script:repo 'missing.json') } | Should -Throw '*does not exist*'
    }
}

Describe 'Find-JLIntuneSetting and New-JLMaesterTest -FromPolicy' {
    BeforeAll {
        Mock Get-MgContext -ModuleName JLMaesterTools { [pscustomobject]@{ TenantId = 'tenant' } }
        Mock Invoke-MgGraphRequest -ModuleName JLMaesterTools {
            switch -Regex ($Uri) {
                '^beta/deviceManagement/deviceConfigurations$' {
                    [pscustomobject]@{ value = @(
                            [pscustomobject]@{
                                '@odata.type'                         = '#microsoft.graph.iosGeneralDeviceConfiguration'
                                id                                    = 'd1'
                                displayName                           = 'IOS_D_CISL1_Restrictions'
                                version                               = 3
                                roleScopeTagIds                       = @('0')
                                supportsScopeTags                     = $true
                                iCloudBlockBackup                     = $true
                                siriBlocked                           = $false
                                passcodeMinimumLength                 = 6
                                # Immediately: a value, not the default.
                                passcodeMinutesOfInactivityBeforeLock = 0
                                passcodeExpirationDays                = $null
                                passcodeRequiredType                  = 'alphanumeric'
                                safariCookieSettings                  = 'browserDefault'
                                emailInDomainSuffixes                 = @('contoso.com', 'fabrikam.com')
                                networkUsageRules                     = @()
                                appsVisibilityList                    = @([pscustomobject]@{ name = 'App' })
                                mediaContentRatingAustralia           = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.mediaContentRatingAustralia'; movieRating = 'mature'; tvRating = 'allAllowed' }
                            }
                            [pscustomobject]@{ '@odata.type' = '#microsoft.graph.iosGeneralDeviceConfiguration'; id = 'd2'; displayName = 'IOS_D_CISL1_Restrictions2'; iCloudBlockBackup = $true }
                            [pscustomobject]@{ '@odata.type' = '#microsoft.graph.iosDeviceFeaturesConfiguration'; id = 'd3'; displayName = 'IOS_D_CISL1_Features'; lockScreenFootnote = 'Return to IT'; wallpaperDisplayLocation = 'notConfigured' }
                            [pscustomobject]@{ '@odata.type' = '#microsoft.graph.iosGeneralDeviceConfiguration'; id = 'd4'; displayName = 'Other'; cameraBlocked = $true }
                        )
                    }
                }
                '^beta/deviceManagement/deviceCompliancePolicies\?\$expand=scheduledActionsForRule' {
                    [pscustomobject]@{ value = @(
                            [pscustomobject]@{ '@odata.type' = '#microsoft.graph.iosCompliancePolicy'; id = 'c1'; displayName = 'IOS_D_CISL1_Compliance'; securityBlockJailbrokenDevices = $true; deviceThreatProtectionRequiredSecurityLevel = 'unavailable'; osMinimumVersion = '26.0'
                                scheduledActionsForRule = @([pscustomobject]@{ ruleName = 'PasswordRequired'; scheduledActionConfigurations = @(
                                        [pscustomobject]@{ actionType = 'block'; gracePeriodHours = 0 }
                                        [pscustomobject]@{ actionType = 'notification'; gracePeriodHours = 72 }
                                    ) })
                            }
                        )
                    }
                }
                '^beta/deviceManagement/configurationPolicies\?' {
                    [pscustomobject]@{ value = @(
                            [pscustomobject]@{ id = 'p1'; name = 'W11_D_CISL1_AboveLock'; platforms = 'windows10'; templateReference = [pscustomobject]@{ templateFamily = 'none' } }
                            [pscustomobject]@{ id = 'p2'; name = 'Other'; platforms = 'windows10' }
                            # An Endpoint security policy: its tests get Feature Endpoint security.
                            [pscustomobject]@{ id = 'p3'; name = 'W11_D_CISL1_SMB'; platforms = 'windows10'; templateReference = [pscustomobject]@{ templateFamily = 'endpointSecurityAttackSurfaceReduction' } }
                            [pscustomobject]@{ id = 'p4'; name = 'MAC_D_CISL1_Energy'; platforms = 'macOS' }
                        )
                    }
                }
                # macOS Energy Saver: the same settings under each power source, as group settings.
                "^beta/deviceManagement/configurationPolicies\('p4'\)/settings" {
                    $power = {
                        param($Group, $Timer, $Wake)
                        [pscustomobject]@{
                            settingInstance    = [pscustomobject]@{
                                '@odata.type'               = '#microsoft.graph.deviceManagementConfigurationGroupSettingInstance'
                                settingDefinitionId         = "mcx_$Group"
                                groupSettingValue           = [pscustomobject]@{ children = @(
                                        [pscustomobject]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationSimpleSettingInstance'; settingDefinitionId = "mcx_$($Group)_display sleep timer"; simpleSettingValue = [pscustomobject]@{ value = $Timer } }
                                        [pscustomobject]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'; settingDefinitionId = "mcx_$($Group)_wake on lan"; choiceSettingValue = [pscustomobject]@{ value = "mcx_$($Group)_wake on lan_$Wake"; children = @() } }
                                    ) }
                            }
                            settingDefinitions = @(
                                [pscustomobject]@{ id = "mcx_$Group"; displayName = $Group; categoryId = $Group }
                                [pscustomobject]@{ id = "mcx_$($Group)_display sleep timer"; displayName = 'Display Sleep Timer'; categoryId = $Group }
                                [pscustomobject]@{ id = "mcx_$($Group)_wake on lan"; displayName = 'Wake on LAN'; categoryId = $Group; options = @(
                                        [pscustomobject]@{ itemId = "mcx_$($Group)_wake on lan_0"; displayName = 'False' }
                                        [pscustomobject]@{ itemId = "mcx_$($Group)_wake on lan_1"; displayName = 'True' }) }
                            )
                        }
                    }
                    [pscustomobject]@{ value = @((& $power desktop 10 0), (& $power battery 5 0)) }
                }
                "^beta/deviceManagement/configurationCategories\('desktop'\)$" { [pscustomobject]@{ id = 'desktop'; displayName = 'Desktop Power'; parentCategoryId = 'energy' } }
                "^beta/deviceManagement/configurationCategories\('battery'\)$" { [pscustomobject]@{ id = 'battery'; displayName = 'Laptop Battery Power'; parentCategoryId = 'energy' } }
                "^beta/deviceManagement/configurationCategories\('energy'\)$" { [pscustomobject]@{ id = 'energy'; displayName = 'Energy Saver'; parentCategoryId = '00000000-0000-0000-0000-000000000000' } }
                "^beta/deviceManagement/configurationPolicies\('p1'\)/settings" {
                    [pscustomobject]@{ value = @([pscustomobject]@{
                                settingInstance    = [pscustomobject]@{
                                    '@odata.type'       = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'
                                    settingDefinitionId = 'device_vendor_msft_policy_config_abovelock_allowcortanaabovelock'
                                    choiceSettingValue  = [pscustomobject]@{ value = 'device_vendor_msft_policy_config_abovelock_allowcortanaabovelock_0'; children = @() }
                                }
                                settingDefinitions = @([pscustomobject]@{
                                        id          = 'device_vendor_msft_policy_config_abovelock_allowcortanaabovelock'
                                        displayName = 'Allow Cortana Above Lock'
                                        categoryId  = 'cat1'
                                        infoUrls    = @('https://learn.microsoft.com/windows/client-management/mdm/policy-csp-abovelock')
                                        options     = @(
                                            [pscustomobject]@{ itemId = 'device_vendor_msft_policy_config_abovelock_allowcortanaabovelock_0'; displayName = 'Block' }
                                            [pscustomobject]@{ itemId = 'device_vendor_msft_policy_config_abovelock_allowcortanaabovelock_1'; displayName = 'Allow' }
                                        )
                                    })
                            })
                    }
                }
                # As the tenant returns them: Above Lock is its own root; Personalization is under Control Panel under
                # the Administrative Templates root.
                # An Administrative Templates setting with a child under Enabled, as the SMB v1 client driver one.
                "^beta/deviceManagement/configurationPolicies\('p3'\)/settings" {
                    [pscustomobject]@{ value = @([pscustomobject]@{
                                settingInstance    = [pscustomobject]@{
                                    '@odata.type'       = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'
                                    settingDefinitionId = 'smb'
                                    choiceSettingValue  = [pscustomobject]@{ value = 'smb_1'; children = @(
                                            [pscustomobject]@{
                                                '@odata.type'       = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'
                                                settingDefinitionId = 'smb_driver'
                                                choiceSettingValue  = [pscustomobject]@{ value = 'smb_driver_4'; children = @() }
                                            }) }
                                }
                                settingDefinitions = @(
                                    [pscustomobject]@{ id = 'smb'; displayName = 'Configure SMB v1 client driver'; categoryId = 'pers'; options = @(
                                            [pscustomobject]@{ itemId = 'smb_0'; displayName = 'Disabled' }
                                            [pscustomobject]@{ itemId = 'smb_1'; displayName = 'Enabled' }) }
                                    [pscustomobject]@{ id = 'smb_driver'; displayName = 'Configure MrxSmb10 driver'; categoryId = 'pers'; options = @(
                                            [pscustomobject]@{ itemId = 'smb_driver_2'; displayName = 'Manual start (default)' }
                                            [pscustomobject]@{ itemId = 'smb_driver_4'; displayName = 'Disable driver (recommended)' }) }
                                )
                            }
                            # A parent with two children that the benchmark numbers separately, as Configure RPC connection settings.
                            [pscustomobject]@{
                                settingInstance    = [pscustomobject]@{
                                    '@odata.type'       = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'
                                    settingDefinitionId = 'rpc'
                                    choiceSettingValue  = [pscustomobject]@{ value = 'rpc_1'; children = @(
                                            [pscustomobject]@{
                                                '@odata.type'       = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'
                                                settingDefinitionId = 'rpc_protocol'
                                                choiceSettingValue  = [pscustomobject]@{ value = 'rpc_protocol_0'; children = @() }
                                            }
                                            [pscustomobject]@{
                                                '@odata.type'       = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'
                                                settingDefinitionId = 'rpc_auth'
                                                choiceSettingValue  = [pscustomobject]@{ value = 'rpc_auth_0'; children = @() }
                                            }) }
                                }
                                settingDefinitions = @(
                                    [pscustomobject]@{ id = 'rpc'; displayName = 'Configure RPC connection settings'; categoryId = 'pers'; options = @(
                                            [pscustomobject]@{ itemId = 'rpc_0'; displayName = 'Disabled' }
                                            [pscustomobject]@{ itemId = 'rpc_1'; displayName = 'Enabled' }) }
                                    [pscustomobject]@{ id = 'rpc_protocol'; displayName = 'Protocol to use for outgoing RPC connections:'; categoryId = 'pers'; options = @(
                                            [pscustomobject]@{ itemId = 'rpc_protocol_0'; displayName = 'RPC over TCP' }
                                            [pscustomobject]@{ itemId = 'rpc_protocol_1'; displayName = 'RPC over named pipes' }) }
                                    [pscustomobject]@{ id = 'rpc_auth'; displayName = 'Use authentication for outgoing RPC connections:'; categoryId = 'pers'; options = @(
                                            [pscustomobject]@{ itemId = 'rpc_auth_0'; displayName = 'Default' }
                                            [pscustomobject]@{ itemId = 'rpc_auth_1'; displayName = 'Authentication enabled' }) }
                                )
                            }
                            # A parent whose child is a list, as Prevent installation of devices using drivers that match
                            # these device setup classes: one row holds every value of the list.
                            [pscustomobject]@{
                                settingInstance    = [pscustomobject]@{
                                    '@odata.type'       = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'
                                    settingDefinitionId = 'dev'
                                    choiceSettingValue  = [pscustomobject]@{ value = 'dev_1'; children = @(
                                            [pscustomobject]@{
                                                '@odata.type'                = '#microsoft.graph.deviceManagementConfigurationSimpleSettingCollectionInstance'
                                                settingDefinitionId          = 'dev_list'
                                                simpleSettingCollectionValue = @([pscustomobject]@{ value = '{class-a}' }, [pscustomobject]@{ value = '{class-b}' })
                                            }) }
                                }
                                settingDefinitions = @(
                                    [pscustomobject]@{ id = 'dev'; displayName = 'Prevent installation of devices using drivers that match these device setup classes'; categoryId = 'pers'; options = @(
                                            [pscustomobject]@{ itemId = 'dev_0'; displayName = 'Disabled' }
                                            [pscustomobject]@{ itemId = 'dev_1'; displayName = 'Enabled' }) }
                                    [pscustomobject]@{ id = 'dev_list'; displayName = 'Prevented Classes'; categoryId = 'pers' }
                                )
                            }
                            # A user right: several accounts.
                            [pscustomobject]@{
                                settingInstance    = [pscustomobject]@{
                                    '@odata.type'                 = '#microsoft.graph.deviceManagementConfigurationSimpleSettingCollectionInstance'
                                    settingDefinitionId           = 'ur_network'
                                    simpleSettingCollectionValue  = @([pscustomobject]@{ value = '*S-1-5-32-544' }, [pscustomobject]@{ value = '*S-1-5-32-555' })
                                }
                                settingDefinitions = @([pscustomobject]@{ id = 'ur_network'; displayName = 'Access From Network '; categoryId = 'pers' })
                            })
                    }
                }
                "^beta/deviceManagement/configurationCategories\('cat1'\)$" { [pscustomobject]@{ id = 'cat1'; displayName = 'Above Lock'; parentCategoryId = '00000000-0000-0000-0000-000000000000'; rootCategoryId = 'cat1' } }
                "^beta/deviceManagement/configurationCategories\('pers'\)$" { [pscustomobject]@{ id = 'pers'; displayName = 'Personalization'; parentCategoryId = 'cp'; rootCategoryId = 'admx' } }
                "^beta/deviceManagement/configurationCategories\('cp'\)$" { [pscustomobject]@{ id = 'cp'; displayName = 'Control Panel'; parentCategoryId = 'admx'; rootCategoryId = 'admx' } }
                "^beta/deviceManagement/configurationCategories\('admx'\)$" { [pscustomobject]@{ id = 'admx'; displayName = 'Administrative Templates'; parentCategoryId = '00000000-0000-0000-0000-000000000000'; rootCategoryId = 'admx' } }
                default { throw "Unexpected Graph call: $Uri" }
            }
        }
    }

    It 'finds the setting with its value, labels, category and options' {
        $hit = @(Find-JLIntuneSetting -PolicyName 'W11_D_CISL1_*' -Name 'Allow Cortana*')
        $hit.Count | Should -Be 1
        $hit[0].SettingDefinitionId | Should -Be 'device_vendor_msft_policy_config_abovelock_allowcortanaabovelock'
        $hit[0].ValueDisplayName | Should -Be 'Block'
        $hit[0].CategoryPath | Should -Be 'Above Lock'
        $hit[0].Options.DisplayName | Should -Be 'Block', 'Allow'
        $hit[0].Platform | Should -Be 'windows10'
    }

    It 'includes the root category in the path' {
        InModuleScope JLMaesterTools {
            $script:JLCategoryCache = $null
            Get-JLCategoryPath -CategoryId pers | Should -Be 'Administrative Templates > Control Panel > Personalization'
            Get-JLCategoryPath -CategoryId cat1 | Should -Be 'Above Lock'
        }
    }

    It 'warns and returns nothing when no policy matches' {
        Find-JLIntuneSetting -PolicyName 'Nope' -WarningVariable w -WarningAction SilentlyContinue | Should -BeNullOrEmpty
        $w | Should -Match 'No settings catalog policy'
    }

    It 'fills the test from the policy and writes the same file as the manual parameters' {
        $repo = New-FixtureRepo
        $null = New-FixturePack -Repo $repo
        $out = New-JLMaesterTest -RepoPath $repo -Pack cis-win11-intune-l1 -Recommendation 1.1 -Severity High -FromPolicy 'W11_D_CISL1_*' -SettingDisplayName 'Allow Cortana*' -Description 'Cortana should not answer voice requests while the device is locked.' -Area 'Above Lock'
        $out.Title | Should -Be 'Allow Cortana Above Lock is set to Block'
        Read-Text (Join-Path $repo 'cis-win11-intune-l1/tests/Test.MP.JL.CISW11INT.L1.001.ps1') | Should -BeExactly $script:CortanaPs1
        Read-Text (Join-Path $repo 'cis-win11-intune-l1/tests/Test.MP.JL.CISW11INT.L1.001.md') | Should -Match ([regex]::Escape('- [Microsoft Learn](https://learn.microsoft.com/windows/client-management/mdm/policy-csp-abovelock)'))
    }

    It 'checks the children the policy configures under the setting' {
        $repo = New-FixtureRepo
        $null = New-FixturePack -Repo $repo
        $out = New-JLMaesterTest -RepoPath $repo -Pack cis-win11-intune-l1 -Recommendation 4.4.2 -Severity High -FromPolicy 'W11_D_CISL1_*' -SettingDisplayName 'Configure SMB v1 client driver' -ValueDisplayName Enabled -Area 'MS Security Guide'
        $out.Title | Should -Be 'Configure SMB v1 client driver is set to Enabled: Disable driver (recommended)'
        # Read from an Endpoint security policy.
        $out.Ps1 | Should -Match ([regex]::Escape("Feature      = 'Endpoint security',"))
        $out.Children.SettingDefinitionId | Should -Be 'smb_driver'
        $ps1 = Read-Text (Join-Path $repo 'cis-win11-intune-l1/tests/Test.MP.JL.CISW11INT.L1.001.ps1')
        $ps1 | Should -Match ([regex]::Escape("[string[]] `$ChildSettingDefinitionId = 'smb_driver',"))
        $ps1 | Should -Match ([regex]::Escape("[string[]] `$ChildExpected = 'smb_driver_4',"))
        $ps1 | Should -Match ([regex]::Escape('        SettingDefinitionId      = $SettingDefinitionId'))
        $ps1 | Should -Match ([regex]::Escape('        ChildSettingDefinitionId = $ChildSettingDefinitionId'))
        $md = Read-Text (Join-Path $repo 'cis-win11-intune-l1/tests/Test.MP.JL.CISW11INT.L1.001.md')
        $md | Should -Match ([regex]::Escape('to **Enabled**, with **Configure MrxSmb10 driver** set to **Disable driver (recommended)** in the same policy, and no other'))
        $md | Should -Match ([regex]::Escape('and set it to **Enabled**, then set **Configure MrxSmb10 driver** to **Disable driver (recommended)**.'))
        $test = Get-MtTest -Path (Join-Path $repo 'cis-win11-intune-l1') | Where-Object Id -EQ 'MP.JL.CISW11INT.L1.001'
        $test.IsValid | Should -BeTrue
        @($test.Parameters.Name) | Should -Contain 'ChildExpected'
        { Test-JLMaesterPack -RepoPath $repo -InformationAction SilentlyContinue } | Should -Not -Throw
    }

    It 'checks only the setting with -NoChildren, and refuses child parameters that do not pair up' {
        $repo = New-FixtureRepo
        $null = New-FixturePack -Repo $repo
        $common = @{ RepoPath = $repo; Pack = 'cis-win11-intune-l1'; Recommendation = '4.4.2'; Severity = 'High'; Area = 'MS Security Guide'; WhatIf = $true }
        $out = New-JLMaesterTest @common -FromPolicy 'W11_D_CISL1_*' -SettingDisplayName 'Configure SMB v1 client driver' -ValueDisplayName Enabled -NoChildren
        $out.Title | Should -Be 'Configure SMB v1 client driver is set to Enabled'
        $out.Ps1 | Should -Not -Match 'Child'
        { New-JLMaesterTest @common -SettingDefinitionId smb -Expected smb_1 -SettingDisplayName 'Configure SMB v1 client driver' -ValueDisplayName Enabled -ChildSettingDefinitionId smb_driver -ChildExpected smb_driver_4 } | Should -Throw '*pass one of each per child setting*'
    }

    It 'checks only the children -ChildSettingDefinitionId picks, with names and values from the policy' {
        $repo = New-FixtureRepo
        $null = New-FixturePack -Repo $repo
        # Ids only: the names, values and category all come from the policy.
        $common = @{ RepoPath = $repo; Pack = 'cis-win11-intune-l1'; Severity = 'High'; FromPolicy = 'W11_D_CISL1_*'; SettingDefinitionId = 'rpc'; WhatIf = $true }
        $out = New-JLMaesterTest @common -Recommendation 4.7.3 -ChildSettingDefinitionId rpc_protocol
        $out.Title | Should -Be 'Configure RPC connection settings: Protocol to use for outgoing RPC connections is set to Enabled: RPC over TCP'
        $out.FunctionName | Should -Be 'Test-JLRpcProtocol'
        $out.Markdown | Should -Match ([regex]::Escape('with **Protocol to use for outgoing RPC connections** set to **RPC over TCP** in the same policy'))
        $out.Children.SettingDefinitionId | Should -Be 'rpc_protocol'
        $out.Ps1 | Should -Not -Match 'rpc_auth'
        # Without -ChildSettingDefinitionId every child is checked, as before.
        (New-JLMaesterTest @common -Recommendation 4.7.3).Children.SettingDefinitionId | Should -Be 'rpc_protocol', 'rpc_auth'
        { New-JLMaesterTest @common -Recommendation 4.7.3 -ChildSettingDefinitionId nope } | Should -Throw "*'nope' is not one of the children*rpc_protocol (Protocol to use for outgoing RPC connections), rpc_auth (Use authentication for outgoing RPC connections)*"
        # Names given with picked children replace the policy's; without picked children they are refused.
        (New-JLMaesterTest @common -Recommendation 4.7.3 -ChildSettingDefinitionId rpc_protocol -ChildValueDisplayName 'TCP').Title | Should -Be 'Configure RPC connection settings: Protocol to use for outgoing RPC connections is set to Enabled: TCP'
        { New-JLMaesterTest @common -Recommendation 4.7.3 -ChildValueDisplayName 'TCP' } | Should -Throw '*pass -ChildSettingDefinitionId too*'
        { New-JLMaesterTest @common -Recommendation 4.7.3 -ChildSettingDefinitionId rpc_protocol -ChildValueDisplayName 'a', 'b' } | Should -Throw '*one per picked child*'
        # -ChildExpected replaces the policy's value; the child stays picked (named in the title and function), and the
        # policy must still configure it.
        $out = New-JLMaesterTest @common -Recommendation 4.7.3 -ChildSettingDefinitionId rpc_protocol -ChildExpected rpc_protocol_1 -ChildDisplayName 'Protocol' -ChildValueDisplayName 'RPC over named pipes'
        $out.Children.Expected | Should -Be 'rpc_protocol_1'
        $out.Title | Should -Be 'Configure RPC connection settings: Protocol is set to Enabled: RPC over named pipes'
        $out.FunctionName | Should -Be 'Test-JLRpcProtocol'
        { New-JLMaesterTest @common -Recommendation 4.7.3 -ChildSettingDefinitionId nope -ChildExpected nope_1 -ChildDisplayName 'Nope' -ChildValueDisplayName 'One' } | Should -Throw "*'nope' is not one of the children*"
        { New-JLMaesterTest @common -Recommendation 4.7.3 -ChildExpected rpc_protocol_1 } | Should -Throw '*pass -ChildSettingDefinitionId too*'
    }

    It 'checks a picked list child with -ChildExpected, and refuses one without it' {
        $common = @{ RepoPath = (New-FixtureRepo); Pack = 'cis-win11-intune-l1'; Severity = 'High'; FromPolicy = 'W11_D_CISL1_*'; SettingDefinitionId = 'dev'; Recommendation = '4.10.9.1.3'; WhatIf = $true }
        $null = New-FixturePack -Repo $common.RepoPath
        $out = New-JLMaesterTest @common -ChildSettingDefinitionId dev_list -ChildOperator contains -ChildExpected '{class-a}|{class-b}' -ChildValueDisplayName 'Classes A and B'
        $out.Children.SettingDefinitionId | Should -Be 'dev_list'
        $out.Children.Expected | Should -Be '{class-a}|{class-b}'
        $out.Title | Should -Be 'Prevent installation of devices using drivers that match these device setup classes: Prevented Classes is set to Enabled: Classes A and B'
        $out.Ps1 | Should -Match ([regex]::Escape("[string[]] `$ChildExpected = '{class-a}|{class-b}',"))
        $out.Ps1 | Should -Match ([regex]::Escape("[string[]] `$ChildOperator = 'contains',"))
        { New-JLMaesterTest @common -ChildSettingDefinitionId dev_list } | Should -Throw "*'Prevented Classes' has 2 values; pick it with -ChildSettingDefinitionId and pass -ChildExpected*"
        { New-JLMaesterTest @common } | Should -Throw "*'Prevented Classes' has 2 values*"
    }

    It 'escapes Markdown in the names and values the .md shows, so \\*\NETLOGON shows as written' {
        $repo = New-FixtureRepo
        $null = New-FixturePack -Repo $repo
        $out = New-JLMaesterTest -RepoPath $repo -Pack cis-win11-intune-l1 -Recommendation 4.6.11.1 -Severity High -SettingDefinitionId unc -Expected unc_1 `
            -SettingDisplayName 'Hardened UNC Paths' -ValueDisplayName Enabled -CategoryPath 'Network Provider' -ChildSettingDefinitionId unc_key `
            -ChildOperator contains -ChildExpected '\\*\NETLOGON|\\*\SYSVOL' -ChildDisplayName Name -ChildValueDisplayName '\\*\NETLOGON and \\*\SYSVOL' -WhatIf
        $out.Markdown | Should -Match ([regex]::Escape('**Name** set to **\\\\\*\\NETLOGON and \\\\\*\\SYSVOL**'))
        # The test file keeps the values as they are.
        $out.Ps1 | Should -Match ([regex]::Escape("[string[]] `$ChildExpected = '\\*\NETLOGON|\\*\SYSVOL',"))
    }

    It 'compares a picked child with -ChildOperator: in by hand, exists with no value from the policy' {
        $repo = New-FixtureRepo
        $null = New-FixturePack -Repo $repo
        $common = @{ RepoPath = $repo; Pack = 'cis-win11-intune-l1'; Severity = 'High'; FromPolicy = 'W11_D_CISL1_*'; SettingDefinitionId = 'rpc' }
        $out = New-JLMaesterTest @common -Recommendation 4.7.3 -ChildSettingDefinitionId rpc_protocol -ChildOperator in -ChildExpected 'rpc_protocol_0|rpc_protocol_1' -ChildDisplayName 'Protocol' -ChildValueDisplayName 'TCP or named pipes'
        $out.Title | Should -Be 'Configure RPC connection settings: Protocol is set to Enabled: TCP or named pipes'
        $ps1 = Read-Text (Join-Path $repo "cis-win11-intune-l1/tests/Test.$($out.Id).ps1")
        $ps1 | Should -Match ([regex]::Escape("[string[]] `$ChildExpected = 'rpc_protocol_0|rpc_protocol_1',"))
        $ps1 | Should -Match ([regex]::Escape("[string[]] `$ChildOperator = 'in',"))
        $ps1 | Should -Match ([regex]::Escape('        ChildOperator            = $ChildOperator'))
        # exists: the policy's value stays out of the test, and the title says any value unless named.
        $out = New-JLMaesterTest @common -Recommendation 4.7.4 -ChildSettingDefinitionId rpc_auth -ChildOperator exists -FunctionName Test-JLRpcAuthAny
        $out.Title | Should -Be 'Configure RPC connection settings: Use authentication for outgoing RPC connections is set to Enabled: any value'
        $ps1 = Read-Text (Join-Path $repo "cis-win11-intune-l1/tests/Test.$($out.Id).ps1")
        $ps1 | Should -Match ([regex]::Escape("[string[]] `$ChildExpected = '',"))
        $ps1 | Should -Not -Match 'rpc_auth_0'
        (Get-MtTest -Path (Join-Path $repo 'cis-win11-intune-l1')).IsValid | Should -Not -Contain $false
        { Test-JLMaesterPack -RepoPath $repo -InformationAction SilentlyContinue } | Should -Not -Throw
        { New-JLMaesterTest @common -Recommendation 4.7.5 -ChildSettingDefinitionId rpc_auth -ChildOperator ge, eq -WhatIf } | Should -Throw '*one operator per child setting*'
    }

    It 'names the function after the setting definition id' {
        InModuleScope JLMaesterTools {
            ConvertTo-JLPascalCase -Text 'admx_eventlog_channel_log_retention_2' | Should -Be 'AdmxEventlogChannelLogRetention2'
        }
        $repo = New-FixtureRepo
        $null = New-FixturePack -Repo $repo
        $common = @{ RepoPath = $repo; Pack = 'cis-win11-intune-l1'; Severity = 'High'; Expected = 'x_1'; ValueDisplayName = 'Enabled'; CategoryPath = 'Event Log Service > Security'; WhatIf = $true }
        (New-JLMaesterTest @common -Recommendation 9.1 -SettingDefinitionId device_vendor_msft_policy_config_admx_eventlog_channel_log_retention_2 -SettingDisplayName 'Control Event Log behavior').FunctionName | Should -Be 'Test-JLAdmxEventlogChannelLogRetention2'
        (New-JLMaesterTest @common -Recommendation 9.2 -SettingDefinitionId user_vendor_msft_policy_config_experience_allowspotlightcollection -SettingDisplayName 'Allow Spotlight Collection (User)').FunctionName | Should -Be 'Test-JLUserExperienceAllowspotlightcollection'
        (New-JLMaesterTest @common -Recommendation 9.3 -SettingDefinitionId vendor_msft_firewall_mdmstore_privateprofile_enablefirewall -SettingDisplayName 'Enable Private Network Firewall').FunctionName | Should -Be 'Test-JLFirewallMdmstorePrivateprofileEnablefirewall'
        (New-JLMaesterTest @common -Recommendation 9.4 -SettingDefinitionId device_vendor_msft_laps_policies_backupdirectory -SettingDisplayName 'Backup Directory').FunctionName | Should -Be 'Test-JLLapsPoliciesBackupdirectory'
        $compliance = @{ RepoPath = $repo; Pack = 'cis-win11-intune-l1'; Severity = 'High'; Source = 'compliance'; ODataType = '#microsoft.graph.windows10CompliancePolicy'; Property = 'bitLockerEnabled'; Expected = 'True'; SettingDisplayName = 'Require BitLocker'; ValueDisplayName = 'Require'; Area = 'Device Health'; WhatIf = $true }
        (New-JLMaesterTest @compliance -Recommendation 9.5).FunctionName | Should -Be 'Test-JLWindows10CompliancePolicyBitLockerEnabled'
        # -FunctionName still overrides it.
        (New-JLMaesterTest @common -Recommendation 9.6 -SettingDefinitionId a_b -SettingDisplayName 'A B' -FunctionName Test-JLMine).FunctionName | Should -Be 'Test-JLMine'
    }

    It 'checks a setting with several values with in' {
        $repo = New-FixtureRepo
        $null = New-FixturePack -Repo $repo
        $out = New-JLMaesterTest -RepoPath $repo -Pack cis-win11-intune-l1 -Recommendation 90.2 -Severity High -FromPolicy 'W11_D_CISL1_*' -SettingDefinitionId ur_network
        $out.Expected | Should -Be '*S-1-5-32-544', '*S-1-5-32-555'
        # Intune's name ends in a space; the title and .md leave it out.
        $out.Title | Should -BeLike 'Access From Network is set to *'
        $out.Markdown | Should -Match ([regex]::Escape('> Personalization > Access From Network** to'))
        $ps1 = Read-Text (Join-Path $repo 'cis-win11-intune-l1/tests/Test.MP.JL.CISW11INT.L1.001.ps1')
        $ps1 | Should -Match "Operator\s+= 'in'"
        $ps1 | Should -Match ([regex]::Escape("[string[]] `$Expected = ('*S-1-5-32-544', '*S-1-5-32-555'),"))
        { Test-JLMaesterPack -RepoPath $repo -InformationAction SilentlyContinue } | Should -Not -Throw
        # An -Operator passed is kept.
        { New-JLMaesterTest -RepoPath $repo -Pack cis-win11-intune-l1 -Recommendation 90.3 -Severity High -FromPolicy 'W11_D_CISL1_*' -SettingDefinitionId ur_network -Operator eq -WhatIf } | Should -Throw '*Operator eq takes one expected value*'
    }

    It 'leaves the policy''s value out of an exists test' {
        $repo = New-FixtureRepo
        $null = New-FixturePack -Repo $repo
        $out = New-JLMaesterTest -RepoPath $repo -Pack cis-win11-intune-l1 -Recommendation 49.9 -Severity High -FromPolicy 'W11_D_CISL1_*' -SettingDefinitionId device_vendor_msft_policy_config_abovelock_allowcortanaabovelock -Operator exists -Area 'Above Lock'
        $out.Title | Should -Be 'Allow Cortana Above Lock is configured'
        $out.Expected | Should -BeNullOrEmpty
        $ps1 = Read-Text (Join-Path $repo "cis-win11-intune-l1/tests/Test.$($out.Id).ps1")
        $ps1 | Should -Match ([regex]::Escape('        [string[]] $Expected,'))
        $ps1 | Should -Match "Operator\s+= 'exists'"
        $ps1 | Should -Not -Match 'allowcortanaabovelock_0'
        $md = Read-Text (Join-Path $repo "cis-win11-intune-l1/tests/Test.$($out.Id).md")
        $md | Should -Match ([regex]::Escape('sets **Above Lock > Allow Cortana Above Lock** to any value'))
        $md | Should -Not -Match 'Block'
        { Test-JLMaesterPack -RepoPath $repo -InformationAction SilentlyContinue } | Should -Not -Throw
    }

    It 'builds from an exported definition the same files as -FromPolicy' {
        $built = New-FixtureRepo
        $null = New-FixturePack -Repo $built
        $path = (Export-JLMaesterTestDefinition -PolicyName 'W11_D_CISL1_*' -Pack cis-win11-intune-l1 -BaselineId cis-win11-l1 -RepoPath $built).Path
        Get-Content $path -Raw | Should -Match ('"retrieved": "{0}"' -f [datetime]::Now.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture))
        $json = Get-Content $path -Raw | ConvertFrom-Json
        $refs = @{ 'device_vendor_msft_policy_config_abovelock_allowcortanaabovelock' = '1.1'; 'smb' = '4.4.2'; 'smb smb_driver' = '4.4.3'; 'ur_network' = '90.2' }
        $key = { param($r) @(@($r.target.id) + @($r.children.id) | Where-Object { $_ }) -join ' ' }
        $json.recommendations = @($json.recommendations | Where-Object { $refs[(& $key $_)] })
        foreach ($r in $json.recommendations) { $r.ref = $refs[(& $key $r)]; $r.test.severity = 'High' }
        $json | ConvertTo-Json -Depth 20 | Set-Content $path
        $null = New-JLMaesterTest -RepoPath $built -Path $path -WarningAction SilentlyContinue

        $single = New-FixtureRepo
        $null = New-FixturePack -Repo $single
        $common = @{ RepoPath = $single; Pack = 'cis-win11-intune-l1'; Severity = 'High'; FromPolicy = 'W11_D_CISL1_*' }
        $null = New-JLMaesterTest @common -Recommendation 1.1 -SettingDefinitionId device_vendor_msft_policy_config_abovelock_allowcortanaabovelock
        $null = New-JLMaesterTest @common -Recommendation 4.4.2 -SettingDefinitionId smb -NoChildren
        $null = New-JLMaesterTest @common -Recommendation 4.4.3 -SettingDefinitionId smb -ChildSettingDefinitionId smb_driver
        $null = New-JLMaesterTest @common -Recommendation 90.2 -SettingDefinitionId ur_network
        Get-TestText $built | Should -BeExactly (Get-TestText $single)
        { Test-JLMaesterPack -RepoPath $built -InformationAction SilentlyContinue } | Should -Not -Throw
    }

    It 'writes a test of the setting alone and one per child from an exported definition' {
        $repo = New-FixtureRepo
        $null = New-FixturePack -Repo $repo
        $path = (Export-JLMaesterTestDefinition -PolicyName 'W11_D_CISL1_*' -Pack cis-win11-intune-l1 -BaselineId cis-win11-l1 -RepoPath $repo).Path
        $json = Get-Content $path -Raw | ConvertFrom-Json
        $json.recommendations = @($json.recommendations | Where-Object { $_.target.id -eq 'rpc' })
        foreach ($r in $json.recommendations) { $r.test.severity = 'High' }
        $json | ConvertTo-Json -Depth 20 | Set-Content $path
        $out = @(New-JLMaesterTest -RepoPath $repo -Path $path)
        $out.Title | Should -Be 'Configure RPC connection settings is set to Enabled',
            'Configure RPC connection settings: Protocol to use for outgoing RPC connections is set to Enabled: RPC over TCP',
            'Configure RPC connection settings: Use authentication for outgoing RPC connections is set to Enabled: Default'
        $out.Children | Should -Be '', 'Protocol to use for outgoing RPC connections = RPC over TCP', 'Use authentication for outgoing RPC connections = Default'
        Read-Text (Join-Path $repo 'cis-win11-intune-l1/tests/Test.MP.JL.CISW11INT.L1.002.ps1') | Should -Match '^function Test-JLRpcProtocol \{'
        { Test-JLMaesterPack -RepoPath $repo -InformationAction SilentlyContinue } | Should -Not -Throw
    }

    It 'checks several settings in one test, from the policy or a definition, and the pack still passes every check' {
        $repo = New-FixtureRepo
        $null = New-FixturePack -Repo $repo
        $timers = 'mcx_desktop_display sleep timer', 'mcx_battery_display sleep timer'
        # One value for all of them: a match pattern for "10 or less, but not 0".
        $out = New-JLMaesterTest -RepoPath $repo -Pack cis-win11-intune-l1 -Recommendation 2.11.1.1 -Severity Medium -FromPolicy 'MAC_D_CISL1_*' -SettingDefinitionId $timers -Operator match -Expected '^([1-9]|10)$' -ValueDisplayName '10 or less, but not 0'
        $out.Title | Should -Be 'Display Sleep Timer is set to 10 or less, but not 0'
        $out.Area | Should -Be 'Energy Saver'
        $out.FunctionName | Should -Be 'Test-JLMcxDisplaySleepTimer'
        $out.SettingDefinitionId | Should -Be $timers
        $ps1 = Read-Text (Join-Path $repo 'cis-win11-intune-l1/tests/Test.MP.JL.CISW11INT.L1.001.ps1')
        $ps1 | Should -Match ([regex]::Escape("[string[]] `$SettingDefinitionId = ('mcx_desktop_display sleep timer', 'mcx_battery_display sleep timer'),"))
        $ps1 | Should -Match ([regex]::Escape("[string[]] `$Expected = '^([1-9]|10)$',"))
        $ps1 | Should -Match "Operator\s+= 'match'"
        $out.Markdown | Should -Match ([regex]::Escape('set each of **Energy Saver > Desktop Power > Display Sleep Timer** and **Energy Saver > Laptop Battery Power > Display Sleep Timer** to **10 or less, but not 0**'))
        $out.Markdown | Should -Match ([regex]::Escape('2. Add **Energy Saver** > **Desktop Power** > **Display Sleep Timer** and **Energy Saver** > **Laptop Battery Power** > **Display Sleep Timer** and set each to'))
        $out.Markdown | Should -Match 'policies for macOS set each of'

        # A choice setting: the label picks each setting's own option id.
        $null = New-JLMaesterTest -RepoPath $repo -Pack cis-win11-intune-l1 -Recommendation 2.11.1.3 -Severity Medium -FromPolicy 'MAC_D_CISL1_*' -SettingDefinitionId 'mcx_desktop_wake on lan', 'mcx_battery_wake on lan' -ValueDisplayName False
        Read-Text (Join-Path $repo 'cis-win11-intune-l1/tests/Test.MP.JL.CISW11INT.L1.002.ps1') | Should -Match ([regex]::Escape("[string[]] `$Expected = ('mcx_desktop_wake on lan_0', 'mcx_battery_wake on lan_0'),"))
        { Test-JLMaesterPack -RepoPath $repo -InformationAction SilentlyContinue } | Should -Not -Throw

        # The same two tests from a definition, where the settings of each share a ref.
        $built = New-FixtureRepo
        $null = New-FixturePack -Repo $built
        $path = (Export-JLMaesterTestDefinition -PolicyName 'MAC_D_CISL1_*' -Pack cis-win11-intune-l1 -BaselineId cis-macos-l1 -RepoPath $built).Path
        $json = Get-Content $path -Raw | ConvertFrom-Json
        foreach ($r in $json.recommendations) {
            $r.test.severity = 'Medium'
            if ($r.target.id -like '*display sleep timer') {
                $r.ref = '2.11.1.1'
                $r.rule = [pscustomobject]@{ op = 'matches'; value = '^([1-9]|10)$' }
                $r.test.valueName = '10 or less, but not 0'
            } else { $r.ref = '2.11.1.3' }
        }
        # Timers first, as the single runs were numbered.
        $json.recommendations = @($json.recommendations | Sort-Object ref -Stable)
        $json | ConvertTo-Json -Depth 20 | Set-Content $path
        $null = New-JLMaesterTest -RepoPath $built -Path $path
        Get-TestText $built | Should -BeExactly (Get-TestText $repo)

        # Export leaves out the settings the tests check.
        $null = Export-JLMaesterTestDefinition -PolicyName 'MAC_D_CISL1_*' -Pack cis-win11-intune-l1 -BaselineId cis-macos-l1 -RepoPath $repo
        @((Get-Content (Join-Path $repo 'definitions/cis-win11-intune-l1.json') -Raw | ConvertFrom-Json).recommendations).Count | Should -Be 0

        { New-JLMaesterTest -RepoPath $repo -Pack cis-win11-intune-l1 -Recommendation 9.9 -Severity Medium -SettingDefinitionId $timers -Expected 1 -SettingDisplayName T -ValueDisplayName 1 -CategoryPath C -WhatIf } | Should -Throw '*need -FromPolicy*'
        { New-JLMaesterTest -RepoPath $repo -Pack cis-win11-intune-l1 -Recommendation 9.9 -Severity Medium -FromPolicy 'MAC_D_CISL1_*' -SettingDefinitionId $timers -Expected 1, 2, 3 -ValueDisplayName 1 -WhatIf } | Should -Throw '*one value for all of them, or one per setting*'
        { New-JLMaesterTest -RepoPath $repo -Pack cis-win11-intune-l1 -Recommendation 9.9 -Severity Medium -FromPolicy 'MAC_D_CISL1_*' -SettingDefinitionId $timers -ChildSettingDefinitionId x -WhatIf } | Should -Throw '*one -SettingDefinitionId*'
        { New-JLMaesterTest -RepoPath $repo -Pack cis-win11-intune-l1 -Recommendation 9.9 -Severity Medium -FromPolicy 'MAC_D_CISL1_*' -SettingDefinitionId 'mcx_desktop_display sleep timer', nope -WhatIf } | Should -Throw "*sets 'nope'*"
    }

    It 'builds tests of configuration profiles and compliance policies from a definition' {
        $repo = New-FixtureRepo
        $null = New-FixturePack -Repo $repo
        $path = Join-Path $repo 'ios.json'
        $common = @{ PolicyName = 'IOS_D_CISL1_*'; Pack = 'cis-win11-intune-l1'; BaselineId = 'cis-ios-l1'; RepoPath = $repo; Path = $path; WarningAction = 'SilentlyContinue' }
        $null = Export-JLMaesterTestDefinition @common -WarningVariable warned
        "$warned" | Should -Match 'IOS_D_CISL1_Restrictions: left out appsVisibilityList'
        $json = Get-Content $path -Raw | ConvertFrom-Json
        $row = { param($Property) $json.recommendations | Where-Object { $_.target.property -eq $Property } }

        # Fill in the entries: the benchmark's name and the section; the rest stays as exported.
        $backup = & $row iCloudBlockBackup
        $backup.ref = '3.3.9'
        $backup.test.name = 'Block iCloud backup'
        $backup.test.categoryPath = 'Device Restrictions > Cloud and Storage'
        $jail = & $row securityBlockJailbrokenDevices
        $jail.ref = '4.1'
        $jail.test.name = 'Jailbroken devices'
        $jail.test.valueName = 'Block'
        (& $row 'mediaContentRatingAustralia.movieRating').ref = '9.3'
        $action = & $row 'scheduledActionsForRule.scheduledActionConfigurations[actionType=block].gracePeriodHours'
        $action.ref = '4.3'
        $action.test.name = 'Mark device noncompliant'
        $action.test.valueName = 'Immediately'
        $action.test.categoryPath = 'Compliance > Actions for noncompliance'
        $filled = 'iCloudBlockBackup', 'securityBlockJailbrokenDevices', 'mediaContentRatingAustralia.movieRating', $action.target.property
        $json.recommendations = @($json.recommendations | Where-Object { $_.target.property -in $filled })
        $json | ConvertTo-Json -Depth 20 | Set-Content $path
        $out = @(New-JLMaesterTest -RepoPath $repo -Path $path -Severity High -WarningAction SilentlyContinue)
        $out.Title | Should -Be 'Block iCloud backup is set to Yes', 'mediaContentRatingAustralia.movieRating is set to mature', 'Jailbroken devices is set to Block', 'Mark device noncompliant is set to Immediately'
        $out.Area | Should -Be 'Cloud and Storage', 'Device Restrictions', 'Compliance', 'Actions for noncompliance'
        { Test-JLMaesterPack -RepoPath $repo -InformationAction SilentlyContinue } | Should -Not -Throw

        # The tested properties are left out; the others stay.
        $null = Export-JLMaesterTestDefinition @common -Force
        (Get-Content $path -Raw | ConvertFrom-Json).recommendations.target.property | Should -Be 'passcodeMinimumLength', 'passcodeMinutesOfInactivityBeforeLock', 'passcodeRequiredType', 'emailInDomainSuffixes', 'lockScreenFootnote', 'osMinimumVersion',
        'scheduledActionsForRule.scheduledActionConfigurations[actionType=notification].gracePeriodHours'

        { Export-JLMaesterTestDefinition -PolicyName 'Nothing*' -Pack cis-win11-intune-l1 -BaselineId x -RepoPath $repo } | Should -Throw "*named like 'Nothing*'*"
    }

    It 'writes a test of a tenant setting' {
        $repo = New-FixtureRepo
        $null = New-FixturePack -Repo $repo
        $tenant = @{ RepoPath = $repo; Pack = 'cis-win11-intune-l1'; Severity = 'Medium'; Source = 'tenantSetting'; CategoryPath = 'Compliance > Compliance policy settings' }
        $out = New-JLMaesterTest @tenant -Recommendation 4.6 -Property secureByDefault -Expected true -SettingDisplayName 'Mark devices with no compliance policy assigned as' -ValueDisplayName 'Not compliant'
        $out.FunctionName | Should -Be 'Test-JLSecureByDefault'
        $out.Area | Should -Be 'Compliance policy settings'
        $ps1 = Read-Text $out.Files[0]
        $ps1 | Should -Match ([regex]::Escape("[string] `$Source = 'tenantSetting',"))
        $ps1 | Should -Not -Match 'ODataType'
        $md = Read-Text $out.Files[1]
        $md | Should -Match "The test passes when the tenant's Compliance policy settings set"
        $md | Should -Match ([regex]::Escape('go to **Devices** > **Compliance** > **Compliance policy settings**'))
        $days = New-JLMaesterTest @tenant -Recommendation 4.7 -Property deviceComplianceCheckinThresholdDays -Operator le -Expected 7 -SettingDisplayName 'Compliance status validity period (days)' -ValueDisplayName 7
        $days.Title | Should -Be 'Compliance status validity period (days) is at most 7'
        { Test-JLMaesterPack -RepoPath $repo -InformationAction SilentlyContinue } | Should -Not -Throw
        { New-JLMaesterTest @tenant -Recommendation 4.8 -Expected true -SettingDisplayName A -ValueDisplayName B -WhatIf } | Should -Throw '*needs -Property*'
        { New-JLMaesterTest @tenant -Recommendation 4.8 -Property x -ODataType y -Expected true -SettingDisplayName A -ValueDisplayName B -WhatIf } | Should -Throw '*-ODataType is for*'
    }

    It 'picks another option by its label' {
        $repo = New-FixtureRepo
        $null = New-FixturePack -Repo $repo
        $out = New-JLMaesterTest -RepoPath $repo -Pack cis-win11-intune-l1 -Recommendation 1.1 -Severity High -FromPolicy 'W11_D_CISL1_*' -SettingDisplayName 'Allow Cortana Above Lock' -ValueDisplayName Allow -Description 'x' -Product Intune -Feature F -Area A -WhatIf
        $out.Expected | Should -Be 'device_vendor_msft_policy_config_abovelock_allowcortanaabovelock_1'
        { New-JLMaesterTest -RepoPath $repo -Pack cis-win11-intune-l1 -Recommendation 1.1 -Severity High -FromPolicy 'W11_D_CISL1_*' -SettingDisplayName 'Allow Cortana Above Lock' -ValueDisplayName Maybe -Description 'x' -Product Intune -Feature F -Area A -WhatIf } | Should -Throw '*no option labelled*Block*Allow*'
    }
    It 'writes a definition of the policies, one entry per setting and per child, ref filled and severity empty' {
        $repo = New-FixtureRepo
        $null = New-FixturePack -Repo $repo
        $result = Export-JLMaesterTestDefinition -PolicyName 'W11_D_CISL1_*' -Pack cis-win11-intune-l1 -BaselineId cis-win11-l1 -RepoPath $repo
        $path = Join-Path $repo 'definitions/cis-win11-intune-l1.json'
        $result.Path | Should -Be $path
        $result.Entries | Should -Be 9
        $json = Get-Content $path -Raw | ConvertFrom-Json
        $json.schemaVersion | Should -Be 1
        $json.baseline.id | Should -Be 'cis-win11-l1'
        $json.baseline.name | Should -Be 'CIS Microsoft Intune for Windows 11 Benchmark'
        $json.baseline.version | Should -Be '5.0.0'
        $json.pack | Should -Be 'cis-win11-intune-l1'
        $json.policies | Should -Be 'W11_D_CISL1_*'
        $json.PSObject.Properties.Name | Should -Not -Contain 'compliancePolicies'
        $all = @($json.recommendations)
        $all.target.id | Should -Be 'device_vendor_msft_policy_config_abovelock_allowcortanaabovelock', 'smb', 'smb', 'rpc', 'rpc', 'rpc', 'dev', 'dev', 'ur_network'
        @($all | Where-Object { $null -ne $_.test.severity }).Count | Should -Be 0
        foreach ($entry in $all) {
            $category = (@($entry.test.categoryPath -split '>')[-1] -replace '\s+settings\s*$', '') -replace '[^A-Za-z0-9]', ''
            $entry.ref | Should -Match "^$category\.\d+$"
        }
        @($all.ref | Select-Object -Unique).Count | Should -Be $all.Count
        $all[0].ref | Should -Be 'AboveLock.1'
        $above = $all[0]
        $above.rule.op | Should -Be 'equals'
        $above.rule.value | Should -Be 'device_vendor_msft_policy_config_abovelock_allowcortanaabovelock_0'
        $above.test.name | Should -Be 'Allow Cortana Above Lock'
        $above.test.valueName | Should -Be 'Block'
        $above.test.categoryPath | Should -Be 'Above Lock'
        $above.test.platform | Should -Be 'windows10'
        $above.test.cspUrl | Should -Be 'https://learn.microsoft.com/windows/client-management/mdm/policy-csp-abovelock'
        $above.PSObject.Properties.Name | Should -Not -Contain 'children'
        # A setting with children: the setting alone, then one entry per child.
        foreach ($i in 1, 3, 6) {
            $all[$i].PSObject.Properties.Name | Should -Not -Contain 'children'
            $all[$i].test.PSObject.Properties.Name | Should -Not -Contain 'namedByChild'
        }
        foreach ($i in 2, 4, 5, 7) {
            @($all[$i].children).Count | Should -Be 1
            $all[$i].test.namedByChild | Should -BeTrue
        }
        $all[1].test.feature | Should -Be 'Endpoint security'
        $all[2].test.feature | Should -Be 'Endpoint security'
        $all[2].children.id | Should -Be 'smb_driver'
        $all[2].children[0].rule.value | Should -Be 'smb_driver_4'
        $all[2].children[0].valueName | Should -Be 'Disable driver (recommended)'
        $all[4].children.id | Should -Be 'rpc_protocol'
        $all[4].children[0].name | Should -Be 'Protocol to use for outgoing RPC connections'
        $all[5].children.id | Should -Be 'rpc_auth'
        $all[7].children[0].rule.op | Should -Be 'onlyFrom'
        $all[7].children[0].rule.values | Should -Be '{class-a}', '{class-b}'
        $all[8].rule.op | Should -Be 'onlyFrom'
        $all[8].rule.values | Should -Be '*S-1-5-32-544', '*S-1-5-32-555'
        $all[8].test.name | Should -Be 'Access From Network'
    }

    It 'numbers a ref after the highest one the pack has in its category' {
        $repo = New-FixtureRepo
        $null = New-FixturePack -Repo $repo
        $framework = Join-Path $repo 'cis-win11-intune-l1/tests/frameworks/cis-intune-win11-l1.json'
        $json = Get-Content $framework -Raw | ConvertFrom-Json
        $json.Requirements = @([pscustomobject]@{ Id = 'AboveLock.7' }, [pscustomobject]@{ Id = 'AboveLock.2' }, [pscustomobject]@{ Id = '1.1' })
        $json | ConvertTo-Json -Depth 5 | Set-Content $framework
        $path = (Export-JLMaesterTestDefinition -PolicyName 'W11_D_CISL1_*' -Pack cis-win11-intune-l1 -BaselineId cis-win11-l1 -RepoPath $repo).Path
        (Get-Content $path -Raw | ConvertFrom-Json).recommendations[0].ref | Should -Be 'AboveLock.8'
    }

    It 'writes profile and compliance properties to a definition' {
        $repo = New-FixtureRepo
        $null = New-FixturePack -Repo $repo
        $path = Join-Path $repo 'ios.json'
        $null = Export-JLMaesterTestDefinition -PolicyName 'IOS_D_CISL1_*' -Pack cis-win11-intune-l1 -BaselineId cis-ios-l1 -Path $path -RepoPath $repo -WarningAction SilentlyContinue
        $json = Get-Content $path -Raw | ConvertFrom-Json
        $all = @($json.recommendations)
        $all.target.property | Should -Be 'iCloudBlockBackup', 'passcodeMinimumLength', 'passcodeMinutesOfInactivityBeforeLock', 'passcodeRequiredType', 'emailInDomainSuffixes',
        'mediaContentRatingAustralia.movieRating', 'lockScreenFootnote', 'securityBlockJailbrokenDevices', 'osMinimumVersion',
        'scheduledActionsForRule.scheduledActionConfigurations[actionType=block].gracePeriodHours', 'scheduledActionsForRule.scheduledActionConfigurations[actionType=notification].gracePeriodHours'
        $all[0].target.type | Should -Be 'deviceConfiguration'
        $all[0].target.odataType | Should -Be 'microsoft.graph.iosGeneralDeviceConfiguration'
        $all[0].rule.value | Should -Be 'true'
        $all[0].test.name | Should -Be 'iCloudBlockBackup'
        $all[0].test.valueName | Should -Be 'Yes'
        $all[0].test.categoryPath | Should -Be 'Device Restrictions'
        $all[4].rule.op | Should -Be 'onlyFrom'
        $json.compliancePolicies | Should -Be 'IOS_D_CISL1_*'
    }

    It 'leaves out of a definition what the pack already tests' {
        $repo = New-FixtureRepo
        $null = New-FixturePack -Repo $repo
        $null = New-JLMaesterTest -RepoPath $repo @script:Cortana
        $common = @{ RepoPath = $repo; Pack = 'cis-win11-intune-l1'; Severity = 'High'; FromPolicy = 'W11_D_CISL1_*'; SettingDefinitionId = 'rpc' }
        $null = New-JLMaesterTest @common -Recommendation 4.7.3 -ChildSettingDefinitionId rpc_protocol
        $null = Export-JLMaesterTestDefinition -PolicyName 'W11_D_CISL1_*' -Pack cis-win11-intune-l1 -BaselineId cis-win11-l1 -RepoPath $repo
        $all = @((Get-Content (Join-Path $repo 'definitions/cis-win11-intune-l1.json') -Raw | ConvertFrom-Json).recommendations)
        $all.target.id | Should -Be 'smb', 'smb', 'rpc', 'rpc', 'dev', 'dev', 'ur_network'
        # rpc: the setting alone, then only its untested child.
        $all[2].PSObject.Properties.Name | Should -Not -Contain 'children'
        $all[3].children.id | Should -Be 'rpc_auth'
        $all[3].test.namedByChild | Should -BeTrue
    }

    It 'still exports the children of a setting a test checks alone' {
        $repo = New-FixtureRepo
        $null = New-FixturePack -Repo $repo
        $null = New-JLMaesterTest -RepoPath $repo -Pack cis-win11-intune-l1 -Severity High -FromPolicy 'W11_D_CISL1_*' -SettingDefinitionId smb -NoChildren -Recommendation 4.4.2
        $null = Export-JLMaesterTestDefinition -PolicyName 'W11_D_CISL1_*' -Pack cis-win11-intune-l1 -BaselineId cis-win11-l1 -RepoPath $repo
        $smb = @((Get-Content (Join-Path $repo 'definitions/cis-win11-intune-l1.json') -Raw | ConvertFrom-Json).recommendations | Where-Object { $_.target.id -eq 'smb' })
        $smb.Count | Should -Be 1
        $smb[0].children.id | Should -Be 'smb_driver'
        $smb[0].test.namedByChild | Should -BeTrue
    }

    It 'does not overwrite a definition without -Force, and takes a relative -Path from the current location' {
        $repo = New-FixtureRepo
        $null = New-FixturePack -Repo $repo
        $common = @{ PolicyName = 'W11_D_CISL1_*'; Pack = 'cis-win11-intune-l1'; BaselineId = 'cis-win11-l1'; RepoPath = $repo; Path = 'filled.json' }
        Push-Location $repo
        try { $null = Export-JLMaesterTestDefinition @common } finally { Pop-Location }
        $path = Join-Path $repo 'filled.json'
        Add-Content $path ' '
        $hash = (Get-FileHash $path).Hash
        { Push-Location $repo; try { Export-JLMaesterTestDefinition @common } finally { Pop-Location } } | Should -Throw '*already exists*-Force*'
        (Get-FileHash $path).Hash | Should -Be $hash
        Push-Location $repo
        try { $null = Export-JLMaesterTestDefinition @common -Force } finally { Pop-Location }
        (Get-FileHash $path).Hash | Should -Not -Be $hash
    }

    It 'writes no definition with -WhatIf' {
        $repo = New-FixtureRepo
        $null = New-FixturePack -Repo $repo
        $null = Export-JLMaesterTestDefinition -PolicyName 'W11_D_CISL1_*' -Pack cis-win11-intune-l1 -BaselineId cis-win11-l1 -RepoPath $repo -WhatIf
        Test-Path (Join-Path $repo 'definitions') | Should -BeFalse
    }
}

Describe 'Sync-JLMaesterHelper' {
    It 'refuses a helper file that does not hold exactly one function named after it' {
        $repo = New-FixtureRepo
        $null = New-FixturePack -Repo $repo
        Set-Content (Join-Path $repo 'shared/helpers/Get-JlTwo.ps1') "function Get-JlTwo {}`nfunction Get-JlOther {}"
        { Sync-JLMaesterHelper -RepoPath $repo -Check -InformationAction SilentlyContinue } | Should -Throw '*exactly one function*'
    }

    It 'reports a pack whose helpers are out of date, and fixes it' {
        $repo = New-FixtureRepo
        $null = New-FixturePack -Repo $repo
        Add-Content (Join-Path $repo 'shared/helpers/Test-JlIntuneSetting.ps1') '# changed'
        { Sync-JLMaesterHelper -RepoPath $repo -Check -InformationAction SilentlyContinue } | Should -Throw '*out of sync*'
        Sync-JLMaesterHelper -RepoPath $repo -InformationAction SilentlyContinue
        { Sync-JLMaesterHelper -RepoPath $repo -Check -InformationAction SilentlyContinue } | Should -Not -Throw
    }
}

Describe 'customProfile definitions' {
    BeforeAll {
        function New-ProfileEntry($Ref, [string] $PayloadType, $Key, [string] $Op, $Value, [hashtable] $Test = @{}) {
            $fields = @{ severity = 'Medium'; name = 'Camera'; valueName = 'False'; area = 'Restrictions' }
            foreach ($name in $Test.Keys) { $fields[$name] = $Test[$name] }
            $rule = @{ op = $Op }
            if ($Op -in 'includes', 'onlyFrom', 'notOneOf') { $rule.values = @($Value) } elseif ($null -ne $Value) { $rule.value = $Value }
            @{ ref = $Ref; target = @{ type = 'customProfile'; payloadType = $PayloadType; key = $Key }; rule = $rule; test = $fields }
        }
        function New-CameraEntry([hashtable] $Test = @{}) { New-ProfileEntry 'APPL-27-002017' 'com.apple.applicationaccess' 'allowCamera' 'equals' $false $Test }
        function Read-Entry([object[]] $Recommendations) {
            $path = Join-Path $TestDrive "$([guid]::NewGuid().ToString('N')).json"
            Set-Definition $path $Recommendations
            InModuleScope JLMaesterTools -Parameters @{ Path = $path } { ConvertFrom-JLDefinition -Path $Path }
        }
        # The fixture pack with a helpers-local stub, as dod-macos-intune has.
        function Add-ProfileHelper([string] $Repo) {
            $pack = Join-Path $Repo 'cis-win11-intune-l1'
            $null = New-Item -ItemType Directory -Path (Join-Path $pack 'helpers-local') -Force
            Set-Content -LiteralPath (Join-Path $pack 'helpers-local/Test-JlIntuneCustomProfileSetting.ps1') -Value @'
function Test-JlIntuneCustomProfileSetting {
    [CmdletBinding()]
    param([Parameter(ValueFromRemainingArguments)] $Rest)
    $true
}
'@
            $manifest = Join-Path $pack 'maester-pack.json'
            $json = Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json
            $json.Helpers = @('helpers', 'helpers-local')
            Set-Content -LiteralPath $manifest -Value ($json | ConvertTo-Json -Depth 6)
        }
        function Get-ProfileHash([string] $Repo) { Get-ChildItem $Repo -Recurse -File | ForEach-Object { "$($_.FullName)|$((Get-FileHash $_.FullName).Hash)" } }
    }

    Context 'reading' {
        It 'maps an entry to one setting' {
            $p = (Read-Entry (New-CameraEntry)).Entries[0].Params
            $p.Source | Should -Be 'customProfile'
            $p.Operator | Should -Be 'eq'
            @($p.ProfileSetting).Count | Should -Be 1
            $p.ProfileSetting[0].PayloadType | Should -Be 'com.apple.applicationaccess'
            $p.ProfileSetting[0].Key | Should -Be 'allowCamera'
            $p.ProfileSetting[0].Operator | Should -Be 'eq'
            $p.ProfileSetting[0].Expected | Should -Be 'false'
            $p.SettingDisplayName | Should -Be 'Camera'
            $p.Keys | Should -Not -Contain 'Expected'
        }

        It 'takes a key path' {
            $entry = (Read-Entry (New-ProfileEntry 'R-1' x @('customRegex', 'passwordContentRegex') 'exists' $null)).Entries[0]
            $entry.Error | Should -BeNullOrEmpty
            $entry.Params.ProfileSetting[0].Key | Should -Be 'customRegex', 'passwordContentRegex'
        }

        It 'merges the entries of one ref into one test of several settings' {
            $out = Read-Entry @(
                (New-ProfileEntry 'R-1' com.apple.MCX DisableGuestAccount equals $true)
                (New-ProfileEntry 'R-1' com.apple.MCX EnableGuestAccount equals $false))
            @($out.Entries).Count | Should -Be 1
            $out.Entries[0].Error | Should -BeNullOrEmpty
            $out.Entries[0].Params.ProfileSetting.Key | ForEach-Object { $_ } | Should -Be 'DisableGuestAccount', 'EnableGuestAccount'
            $out.Entries[0].Params.ProfileSetting.Expected | ForEach-Object { $_ } | Should -Be 'true', 'false'
        }

        It 'refuses <Case>' -ForEach @(
            @{ Case = 'a repeated key'; Second = { New-ProfileEntry 'R-1' x a equals 1 }; Message = '*repeat*' }
            @{ Case = 'entries with differing severity'; Second = { New-ProfileEntry 'R-1' x b equals 1 @{ severity = 'High' } }; Message = '*differ in severity*' }
            @{ Case = 'a mix with another target type'; Second = { New-Entry 'R-1' s s_0 }; Message = '*can share one test*' }
        ) {
            $out = Read-Entry @((New-ProfileEntry 'R-1' x a equals 1), (& $Second))
            $out.Entries[0].Ref | Should -Be 'R-1'
            $out.Entries[0].Error | Should -BeLike $Message
        }

        It 'refuses an entry with <Case>' -ForEach @(
            @{ Case = 'no value'; Entry = { New-ProfileEntry 'R-1' x a equals $null }; Message = '*value*' }
            @{ Case = 'an empty key'; Entry = { New-ProfileEntry 'R-1' x '' equals 1 }; Message = '*key*' }
            @{ Case = 'no payload type'; Entry = { New-ProfileEntry 'R-1' '' a equals 1 }; Message = '*needs a payloadType*' }
            @{ Case = 'a slash in a key name'; Entry = { New-ProfileEntry 'R-1' x 'a/b' equals 1 }; Message = '*/*' }
            @{ Case = 'a bar in a list value'; Entry = { New-ProfileEntry 'R-1' x a includes 'b|c' }; Message = '*|*' }
        ) {
            (Read-Entry (& $Entry)).Entries[0].Error | Should -BeLike $Message
        }
    }

    Context 'building' {
        BeforeEach {
            $script:repo = New-FixtureRepo
            $null = New-FixturePack -Repo $script:repo
            Add-ProfileHelper $script:repo
            $script:packPath = Join-Path $script:repo 'cis-win11-intune-l1'
            $script:definition = Join-Path $script:repo 'definitions/cis-win11-intune-l1.json'
        }

        It 'writes a test the pack accepts' {
            Set-Definition $script:definition @(
                (New-ProfileEntry 'R-1' com.apple.MCX DisableGuestAccount equals $true @{ name = 'Guest account'; valueName = 'Disabled' })
                (New-ProfileEntry 'R-1' com.apple.MCX EnableGuestAccount equals $false @{ name = 'Guest account'; valueName = 'Disabled' }))
            $out = @(New-JLMaesterTest -RepoPath $script:repo -Path $script:definition)
            $out.Title | Should -Be 'Guest account is set to Disabled'
            $ps1 = Read-Text (Join-Path $script:packPath 'tests/Test.MP.JL.CISW11INT.L1.001.ps1')
            $ps1 | Should -Match ([regex]::Escape('function Test-JLMCXDisableGuestAccountEnableGuestAccount {'))
            $ps1 | Should -Match ([regex]::Escape(@'
        # Per setting, same position in each list: the payload type, the key (/ goes into a dictionary or list), how it
        # is compared, and the required value.
        [string[]] $PayloadType = ('com.apple.MCX', 'com.apple.MCX'),
        [string[]] $Key = ('DisableGuestAccount', 'EnableGuestAccount'),
        [string[]] $Operator = ('eq', 'eq'),
        [string[]] $Expected = ('true', 'false'),
'@.Replace("`r`n", "`n")))
            $ps1 | Should -Match ([regex]::Escape('Test-JlIntuneCustomProfileSetting @Params'))
            $ps1 | Should -Match "Feature\s+= 'Device configuration'"
            $ps1 | Should -Not -Match 'Test-JlIntuneSetting'
            $md = Read-Text (Join-Path $script:packPath 'tests/Test.MP.JL.CISW11INT.L1.001.md')
            $md | Should -Match ([regex]::Escape('`EnableGuestAccount` in `com.apple.MCX` is `false`'))
            $md | Should -Match ([regex]::Escape('set `DisableGuestAccount` in `com.apple.MCX` to `true`'))
            $md | Should -Match 'Templates\*\* > \*\*Custom'
            { Test-JLMaesterPack -RepoPath $script:repo -InformationAction SilentlyContinue } | Should -Not -Throw
        }

        It 'names rules on one list key apart' {
            Set-Definition $script:definition @(
                (New-ProfileEntry 'R-1' com.apple.SetupAssistant.managed SkipSetupItems includes Siri @{ name = 'Setup items'; valueName = 'Siri' })
                (New-ProfileEntry 'R-2' com.apple.SetupAssistant.managed SkipSetupItems includes Privacy @{ name = 'Setup items'; valueName = 'Privacy' }))
            $out = @(New-JLMaesterTest -RepoPath $script:repo -Path $script:definition -WhatIf)
            $out[0].Ps1 | Should -Match ([regex]::Escape('function Test-JLSetupAssistantManagedSkipSetupItemsSiri {'))
            $out[1].Ps1 | Should -Match ([regex]::Escape('function Test-JLSetupAssistantManagedSkipSetupItemsPrivacy {'))
            $out[0].Title | Should -Be 'Setup items includes Siri'
        }

        It 'writes an exists setting and a key path' {
            Set-Definition $script:definition @(New-ProfileEntry 'R-1' com.apple.mobiledevice.passwordpolicy @('customRegex', 'passwordContentRegex') exists $null @{ name = 'Password pattern' })
            $out = New-JLMaesterTest -RepoPath $script:repo -Path $script:definition -WhatIf
            $out.Ps1 | Should -Match ([regex]::Escape("[string[]] `$Key = 'customRegex/passwordContentRegex',"))
            $out.Ps1 | Should -Match ([regex]::Escape("[string[]] `$Expected = '',"))
            $out.Title | Should -Be 'Password pattern is configured'
        }

        It 'refuses a pack without the helper' {
            Remove-Item (Join-Path $script:packPath 'helpers-local') -Recurse -Force
            Set-Definition $script:definition @(New-CameraEntry)
            { New-JLMaesterTest -RepoPath $script:repo -Path $script:definition -WhatIf } | Should -Throw '*helpers-local*'
        }

        It 'writes nothing with -WhatIf' {
            Set-Definition $script:definition @(New-CameraEntry)
            $before = Get-ProfileHash $script:repo
            $null = New-JLMaesterTest -RepoPath $script:repo -Path $script:definition -WhatIf
            Get-ProfileHash $script:repo | Should -Be $before
        }
    }
}

Describe 'Input that used to break or pass unnoticed' {
    BeforeEach {
        $script:repo = New-FixtureRepo
        $null = New-FixturePack -Repo $script:repo
        $script:packPath = Join-Path $script:repo 'cis-win11-intune-l1'
    }

    It 'writes a test whose title holds a curly apostrophe, and reads it back with -Replace' {
        $name = "the user$([char]0x2019)s files"
        $out = New-JLMaesterTest -RepoPath $script:repo @script:Cortana -SettingDisplayName $name -FunctionName Test-JLCurly
        (Get-MtTest -Path $script:packPath).Title | Should -BeExactly "$name is set to Block"
        $replace = New-JLMaesterTest -RepoPath $script:repo @script:Cortana -FunctionName Test-JLCurly -Replace -WhatIf
        $replace.Replaces | Should -BeExactly $out.Title
    }

    It 'stops when one of the -Pack names does not exist' {
        { Test-JLMaesterPack -RepoPath $script:repo -Pack cis-win11-intune-l1, nope -InformationAction SilentlyContinue } | Should -Throw "*no pack folder 'nope'*"
    }

    It 'does not tag a new pack Windows unless -Categories says so' {
        (Get-Content (Join-Path $script:packPath 'maester-pack.json') -Raw | ConvertFrom-Json).Categories | Should -Be 'Intune', 'Devices'
    }

    It 'takes a benchmark version such as 24H1' {
        $null = New-JLMaesterPack -RepoPath $script:repo -Folder msft-x -Code JL.MSFTX -FrameworkKey msft-x -BenchmarkName 'Microsoft X Baseline' -BenchmarkVersion 24H1 -InformationAction SilentlyContinue
        (Get-Content (Join-Path $script:repo 'msft-x/tests/frameworks/msft-x.json') -Raw | ConvertFrom-Json).Version | Should -Be '24H1'
    }

    It 'names what an entry is missing: <Name>' -ForEach @(
        @{ Name = 'a target'; Want = 'there is no target'; Edit = { param($e) $e.Remove('target') } }
        @{ Name = 'a child rule'; Want = 'child c needs a rule'; Edit = { param($e) $e.children = @(@{ id = 'c'; name = 'C'; valueName = 'One' }) } }
    ) {
        $entry = New-Entry '1.1' x x_0
        & $Edit $entry
        $path = Join-Path $script:repo 'missing-block.json'
        Set-Definition $path $entry
        (InModuleScope JLMaesterTools -Parameters @{ Path = $path } { ConvertFrom-JLDefinition -Path $Path }).Entries[0].Error | Should -Be $Want
    }

    It 'leaves no half-made pack when New-JLMaesterPack is stopped partway (Ctrl+C)' {
        $before = Get-ChildItem $script:repo -Recurse -File | ForEach-Object { "$($_.FullName)|$((Get-FileHash $_.FullName).Hash)" }
        # In its own PowerShell, the run pauses after writing the pack folder; Stop() is what Ctrl+C does.
        $ps = [powershell]::Create()
        $null = $ps.AddScript({
                param($Module, $Repo)
                Import-Module Maester -MinimumVersion 3.0.0
                Import-Module $Module -Force
                & (Get-Module JLMaesterTools) { function script:Add-JLChangelogLine { Start-Sleep -Seconds 60 } }
                New-JLMaesterPack -RepoPath $Repo -Folder p9 -Code JL.P9 -FrameworkKey p9 -BenchmarkName B -BenchmarkVersion 1.0
            }).AddArgument((Join-Path $PSScriptRoot '../JLMaesterTools/JLMaesterTools.psd1')).AddArgument($script:repo)
        $null = $ps.BeginInvoke()
        $readme = Join-Path $script:repo 'README.md'
        $deadline = (Get-Date).AddSeconds(60)
        while (-not (Select-String -LiteralPath $readme -Pattern '\(p9/README\.md\)' -Quiet) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 100 }
        Select-String -LiteralPath $readme -Pattern '\(p9/README\.md\)' -Quiet | Should -BeTrue
        $ps.Stop()
        $ps.Dispose()
        Test-Path (Join-Path $script:repo 'p9') | Should -BeFalse
        Get-ChildItem $script:repo -Recurse -File | ForEach-Object { "$($_.FullName)|$((Get-FileHash $_.FullName).Hash)" } | Should -Be $before
    }
}

Describe 'Export-JLMaesterTestDefinition with policies that disagree' {
    BeforeAll {
        Mock Get-MgContext -ModuleName JLMaesterTools { [pscustomobject]@{ TenantId = 'tenant' } }
        Mock Invoke-MgGraphRequest -ModuleName JLMaesterTools {
            switch -Regex ($Uri) {
                '^beta/deviceManagement/(deviceConfigurations|deviceCompliancePolicies)' { [pscustomobject]@{ value = @() } }
                '^beta/deviceManagement/configurationPolicies\?' {
                    [pscustomobject]@{ value = @(
                            [pscustomobject]@{ id = 'a'; name = 'W11_A'; platforms = 'windows10' }
                            [pscustomobject]@{ id = 'b'; name = 'W11_B'; platforms = 'windows10' }) }
                }
                "^beta/deviceManagement/configurationPolicies\('(a|b)'\)/settings" {
                    $value = if ($Uri -like "*('a')*") { 's_0' } else { 's_1' }
                    [pscustomobject]@{ value = @([pscustomobject]@{
                                settingInstance    = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'; settingDefinitionId = 's'; choiceSettingValue = [pscustomobject]@{ value = $value; children = @() } }
                                settingDefinitions = @([pscustomobject]@{ id = 's'; displayName = 'Setting S'; options = @(
                                            [pscustomobject]@{ itemId = 's_0'; displayName = 'Off' }, [pscustomobject]@{ itemId = 's_1'; displayName = 'On' }) })
                            }) }
                }
                default { throw "Unexpected Graph call: $Uri" }
            }
        }
    }

    It 'keeps the first value and warns with both' {
        $repo = New-FixtureRepo
        $null = New-FixturePack -Repo $repo
        $path = (Export-JLMaesterTestDefinition -PolicyName 'W11_*' -Pack cis-win11-intune-l1 -BaselineId x -RepoPath $repo -WarningVariable warned -WarningAction SilentlyContinue).Path
        "$warned" | Should -Match "'Setting S' is set differently: Off \(W11_A\); On \(W11_B\)"
        (Get-Content $path -Raw | ConvertFrom-Json).recommendations.rule.value | Should -Be 's_0'
    }
}

Describe 'Export-JLMaesterTestDefinition with settings nested under children' {
    BeforeAll {
        Mock Get-MgContext -ModuleName JLMaesterTools { [pscustomobject]@{ TenantId = 'tenant' } }
        # Each policy is a list of 'id' / 'parent' rows; every setting is a choice setting set to '<id>_1'.
        Mock Invoke-MgGraphRequest -ModuleName JLMaesterTools {
            $trees = @{
                # mode > macro > level > detail, and mode > guard > behavior
                tree = @('mode', ''), @('macro', 'mode'), @('level', 'macro'), @('detail', 'level'), @('guard', 'mode'), @('behavior', 'guard')
                # one setting under another, 13 deep
                deep = @(, @('n1', '')) + @(foreach ($i in 2..13) { , @("n$i", "n$($i - 1)") })
            }
            $build = {
                param($Rows, $Id)
                [pscustomobject]@{
                    '@odata.type'       = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'
                    settingDefinitionId = $Id
                    choiceSettingValue  = [pscustomobject]@{ value = "${Id}_1"; children = @($Rows | Where-Object { $_[1] -eq $Id } | ForEach-Object { & $build $Rows $_[0] }) }
                }
            }
            switch -Regex ($Uri) {
                '^beta/deviceManagement/(deviceConfigurations|deviceCompliancePolicies)' { [pscustomobject]@{ value = @() } }
                '^beta/deviceManagement/configurationPolicies\?' {
                    [pscustomobject]@{ value = @($trees.Keys | ForEach-Object { [pscustomobject]@{ id = $_; name = "W11_$_"; platforms = 'windows10' } }) }
                }
                "^beta/deviceManagement/configurationPolicies\('(\w+)'\)/settings" {
                    $rows = $trees[$Matches[1]]
                    [pscustomobject]@{ value = @([pscustomobject]@{
                                settingInstance    = & $build $rows $rows[0][0]
                                settingDefinitions = @($rows | ForEach-Object { [pscustomobject]@{ id = $_[0]; displayName = "Setting $($_[0])"; categoryId = 'nest'; options = @([pscustomobject]@{ itemId = "$($_[0])_1"; displayName = 'On' }) } })
                            }) }
                }
                "^beta/deviceManagement/configurationCategories\('nest'\)" { [pscustomobject]@{ displayName = 'Nesting' } }
                default { throw "Unexpected Graph call: $Uri" }
            }
        }

        function Export-Entry([string] $Repo, [string] $Policy) {
            $path = (Export-JLMaesterTestDefinition -PolicyName $Policy -Pack cis-win11-intune-l1 -BaselineId x -RepoPath $Repo -Force).Path
            @((Get-Content $path -Raw | ConvertFrom-Json).recommendations)
        }
        function Get-Shape([object[]] $Entries) {
            @($Entries | ForEach-Object { (@($_.target.id) + @($_.children.id) | Where-Object { $_ }) -join '>' })
        }
        $script:allShapes = 'mode', 'mode>macro', 'mode>macro>level', 'mode>macro>level>detail', 'mode>guard', 'mode>guard>behavior'
        $script:nested = @{ Pack = 'cis-win11-intune-l1'; Severity = 'High'; FromPolicy = 'W11_tree'; SettingDefinitionId = 'mode' }
    }

    It 'writes one entry per setting at every level, listing the whole chain down to it' {
        $repo = New-FixtureRepo
        $null = New-FixturePack -Repo $repo
        $all = Export-Entry $repo 'W11_tree'
        Get-Shape $all | Should -Be $script:allShapes
        $all[3].children.rule.value | Should -Be 'macro_1', 'level_1', 'detail_1'
        $all[3].children.name | Should -Be 'Setting macro', 'Setting level', 'Setting detail'
        $all[3].test.namedByChild | Should -BeTrue
    }

    It 'builds a test of the whole chain from the definition, and the pack passes every check' {
        $repo = New-FixtureRepo
        $null = New-FixturePack -Repo $repo
        $path = (Export-JLMaesterTestDefinition -PolicyName 'W11_tree' -Pack cis-win11-intune-l1 -BaselineId x -RepoPath $repo).Path
        $json = Get-Content $path -Raw | ConvertFrom-Json
        foreach ($r in $json.recommendations) { $r.test.severity = 'High' }
        $json | ConvertTo-Json -Depth 20 | Set-Content $path
        $out = @(New-JLMaesterTest -RepoPath $repo -Path $path)
        $out.Count | Should -Be 6
        $out[3].Title | Should -Be 'Setting mode: Setting macro, Setting level, Setting detail is set to On: On, On, On'
        $out[3].Children | Should -Be 'Setting macro = On; Setting level = On; Setting detail = On'
        { Test-JLMaesterPack -RepoPath $repo -InformationAction SilentlyContinue } | Should -Not -Throw
        # Exporting again: every level is tested.
        (Export-Entry $repo 'W11_tree').Count | Should -Be 0
    }

    It 'leaves out only the deepest setting a chain test names, not the levels above it' {
        $repo = New-FixtureRepo
        $null = New-FixturePack -Repo $repo
        $null = New-JLMaesterTest -RepoPath $repo @script:nested -Recommendation 1.1 -ChildSettingDefinitionId macro, level
        Get-Shape (Export-Entry $repo 'W11_tree') | Should -Be @($script:allShapes | Where-Object { $_ -ne 'mode>macro>level' })
    }

    It 'counts a test of every setting under one setting as covering them all' {
        $repo = New-FixtureRepo
        $null = New-FixturePack -Repo $repo
        $null = New-JLMaesterTest -RepoPath $repo @script:nested -Recommendation 1.1
        (Export-Entry $repo 'W11_tree').Count | Should -Be 0
    }

    It 'counts the same entries with -WhatIf' {
        $repo = New-FixtureRepo
        $null = New-FixturePack -Repo $repo
        (Export-JLMaesterTestDefinition -PolicyName 'W11_tree' -Pack cis-win11-intune-l1 -BaselineId x -RepoPath $repo -WhatIf).Entries | Should -Be 6
    }

    It 'has no limit on how deep the settings go' {
        $repo = New-FixtureRepo
        $null = New-FixturePack -Repo $repo
        $all = Export-Entry $repo 'W11_deep'
        $all.Count | Should -Be 13
        $all[-1].target.id | Should -Be 'n1'
        $all[-1].children.id | Should -Be @(2..13 | ForEach-Object { "n$_" })
    }
}
