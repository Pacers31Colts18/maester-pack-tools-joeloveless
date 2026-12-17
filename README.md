# Maester Pack Tools

`JLMaesterTools`, a PowerShell module for writing the [Maester Packs](https://maester.dev/docs/packs) in
[maester-packs-joeloveless](https://github.com/Pacers31Colts18/maester-packs-joeloveless): create a pack, add a test per
setting, look up setting ids in your tenant, sync the shared helpers and run the pack checks. It writes files only;
the packs repository holds the packs and their shared helpers.

Needs PowerShell 7.4 or later and Maester 3.0 or later (`Install-PSResource Maester -Prerelease` until 3.0 is released).

## Install

```powershell
git clone https://github.com/Pacers31Colts18/maester-pack-tools-joeloveless C:\Users\jlove\GitHub\maester-pack-tools-joeloveless
Import-Module C:\Users\jlove\GitHub\maester-pack-tools-joeloveless\JLMaesterTools\JLMaesterTools.psd1
```

The packs repository's `tools/*.ps1` scripts find the module on their own when this repository is cloned next to it.

## Functions

| Function | What it does |
| --- | --- |
| `New-JLMaesterPack` | A new pack for one baseline profile: manifest, guide, README, suite, framework file with the benchmark name and version, helpers, the repository README row and a CHANGELOG section. Undoes everything if the pack fails the checks |
| `New-JLMaesterTest` | A setting test, numbered after the pack's last one (Area comes from the setting's Intune category, Product from the pack's framework file, Feature from where the setting lives: Device configuration, Endpoint security, Device compliance or Tenant administration): `Test.<ID>.ps1` and `.md` from the template, the framework requirement, the README row, the CHANGELOG line and a version bump once the current version is released. `-FromPolicy` reads the ids from a policy in your tenant, with the child settings it configures under the setting (checked in the same policy; `-NoChildren` skips them); `-WhatIf` returns both drafts without writing. `-Path definition.json` writes one test per recommendation of a definition, all or nothing |
| `Export-JLMaesterTestDefinition` | Writes a definition from your tenant's policies: one recommendation per setting, child setting or property, with `ref` filled in as `Category.Number` and `severity` left for you to fill in, and a warning when policies set one setting differently. Read-only in the tenant |
| `Find-JLIntuneSetting` | Read-only lookup in your tenant's settings catalog policies: setting definition id, configured value, every option with its label, category |
| `Sync-JLMaesterHelper` | Copies `shared/helpers` into every pack (`-Check` only compares) |
| `Test-JLMaesterPack` | The checks CI runs: helpers in sync, `Test-MtPack` valid with Low risk and no findings, every test valid, the benchmark version named consistently, every test runnable |

Every function takes `-RepoPath` (default: the current folder). `Get-Help <function> -Full` has the details.

## Examples

```powershell
cd C:\Users\jlove\GitHub\maester-packs-joeloveless

# Find a setting's ids in a policy that already has it (needs Connect-Maester)
Find-JLIntuneSetting -PolicyName 'W11_D_CISL1_*' -Name 'Allow Cortana*' | Format-List

# Draft a test from that policy, review it, then write it. Area is the setting's own Intune category, such as
# Personalization (the .md names the whole path; pass -Area to override it); Product comes from
# the pack's framework file, Feature from the source (Device configuration, or Endpoint security for such a policy).
$draft = New-JLMaesterTest -Pack cis-win11-intune-l1 -Recommendation 1.1 -Severity High `
    -FromPolicy 'W11_D_CISL1_*' -SettingDisplayName 'Allow Cortana Above Lock' -ValueDisplayName Block `
    -Description 'Cortana should not answer voice requests while the device is locked.' -WhatIf
$draft.Ps1; $draft.Markdown
New-JLMaesterTest -Pack cis-win11-intune-l1 -Recommendation 1.1 -Severity High `
    -FromPolicy 'W11_D_CISL1_*' -SettingDisplayName 'Allow Cortana Above Lock' -ValueDisplayName Block `
    -Description 'Cortana should not answer voice requests while the device is locked.'

# Many tests from a definition: write it from your policies, fill in each severity, draft them all, then write them
# all (or none, if any entry fails)
Export-JLMaesterTestDefinition -PolicyName 'W11_D_CISL1_*' -Pack cis-win11-intune-l1 -BaselineId cis-win11-l1
New-JLMaesterTest -Path .\definitions\cis-win11-intune-l1.json -WhatIf | Format-Table Entry, Id, Title, Area, Children
New-JLMaesterTest -Path .\definitions\cis-win11-intune-l1.json

# A new pack for another profile
New-JLMaesterPack -Folder cis-win11-intune-l2 -Code JL.CISW11INT.L2 `
    -FrameworkKey cis-intune-win11-l2 -BenchmarkName 'CIS Microsoft Intune for Windows 11 Benchmark' `
    -BenchmarkVersion 5.0.0 -BenchmarkUrl https://www.cisecurity.org/benchmark/intune -Level L2 -Tags CIS-Intune, L2 `
    -Categories Intune, Devices, Windows

Test-JLMaesterPack
```

Test IDs are numbers: `MP.<Code>.001`, `MP.<Code>.002`, ... in the order tests are added (the pack's next free number;
a definition numbers its entries in order). `-Recommendation` stays with the test: it is the test's `Control`, which links it
to the framework requirement, and the `.md` opens with a `#### Description` section that names it:

```markdown
#### Description

<your -Description, when given>

CIS Microsoft Intune for Windows 11 Benchmark, recommendation 4.4.2 (Level 1).

The test passes when ...
```

Write each test's `-Description` in your own words. Benchmark text is usually licensed; the test names the
recommendation number instead.

## Definitions

A definition is one JSON file per pack, kept in the packs repository as `definitions/<pack>.json`. It uses the baseline
format of [EndpointBaseline](https://github.com/Pacers31Colts18/EndpointBaseline), with a `test` block that only the
packs read. It is the whole definition: building from it does not read your tenant.

```json
{
  "schemaVersion": 1,
  "baseline": { "id": "cis-win11-l1", "name": "CIS Microsoft Intune for Windows 11 Benchmark", "version": "5.0.0",
                "sourceUrl": null, "license": null, "retrieved": null },
  "pack": "cis-win11-intune-l1",
  "policies": ["W11_D_CISL1_*"],
  "recommendations": [
    {
      "ref": "1.1",
      "target": { "type": "settingsCatalog", "id": "device_vendor_msft_policy_config_abovelock_allowcortanaabovelock" },
      "rule": { "op": "equals", "value": "device_vendor_msft_policy_config_abovelock_allowcortanaabovelock_0" },
      "test": { "severity": "High", "name": "Allow Cortana Above Lock", "valueName": "Block",
                "categoryPath": "Above Lock", "platform": "windows10" }
    }
  ]
}
```

`Export-JLMaesterTestDefinition` writes it from the policies you name, with every `ref` filled in, `severity` empty and `retrieved` set to the day you ran it; with a
pack that already has tests, what they check is left out. It never replaces a file without `-Force`.

| Field | Meaning |
| --- | --- |
| `ref` | The recommendation number, as text. The export writes `Category.Number`, such as `Firewall.3`. Entries without one are skipped and listed |
| `target.type` | `settingsCatalog` (`id`), `deviceConfiguration` (`odataType`, `property`; also compliance policies), `tenantSetting` (`property`), `customProfile` (`payloadType`, `key`) or `manual` (`category`, `name`) |
| `rule` | `op` with `value`, or `values` for `onlyFrom`, `notOneOf` and `includes` |
| `children` | Child settings checked in the same policy, each with `id`, `rule`, `name`, `valueName`. Exactly these are checked |
| `test` | `severity`, `description`, `name`, `valueName`, `categoryPath`, `platform`, and when needed `title`, `functionName`, `area`, `feature`, `product`, `level`, `remediation`, `cspUrl`, `cspTitle`, `investigate` (`patterns`, `reason`), `namedByChild`, `replace`, `skipReason` |

Field names are case-sensitive, and an unknown one in a recommendation stops the run. `replace` and `namedByChild` are
`true` or `false` without quotes, and every child needs a `name` and a `valueName`.

| Rule `op` | Test operator |
| --- | --- |
| `equals`, `notEquals` | `eq`, `ne` |
| `atLeast`, `atMost` | `ge`, `le` |
| `greaterThan`, `lessThan` | `gt`, `lt` |
| `onlyFrom`, `notOneOf` | `in`, `notIn` |
| `includes`, `matches`, `exists` | `contains`, `match`, `exists` |

`atLeast`, `atMost`, `greaterThan` and `lessThan` need a number. A choice setting's value is an option id, so list the
allowed options with `onlyFrom`, or use `equals`.

Parameters passed with `-Path` are defaults for every entry and an entry's values override them, except `-Pack`, which
overrides the file's `pack`. Every test needs a `severity`. `Area` comes from `categoryPath` unless `area` is set.

A setting with several values, such as a user right's accounts, is exported with `onlyFrom`: every account the policy
grants must be one of them. Change it to `includes` when the benchmark says the list must include them.

**Children.** The export writes a setting's entry alone, then one entry per child the policies configure under it: the
setting and that child in the same policy, with `test.namedByChild`, so the title and function name name the child and a
failing test points at one setting. When a benchmark numbers several children as one recommendation (such as SMB v1),
move them into one entry's `children` and remove `test.namedByChild`.

**Several settings, one recommendation**, such as macOS Energy Saver's Display Sleep Timer under Desktop Power, Laptop
Battery Power and Laptop Power: give the entries the same `ref`. They become one test, which passes only when each
setting passes on its own. Their `rule.op`, `valueName`, `severity` and other `test` fields must match, except
`cspUrl`, where the first entry's link is used. This works for settings catalog settings without children, and each
entry needs its own `target.id` and a value.

**Recommendations no policy can show**, such as a service a script disables, use a `manual` target and become
always-skipped tests. The test takes its name from `target.name`, its value from `rule.value` and its Area from
`test.area`, or else `target.category`; `test.name` and `test.valueName` are not read.

```json
{ "ref": "82.7",
  "target": { "type": "manual", "category": "System Services", "name": "IIS Admin Service (IISADMIN)" },
  "rule": { "op": "equals", "value": "Disabled" },
  "test": { "severity": "Medium", "skipReason": "Set by script" } }
```

**Profiles and compliance policies** have no setting names: replace `test.name`, which is the Graph property, with the
benchmark's name, and add the section to `categoryPath` (`Device Restrictions > Cloud and Storage`), which makes it the
test's Area. Check `rule.op` as well: the export writes the policy's value with `equals`, and `6 or greater` is
`atLeast`, a free text such as a lock screen message `exists`. Graph returns every property of these policies, so null,
`false`, empty values and the values that mean the default (`notConfigured`, `deviceDefault`, ...) count as not
configured; `0` is a value. A compliance policy's actions for noncompliance get an entry each, with the grace period in
hours, so Immediately is `0`. The tenant's Compliance policy settings belong to no policy and are not exported; add an
entry with a `tenantSetting` target and `property` `secureByDefault` or `deviceComplianceCheckinThresholdDays`.

CSV files (`Export-JLMaesterTestCsv` and `-Path tests.csv`) were removed in 0.3.0.

## Single tests

With `-FromPolicy`, every child the policy configures under the setting is checked; `-ChildSettingDefinitionId` picks
some of them and `-NoChildren` skips them. Each test's function is named after the setting definition id (or the picked
child's), without the shared `device_vendor_msft_policy_config_` prefix, so settings with the same name never collide.

Area has no default for compliance and configuration profile settings (no Intune category); pass `-Area` for those.

`-Operator` sets how the value is compared, and the title says it in words: `ne` "is not set to", `contains` "includes"
(a user right that must include Guests), `ge` / `le` "is at least" / "is at most", `in` "is set to" one of several.
Children are compared with `eq` unless `-ChildOperator` says otherwise, one per child: `ge` for a size "or greater",
`in` with the values separated by `|` in `-ChildExpected`, `exists` for any value (the policy's value stays out of the
test). With `-FromPolicy`, `-ChildExpected`, `-ChildDisplayName` and `-ChildValueDisplayName` replace the policy's
values and names for picked children, such as `32768` and `32,768 or more`; the policy must still configure each one.

`-Replace` rewrites the test that already checks `-Recommendation`, under the same ID: its files, README row and
CHANGELOG line, keeping its Severity and Description unless passed (in a definition, `test.replace`).

A recommendation no Intune policy setting can show, such as a service a script disables, gets an always-skipped test:
`-SkipReason '<why>'` with `-SettingDisplayName`, `-ValueDisplayName` and `-Area`, and no setting. It keeps its number,
Control and title, so the report lists it as skipped with that reason; in a definition, a `manual` target with
`test.skipReason`.

**Custom profiles** (macOS `.mobileconfig` files uploaded to Intune) use a `customProfile` target:

```json
{
  "ref": "APPL-27-002017",
  "target": { "type": "customProfile", "payloadType": "com.apple.applicationaccess", "key": "allowCamera" },
  "rule": { "op": "equals", "value": false },
  "test": { "severity": "Medium", "name": "Camera", "valueName": "Disabled", "area": "Restrictions" }
}
```

`key` is one name, or a list of names for a value inside a dictionary or list
(`["customRegex", "passwordContentRegex"]`); names are taken whole, dots and spaces included. Entries with one `ref`
make one test of several settings; their `test` fields must match. The pack needs its own
`helpers-local/Test-JlIntuneCustomProfileSetting.ps1`, as `dod-macos-intune` has. The test file lists the settings in
four lists (`PayloadType`, `Key`, `Operator`, `Expected`), one item per setting, because Maester takes no parameter of
grouped values. `Export-JLMaesterTestDefinition` does not draft these entries.

## Known limitations of definitions

- Review `-WhatIf` before writing: two unrelated entries given the same `ref` by mistake become one test when their
  other fields match.
- A `|` inside one value of a list is read as two values.
- A rule of `onlyFrom`, `notOneOf` or `includes` with both `value` and `values` uses `values`.
- `mixed: true`, as EndpointBaseline writes it when its source files disagree, is ignored.
- A field written twice in one object takes the last value.
- `severity` is written into the test as typed, so use `High`, not `high`.
- `Export-JLMaesterTestDefinition -WhatIf` over an existing file also needs `-Force`.
- On PowerShell 7.4, a value that looks like a date and time is refused; 7.5 and later keep it as written.

## Develop

```powershell
Invoke-ScriptAnalyzer -Path ./JLMaesterTools -Recurse -Settings ./PSScriptAnalyzerSettings.psd1
Invoke-Pester ./tests
```

The tests build a packs repository in Pester's TestDrive, run the real Maester checks on what the module writes, and
mock Microsoft Graph.

## License

[MIT](LICENSE)
