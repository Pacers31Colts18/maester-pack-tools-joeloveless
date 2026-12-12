# JSON baseline definitions Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `New-JLMaesterTest -Path` builds tests from a JSON definition in EndpointBaseline's format, drafted from the tenant, and CSV support is gone.

**Architecture:** A private reader turns each definition entry into a hashtable of `New-JLMaesterTest` parameters, so test generation and the all-or-nothing batch stay as they are. A new export writes the definition. The build reads the file only; it never calls the tenant.

**Tech Stack:** PowerShell 7.4, Maester 3.0, Microsoft.Graph.Authentication, Pester 5.

**Spec:** `docs/superpowers/specs/2026-12-10-json-definitions-design.md`

## Global Constraints

- PowerShell 7.4 or later; no new module dependencies. Follow the style of the surrounding module code and the repository's `AGENTS.md` standard.
- Definitions live in the packs repository as `definitions/<pack>.json`.
- The generated `.ps1` and `.md` do not change for the same inputs.
- Existing packs and EndpointBaseline are not touched.
- Files are written with `Write-JLTextFile` (UTF-8, no BOM, LF).
- Work on branch `json-definitions`. No push and no PR until Joe asks.
- Test command, from the repository root: `Invoke-Pester ./tests -Output Detailed`. Every task ends with 0 failed.

## Review Focus

- `"ref": 1.10` typed as a number reads as `1.1`: it must stop the run, not create a test for the wrong recommendation. (Task 1)
- A value holding `;` or `|` (SDDL), or a JSON boolean or number: one value, written as today (`true`, `6`). (Task 1)
- Entries sharing a `ref` that disagree on severity, operator or value label: an error naming both entries. (Task 1)
- Exporting again over a filled-in definition: refused without `-Force`. (Task 2)
- A misspelled field (`severty`): stops the run, naming the entry and field. (Task 1)

---

### Task 1: Definition reader

**Files:**
- Create: `JLMaesterTools/Private/ConvertFrom-JLDefinition.ps1`
- Test: `tests/JLMaesterTools.Tests.ps1` (new `Describe 'ConvertFrom-JLDefinition'`)

**Interfaces:**
- Produces: `ConvertFrom-JLDefinition -Path <string>` returns one `[pscustomobject]`:
  - `Pack` `[string]`: top-level `pack`.
  - `Entries` `[pscustomobject[]]`, file order: `Entry` `[int]` (1-based index of the first recommendation), `Ref` `[string]`, `Params` `[hashtable]` (parameter names of `New-JLMaesterTest`, plus `NamedByChild` and `SettingPath`), `Error` `[string]` (`$null` when good).
  - `Skipped` `[string[]]`: `entry <n> (<name>)` for entries with no ref.
- Throws for the whole file: missing file (`*does not exist*`), invalid JSON, `schemaVersion` not 1, no `recommendations`. Everything about one entry goes in its `Error`.

Mapping:

| Definition | Parameter |
| --- | --- |
| `ref` (manual: else `target.ref`) | `Recommendation` |
| `test.name`, `test.valueName` | `SettingDisplayName`, `ValueDisplayName` |
| `test.investigate.patterns`, `.reason` | `InvestigateExpected`, `InvestigateReason` |
| `test.namedByChild`, `test.replace` | `NamedByChild`, `Replace` (switches) |
| other `test.<x>`: severity, description, categoryPath, platform, title, functionName, area, feature, product, level, remediation, cspUrl, cspTitle, skipReason | the parameter of the same name |
| `target.type` settingsCatalog | `SettingDefinitionId` = `target.id` |
| deviceConfiguration | `Source` = `compliance` if `odataType` ends `CompliancePolicy`, else `deviceConfiguration`; `ODataType` with a leading `#`; `Property` |
| tenantSetting | `Source`, `Property` |
| manual | requires `test.skipReason`; `SettingDisplayName` = `target.name`, `ValueDisplayName` = `rule.value`, `Area` = `test.area` else `target.category` |
| `rule.op` equals, atLeast, atMost, onlyFrom, includes | `Operator` eq, ge, le, in, contains |
| notEquals, notOneOf, greaterThan, lessThan, matches, exists | `Operator` ne, notIn, gt, lt, match, exists |
| `rule.value` / `rule.values` | `Expected` (`[string[]]`; booleans lowercase; numbers invariant; none for exists) |
| `children[i]` id, rule, name, valueName | `ChildSettingDefinitionId`, `ChildOperator`, `ChildExpected` (several values joined `\|`), `ChildDisplayName`, `ChildValueDisplayName` |

- `null` and empty strings are left out of `Params`.
- Allowed fields; anything else sets `Error` to `*unknown field '<name>'*`. Recommendation: ref, target, rule, children, test, mixed. Target: type, id, odataType, property, category, name, ref. Rule: op, value, values. Child: id, rule, name, valueName, mixed. Test: the fields in the table (`investigate`: patterns, reason).
- Errors: a `ref` that is not a string (`*ref must be text*`); op `exactly` or `entries` (`*has no pack operator*`); `value` given for `onlyFrom`/`notOneOf`/`includes` is accepted as one value, `values` given for any other op is an error (`*takes one value*`).
- Same `ref` on several entries makes one entry, only for `settingsCatalog` with no children (otherwise `*is in entries <a> and <b>*`). `SettingDefinitionId` holds each id; `SettingDisplayName` = unique names joined `, `; `SettingPath` = `<categoryPath> > <name>` per entry; `CategoryPath` = the shared leading segments; `Expected` = one per entry (an entry's values joined `|`), collapsed to one when all are equal. `op`, `valueName` and every other `test` field must agree (`*entries <a> and <b> differ in <field>*`).

- [ ] **Step 1: Record the starting state.** `git switch -c json-definitions`; run the test command; note passed and failed counts. If anything fails before any change, stop and report.

- [ ] **Step 2: Write the failing tests.** Add to the top `BeforeAll`:

```powershell
function Set-Definition([string] $Path, [object[]] $Recommendations, [string] $Pack = 'cis-win11-intune-l1') {
    $folder = Split-Path -Parent $Path
    if (-not (Test-Path $folder)) { $null = New-Item -ItemType Directory -Path $folder -Force }
    @{ schemaVersion = 1; pack = $Pack; recommendations = @($Recommendations) } | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $Path
}
function New-Entry([string] $Ref, [string] $Id, [string] $Value, [hashtable] $Test = @{}) {
    @{ ref = $Ref; target = @{ type = 'settingsCatalog'; id = $Id }; rule = @{ op = 'equals'; value = $Value }
       test = @{ severity = 'High'; name = "Setting $Id"; valueName = 'Block'; categoryPath = 'Above Lock' } + $Test }
}
```

Tests (each writes a definition to `$TestDrive` and calls the function through `InModuleScope`):

```powershell
It 'maps an entry to New-JLMaesterTest parameters'      # Recommendation '1.1', Operator 'eq', Expected @('x_0'), SettingDefinitionId 'x'
It 'maps every rule op'                                 # the eleven pairs of the table; exists has no Expected
It 'keeps ; and | and writes booleans and numbers as text'  # 'O:BAG:(A;;RC;;;BA)|z' stays one value; $true -> 'true'; 6 -> '6'
It 'maps compliance, profile, tenantSetting and manual targets'  # Source, ODataType '#microsoft.graph.iosCompliancePolicy', manual Area = category
It 'maps children in order'                             # two children, one onlyFrom with two values -> ChildExpected 'a|b', ChildOperator 'in'
It 'groups entries that share a ref'                    # CategoryPath 'Energy Saver', two SettingPath, equal values collapse to one
It 'skips entries without a ref and lists them'         # Skipped = 'entry 2 (Setting y)'
It 'names the entry for a numeric ref, an unknown field, a disagreeing group and an exactly rule'
    # Error -BeLike '*ref must be text*', "*unknown field 'severty'*", '*entries 1 and 2 differ in severity*', '*has no pack operator*'
It 'stops on a missing file, bad JSON or another schemaVersion'  # Should -Throw
```

- [ ] **Step 3:** Run the tests. Expected: the new Describe fails with `ConvertFrom-JLDefinition` not recognized.
- [ ] **Step 4:** Implement `ConvertFrom-JLDefinition`. Read with `ConvertFrom-Json -AsHashtable -Depth 30`.
- [ ] **Step 5:** Run the tests. Expected: 0 failed.
- [ ] **Step 6:** Commit `feat: read JSON baseline definitions`.

---

### Task 2: Export a definition from the tenant

**Files:**
- Create: `JLMaesterTools/Public/Export-JLMaesterTestDefinition.ps1`
- Modify: `JLMaesterTools/JLMaesterTools.psd1` (add to `FunctionsToExport`)
- Test: `tests/JLMaesterTools.Tests.ps1` (inside the Describe that mocks Graph)

**Interfaces:**
- Consumes: `Find-JLIntuneSetting`, `Get-JLIntuneProfileSetting`, `Resolve-JLPack`, `ConvertFrom-JLDefinition`.
- Produces: `Export-JLMaesterTestDefinition -PolicyName <string[]> -Pack <string> -BaselineId <string> [-Path <string>] [-RepoPath <string>] [-Force] [-WhatIf]`, returning `{ Path, Entries, Settings }`. `-Path` defaults to `<repo>/definitions/<Pack>.json`.

File content:
- `schemaVersion` 1; `baseline`: `id` = `-BaselineId`, `name` and `version` from the pack's framework file (name without the ` (...)` suffix), `sourceUrl`, `license`, `retrieved` null; `pack`; `policies` = `-PolicyName`; `compliancePolicies` = `-PolicyName` only when a compliance setting was written.
- One entry per setting, `ref` null, `test.severity` null.
- Settings catalog: `test` has `name`, `valueName`, `categoryPath`, `platform`, `cspUrl` (first info URL), and `feature` `Endpoint security` when the template family starts `endpointSecurity`. Several values give `onlyFrom`, one gives `equals`. Children are inline in `children`.
- Profiles and compliance: `target.odataType` without `#` (as EndpointBaseline writes it), `test.name` = property, `valueName`, `categoryPath`.
- With a pack that already has tests, leave out what they check, using the rules in `Export-JLMaesterTestCsv.ps1` lines 50-74 and 150-162. A setting with some children already tested gives the setting alone (if untested) and one entry per untested child with `test.namedByChild` true.
- An existing file is refused without `-Force` (`*already exists*-Force*`).

- [ ] **Step 1: Write the failing tests.**

```powershell
It 'writes a definition of the policies, children inline, ref and severity empty'
    # PolicyName 'W11_D_CISL1_*', BaselineId 'cis-win11-l1', default path definitions/cis-win11-intune-l1.json
    # target ids in order: allowcortanaabovelock, smb, rpc, dev, ur_network
    # smb children: smb_driver (equals smb_driver_4); rpc children: rpc_protocol, rpc_auth
    # ur_network: op onlyFrom, two values; every ref and test.severity null
    # smb test.feature 'Endpoint security'; Above Lock test.cspUrl is the mocked info URL
    # baseline.name 'CIS Microsoft Intune for Windows 11 Benchmark', version '5.0.0'
It 'writes profile and compliance properties'
    # 'IOS_D_CISL1_*': the eleven properties of the CSV test, in the same order; odataType has no '#'; compliancePolicies set
It 'leaves out what the pack already tests'            # after a single-test run for Above Lock, it is absent
It 'does not overwrite a definition without -Force'    # second run throws, file hash unchanged; -Force succeeds
It 'writes nothing with -WhatIf'
```

- [ ] **Step 2:** Run. Expected: the five fail, `Export-JLMaesterTestDefinition` not recognized.
- [ ] **Step 3:** Implement. Start from the grouping and already-tested logic of `Export-JLMaesterTestCsv.ps1`. Write with `ConvertTo-Json -Depth 20` through `Write-JLTextFile`. Add comment-based help with three examples.
- [ ] **Step 4:** Run. Expected: 0 failed.
- [ ] **Step 5:** Commit `feat: export a JSON definition from the tenant`.

---

### Task 3: `-Path` reads definitions; remove CSV

**Files:**
- Modify: `JLMaesterTools/Public/New-JLMaesterTest.ps1`, `JLMaesterTools/Private/New-JLMaesterTestBatch.ps1`, `JLMaesterTools/Private/Invoke-JLGraphGet.ps1`
- Delete: `JLMaesterTools/Public/Export-JLMaesterTestCsv.ps1`
- Modify: `JLMaesterTools/JLMaesterTools.psd1` (version `0.3.0`), `README.md`, `CHANGELOG.md`, `tests/JLMaesterTools.Tests.ps1`

**Interfaces:**
- Consumes: Task 1's reader, Task 2's export.
- Produces: `New-JLMaesterTest` gains hidden (`DontShow`, Single set) `[switch] $NamedByChild` (the title and function name the child, as `-FromPolicy -ChildSettingDefinitionId` does today) and `[string[]] $SettingPath` (lets several `-SettingDefinitionId` work without `-FromPolicy` when its count matches). Batch output objects have `Entry` where they had `Row`.

Batch rules: parameters passed with `-Path` are defaults and an entry's values override them, except `-Pack`, which overrides the file's `pack`. Skipped entries are one warning (`Skipped <n> entries without a ref: ...`). Errors read `<n> of <m> test(s) in <path> failed; nothing was written.` then ` - Entry <i> (<ref>): <message>`. No entry with a ref: `*has no entry with a ref*`. `Severity` is not required on a `replace` entry.

The Graph cache goes: remove `$script:JLGraphCache` from `New-JLMaesterTest` and `Invoke-JLGraphGet`, and delete `Describe 'Graph reads of a New-JLMaesterTest -Path run'`.

- [ ] **Step 1: Convert the CSV tests.** Replace every CSV fixture with `Set-Definition`, keeping each assertion (messages change `row` to `entry`/`test`). This covers: Ctrl+C, `-SkipReason` (as a manual target), `-InvestigateExpected`, `-Replace`, all of `Describe 'New-JLMaesterTest -Path'`, per-child and children-from-policy, several settings, profile and tenant-setting runs. Delete the CSV export tests. The `';' whole` test becomes part of Task 1's value test and is deleted here; the unknown-column test becomes the unknown-field test.
- [ ] **Step 2: Add the round-trip tests.**

```powershell
It 'builds from an exported definition the same files as -FromPolicy'
    # export, set ref and severity on Above Lock, smb and ur_network, build into repo A;
    # run the matching -FromPolicy commands into repo B; every Test.*.ps1 and .md is -BeExactly equal
It 'writes one test per child from two namedByChild entries'
    # titles and FunctionName as the CSV test asserts today
It 'writes one test for two settings that share a ref'
    # the mcx timers: FunctionName 'Test-JLMcxDisplaySleepTimer', Area 'Energy Saver', .md as today's several-settings test
It 'needs -FromPolicy or a definition for several setting ids'   # single run still throws '*need -FromPolicy*'
```

- [ ] **Step 3:** Run. Expected: the converted and new tests fail on CSV parsing of JSON.
- [ ] **Step 4:** Implement the three changes above; the batch calls `ConvertFrom-JLDefinition` instead of `Import-Csv`. Delete the CSV export and drop it from the manifest. Update the `-Path` help and examples in `New-JLMaesterTest`.
- [ ] **Step 5:** Run. Expected: 0 failed. Then `Get-ChildItem .\JLMaesterTools -Recurse -File | Select-String -Pattern 'csv'` finds nothing.
- [ ] **Step 6:** README: replace the CSV sections (lines 25, 51-55, 82-115, 129-134) with the definition workflow (export, fill `ref` and `severity`, `-WhatIf`, build), the field and op tables from the spec, and a note that CSV was removed. CHANGELOG: a `0.3.0` section in the file's existing style.
- [ ] **Step 7:** Commit `feat!: build tests from JSON definitions and remove CSV`.
