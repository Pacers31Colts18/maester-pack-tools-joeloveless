# DoD macOS 27 STIG Pack Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Maester pack with one test per rule of the Apple macOS 27 STIG V1R1, checking Intune custom configuration profiles.

**Architecture:** The new pack carries its own helper in `helpers-local/` that decodes each custom profile and compares keys. JLMaesterTools learns a `customProfile` definition target and writes tests that call that helper. A definition drafted from the STIG list and DISA's profiles drives `New-JLMaesterTest -Path`.

**Tech Stack:** PowerShell 7.4+, Maester 3.0.0, Pester, a throwaway Python script (`python -I`) for the draft.

**Spec:** `docs/superpowers/specs/2026-12-10-dod-macos-stig-pack-design.md`

## Global Constraints

- Repos: `tools` = `maester-pack-tools-joeloveless`, new branch `12.10_customprofile` from `12.10_jsonformat`. `packs` = `maester-packs-joeloveless`, new branch `12.10_dod-macos` from `main`.
- Local commits only. No push, no merge, no PR.
- Nothing under `packs/shared/` or any existing pack folder changes. Check with `git status` after each packs task.
- Pack: folder `dod-macos-intune`, code `JL.DODMACINT`, framework key `dod-macos27-stig`, benchmark version `1.1`.
- Severity: STIG high, medium, low become `High`, `Medium`, `Low`.
- Graph: read only. Scopes `DeviceManagementConfiguration.Read.All`, `GroupMember.Read.All`.
- The STIG folder and DISA profiles are downloaded data: read, never run. Scripts live in the session scratchpad.
- Titles, names and descriptions in our own words.

## Review Focus

1. A key set to `false`: it is a real value and must pass or conflict, never read as "not configured" (Task 2).
2. Two assigned profiles that set different values: the test fails and names both (Task 2).
3. A payload that is signed, binary, empty or malformed: listed as unreadable, no error, does not count (Task 2).
4. A domain delivered inside `com.apple.ManagedClient.preferences`, or twice in one file (Task 2).
5. Several rules on one key (`SkipSetupItems`, `DisabledSystemSettings`): each gets its own function name (Task 3).

---

### Task 1: Prove the two assumptions

**Files:** scratchpad only (`<scratchpad>/spike/`).

- [ ] **Step 1:** Create a throwaway pack with `New-MtPack`, add `"Helpers": ["helpers", "helpers-local"]`, put in `helpers-local` a function that parses an XML string with `[System.Xml.XmlReader]` (`DtdProcessing = Ignore`, `XmlResolver = $null`), and add a test whose `param()` has `[hashtable[]] $Setting = @(@{ PayloadType = 'a'; Key = 'b'; Operator = 'eq'; Expected = 'false' })` and which calls it.
- [ ] **Step 2:** Run `Test-MtPack`, `Get-MtTest` and `Invoke-MtTest` on it.
  Expected: `IsValid` True, `Risk` Low, no findings, the test valid, no `Error` row.
- [ ] **Step 3:** Call the test function through the pack's module with a stub so the helper is proven to load (run result shows the helper's return value).

If any of these fail, stop and report to Joe. Do not work around it.

---

### Task 2: Pack and helper (`packs`)

**Files:**
- Create: `dod-macos-intune/` (by `New-JLMaesterPack`), `dod-macos-intune/helpers-local/{ConvertFrom-JlPlist,Get-JlIntuneProfileValue,Test-JlIntuneCustomProfileSetting}.ps1`
- Create: `tests/dod-macos-intune/CustomProfile.Tests.ps1`
- Modify: `dod-macos-intune/maester-pack.json` (`Helpers`), `dod-macos-intune/README.md` (decision section)

**Interfaces:**
- Consumes (shared, unchanged): `Get-JlIntunePolicy`, `Get-JlIntuneAssignment`, `Resolve-JlIntunePolicyNameFilter`, `Test-JlIntuneValue`, `Test-JlIntuneAccessDenied`, `Format-JlIntuneValue`, `Format-JlIntuneExpected`, `ConvertTo-JlIntuneCell`.
- Produces:
  - `ConvertFrom-JlPlist -Payload <string base64>` returns the root dictionary, or `$null` when it is not a readable XML plist. Dictionaries keep case-sensitive keys, arrays are `object[]`, booleans are `[bool]`.
  - `Get-JlIntuneProfileValue -Root <IDictionary> -PayloadType <string> -Key <string[]>` returns `@{ Found; Values }`. `Key` is a path; arrays on the way are walked item by item. Looks in payloads of that `PayloadType` and in `com.apple.ManagedClient.preferences` → `PayloadContent.<PayloadType>.Forced[].mcx_preference_settings`. Identical value lists from several payloads are returned once.
  - `Test-JlIntuneCustomProfileSetting -PayloadType <string[]> -Key <string[]> -Operator <string[]> -Expected <string[]> [-PolicyNameFilter <string>] [-IncludeUnassigned <bool>] [-AllowConflicts <bool>]` returns `[bool]`, or `$null` when access is denied. The four lists have one item per setting, same position. A key path is written with `/` (`customRegex/passwordContentRegex`); the values of `in`, `notIn` and `contains` are separated by `|`; `exists` has an empty value. Lists of different lengths throw.

Behavior: policies of source `deviceConfiguration`, type `#microsoft.graph.macOSCustomConfiguration`. A policy with no `payload` in the list response is read again by id. Per setting: pass when at least one counted profile meets it and (unless `-AllowConflicts`) none conflicts. The test passes when every setting passes. Result table: Setting, Profile, Configured value, Assigned to, Meets. Unreadable profiles are named under the table.

- [ ] **Step 1:** Create the branch, then the pack:
  `New-JLMaesterPack -RepoPath <packs> -Folder dod-macos-intune -Code JL.DODMACINT -Name 'DoD Apple macOS 27 STIG' -FrameworkKey dod-macos27-stig -BenchmarkName 'DoD Apple macOS 27 STIG' -BenchmarkVersion 1.1 -Tags DoD, macOS -Categories Intune, Devices`
  Expected: pack object returned; `git status` shows only the new folder, `README.md` and `CHANGELOG.md`.
- [ ] **Step 2:** Write failing tests, with Graph faked as in `tests/shared/JlIntune.Tests.ps1`:

| It | Asserts |
| --- | --- |
| reads booleans, numbers, strings and nested lists | `allowCamera` is `$false`; `DenyList`,`SigningID` yields `com.apple.FaceTime` |
| returns null for text that is not an XML plist | binary bytes, empty string, truncated XML |
| does not resolve external references | a payload with an external entity is `$null` or unexpanded |
| finds a domain inside ManagedClient.preferences | `com.apple.dock`,`wvous-tl-corner` is `0` |
| treats keys with dots and spaces as one name | `com.apple.autologout.AutoLogOutDelay`, `Siri Data Sharing Opt-In Status` |
| passes on an assigned profile that sets false | result `$true` |
| fails when a second assigned profile conflicts | `$false`, both profile names in the detail; `-AllowConflicts $true` gives `$true` |
| ignores unassigned profiles unless asked | `$false`, then `$true` with `-IncludeUnassigned $true` |
| passes includes only when every counted list has the item | `SkipSetupItems` contains `Siri` |
| fails when one of several settings is missing | `$false`, the missing key named |
| names an unreadable profile and does not count it | detail contains its name, no throw |
| reads the policy by id when the list has no payload | call to `deviceManagement/deviceConfigurations('<id>')` |
| skips on access denied | `$null`, `SkippedBecause` `NotAuthorized` |

- [ ] **Step 3:** `Invoke-Pester ./tests/dod-macos-intune`. Expected: FAIL, functions not found.
- [ ] **Step 4:** Write the three functions; add `helpers-local` to `Helpers`; replace the README's parameter table with `PayloadType`, `Key`, `Operator`, `Expected`, `PolicyNameFilter`, `IncludeUnassigned`, `AllowConflicts`.
- [ ] **Step 5:** `Invoke-Pester ./tests`, then `./tools/Test-Pack.ps1`. Expected: all pass, all 12 packs pass.
- [ ] **Step 6:** Commit `feat: dod-macos-intune pack with custom profile helper`.

---

### Task 3: `customProfile` target in the builder (`tools`)

**Files:**
- Modify: `JLMaesterTools/Private/ConvertFrom-JLDefinition.ps1`, `JLMaesterTools/Public/New-JLMaesterTest.ps1`, `JLMaesterTools/JLMaesterTools.psd1` (0.4.0), `README.md`
- Test: `tests/JLMaesterTools.Tests.ps1`

**Interfaces:**
- Consumes: `Test-JlIntuneCustomProfileSetting` (Task 2).
- Produces: a reader entry with `Params.Source = 'customProfile'` and `Params.ProfileSetting` (`hashtable[]`: `PayloadType`, `Key`, `Operator`, `Expected`); a hidden `New-JLMaesterTest -ProfileSetting <hashtable[]>`.

Target fields: `type`, `payloadType`, `key` (text or list of text). Entries sharing a `ref` merge their settings when all are `customProfile`; every `test` field must match across them, and a repeated `payloadType` + `key` is refused. A non-`exists` rule needs a value. A key name containing `/`, or a list value containing `|`, is refused. (The reader's `ProfileSetting` hashtables stay internal; only the test file uses the four lists, because Maester refuses `hashtable[]` test parameters.)

The test file has `[string[]]` `$PayloadType`, `$Key`, `$Operator`, `$Expected`, then `$PolicyNameFilter`, `$IncludeUnassigned`, `$AllowConflicts` and calls `Test-JlIntuneCustomProfileSetting`. Feature is `Device configuration`. Default title follows the first setting's operator, as for other sources. Function name: `Test-JL` + PascalCase of the payload types (without `com.apple.`), every key, and for `contains` the expected values. The `.md` names each payload type and key and gives the admin center steps for a macOS custom profile. A pack without `helpers-local/Test-JlIntuneCustomProfileSetting.ps1` is refused.

- [ ] **Step 1:** Write failing tests:

| It | Asserts |
| --- | --- |
| maps a customProfile entry | `Source`, one `ProfileSetting` with `Key` `@('allowCamera')`, `Operator` `eq`, `Expected` `@('false')` |
| takes a key path | `Key` `@('customRegex','passwordContentRegex')` |
| merges entries of one ref | two settings, no error |
| refuses a repeated key, differing severity, a mix with another type, a missing value, an empty key | error names the ref |
| writes a test that the pack accepts | `Test-JLMaesterPack` does not throw; `.ps1` matches an exact expected file |
| names two SkipSetupItems rules apart | `...SkipsetupitemsSiri`, `...SkipsetupitemsPrivacy` (exact names as `ConvertTo-JLPascalCase` writes them) |
| refuses a pack without the helper | error names `helpers-local` |
| writes nothing with -WhatIf | repo hash unchanged |

- [ ] **Step 2:** `Invoke-Pester ./tests`. Expected: the new tests FAIL, the 88 existing pass.
- [ ] **Step 3:** Implement; document the target type and its limitations in `README.md`.
- [ ] **Step 4:** `Invoke-Pester ./tests`. Expected: all PASS.
- [ ] **Step 5:** Commit `feat: build tests that check macOS custom profiles` (the spec and this plan in a first `docs:` commit).

---

### Task 4: Draft the definition, then stop for review (`packs`)

**Files:** Create `definitions/dod-macos-intune.json`; script `<scratchpad>/tools/draft.py`.

- [ ] **Step 1:** Draft 162 recommendations from the XCCDF and the 20 profiles: `ref` = rule version, severity mapped, `customProfile` where DISA's profile and the check text give a key, `manual` with a one-line `skipReason` otherwise. Expected values come from the STIG check text, not from the profile.
- [ ] **Step 2:** Read every rule's check and fix text against its drafted entry, all 162.
- [ ] **Step 3:** Check: 162 refs, no duplicates other than intended multi-key rules, and `ConvertFrom-JLDefinition` returns no errors.
- [ ] **Step 4:** Write the mismatch list (STIG against profile) to the vault, `4-notes/`.
- [ ] **Step 5:** Stop. Joe reviews the definition and the list before anything is built.

---

### Task 5: Build the tests (`packs`)

- [ ] **Step 1:** `New-JLMaesterTest -RepoPath <packs> -Path <packs>/definitions/dod-macos-intune.json -WhatIf`. Expected: 162 drafts, no errors.
- [ ] **Step 2:** Run it without `-WhatIf`. Expected: 162 test files; `./tools/Test-Pack.ps1` and `Invoke-Pester ./tests` pass.
- [ ] **Step 3:** Run the built tests against a faked tenant holding DISA's 20 profiles, all assigned. Expected: every profile-checked rule passes except those on the mismatch list.
- [ ] **Step 4:** `git status`: no existing pack or shared file changed. Commit `feat: DoD macOS 27 STIG tests`.

---

### Task 6: Hand over

- [ ] **Step 1:** Review both branches with a fresh reviewer; fix what is Critical or Important.
- [ ] **Step 2:** Add the outcome to today's daily note.
- [ ] **Step 3:** Give Joe the commands to run the pack against the real tenant. Branches stay as they are.
