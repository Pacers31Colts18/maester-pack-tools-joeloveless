# Design: DoD macOS 27 STIG pack (V1R1) over Intune custom profiles

Date: 2026-12-10
Status: draft, waiting for Joe's approval

## Intent

A Maester pack that shows how a tenant stands against the whole Apple macOS 27 STIG V1R1, when the
settings are delivered as custom `.mobileconfig` profiles in Intune. It reads policy configuration, not
device state.

## Sources

- Rule list: `U_Apple_macOS_27_STIG_V1R1_Manual-xccdf.xml`. 162 rules (19 high, 141 medium, 2 low).
- Profiles: DISA's 20 files in `U_Apple_macOS_27_V1R1_Configuration_Profiles`.
- For 84 rules the STIG's fix text names a configuration profile. The other 78 do not.

## Goals

- One test per STIG rule, 162 in all, with the STIG rule id (such as `APPL-27-002017`) as the ref.
- The profile rules are tested by reading inside the assigned custom profiles.
- The rest appear as skipped, each with a short reason, so the report shows the whole STIG.

## Non-goals

- Reading Settings Catalog, device restriction or other policy types for these rules.
- Checking devices, running the STIG's shell commands, or creating or changing anything in Intune.
- Changing existing packs or shared helpers.
- Drafting custom-profile definitions from the tenant (`Export-JLMaesterTestDefinition` stays as it is).
- Adding anything to EndpointBaseline.

## Approaches

| Approach | Trade-off |
| --- | --- |
| **A. Helper in the new pack only** (chosen) | Existing packs untouched. Some report code is repeated, and a later macOS pack needs its own copy. |
| B. New source in `Test-JlIntuneSetting` | One copy of the logic, but the sync changes helper files in all 11 existing packs. |
| C. Check Settings Catalog policies instead | Rejected: it is not how these settings are deployed. |

Joe chose A.

## The pack

| | |
| --- | --- |
| Folder | `dod-macos-intune` |
| Code | `JL.DODMACINT` |
| Framework key | `dod-macos27-stig`, benchmark version `1.1` (V1R1, written as `dod-win11-intune` writes V2R11 as `2.11`) |
| Severity | STIG high, medium, low become High, Medium, Low |
| Definition | `definitions/dod-macos-intune.json` |
| Permissions | `DeviceManagementConfiguration.Read.All`, `GroupMember.Read.All`, as the other Intune packs |

## Checking a custom profile

New function `Test-JlIntuneCustomProfileSetting` in `dod-macos-intune/helpers-local/`. The pack manifest
lists both `helpers` and `helpers-local`. Maester 3.0.0 loads every folder listed under `Helpers`, and
`Sync-JLMaesterHelper` only manages `helpers`.

1. Take the policies of type `#microsoft.graph.macOSCustomConfiguration`, honouring the pack's policy name
   filter.
2. Decode each `payload` (base64, XML property list). Parse it with external references switched off.
3. Find the payload type and key. A preference domain nested inside
   `com.apple.ManagedClient.preferences` counts the same as a payload of that type.
4. Count profiles as the other Intune packs do: assigned ones only by default, at least one must set the
   value as required, and none may set a different value (`IncludeUnassigned` and `AllowConflicts` apply).
5. A rule with several keys (guest account, hot corners, Find My) passes only when every key passes.
6. Report a table of profile, key, value, assignment and verdict. Only the checked keys are shown, never
   the rest of a profile.

A value of `false` is a real setting here. The shared helper treats `false` as "not configured" for
ordinary profiles; that rule must not carry over.

A profile that cannot be decoded (signed or binary) is named in the result details and does not count.

## Definition format

A new target type, built by `New-JLMaesterTest -Path`:

```json
{
  "ref": "APPL-27-002017",
  "target": { "type": "customProfile", "payloadType": "com.apple.applicationaccess", "key": "allowCamera" },
  "rule": { "op": "equals", "value": false },
  "test": { "severity": "Medium", "name": "Allow camera", "valueName": "False", "area": "Restrictions" }
}
```

- `key` is one name, or a list of names for a value inside a dictionary or a list, such as
  `["customRegex", "passwordContentRegex"]`. Names are never split on dots or spaces.
- Entries that share a `ref` make one test; each may have its own payload type, operator and value.
- The other 78 use the existing `manual` target with `test.skipReason`.

## Where the definition comes from

I draft `definitions/dod-macos-intune.json` once, with a throwaway script, from the STIG rule list and the
profiles. Joe reviews it before any test is built. Names and descriptions are written in our own words.
The draft lists every place where the STIG text and DISA's profile disagree. Rules that turn out to have no
checkable key become manual, so the 84/78 split may move slightly.

Two found already:

- **APPL-27-002100, Media Sharing.** The STIG check requires `allowMediaSharing` and
  `allowMediaSharingModification` to be false. DISA's profile sets only the second. The test follows the
  STIG and requires both, so the unmodified DISA profile fails it.
- **APPL-27-002020, Siri.** The STIG check reads a device preference that no profile sets by that name. Its
  fix text names the `com.apple.applicationaccess` profile, which sets `allowAssistant` to false. The test
  checks `allowAssistant`.

## Done when

- Helper and builder changes have tests that failed first and pass against a mocked tenant.
- All 162 tests build, and `Test-JLMaesterPack` passes for the whole packs repo.
- Joe runs the pack against the real tenant. Until then it is unproven there, including the assumption
  that listing device configurations returns each profile's `payload`.

## Known limitations

- A Settings Catalog policy that sets a conflicting value is not noticed.
- Signed or binary `.mobileconfig` files are not read.
- Custom preference-file profiles (`macOSCustomAppConfiguration`) are not read.

## Left to the builder

First prove, before writing the pack, that Maester loads `helpers-local` and that `Test-MtPack` still rates
the pack Low risk with no findings, including the XML parsing. If either fails, stop and come back.

The tools work builds on branch `12.10_jsonformat`, which is not merged yet, so it goes on a new branch
from that one.
