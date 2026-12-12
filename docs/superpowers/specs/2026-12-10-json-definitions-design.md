# JSON baseline definitions instead of CSV: design

Status: approved by Joe 2026-12-10.

## Why

Tests are written from a CSV today. The goal is a JSON file in the same format EndpointBaseline uses, so one format
works in both repositories. In the CSV, lists are packed into cells with `;` and `|`, and what `;` means depends on
other columns.

## Goals, non-goals, anti-goals

- Goals: one definition format for both repositories; `New-JLMaesterTest -Path` reads it; a tool drafts it from the
  tenant; EndpointBaseline reads the same file and ignores what it does not need.
- Non-goals: converting the existing packs (they stay as they are until redone as a new version); one shared copy of
  the data (each repository keeps its own files).
- Anti-goals: a second format that only looks like EndpointBaseline's; any change to the tests of existing packs.

## Approaches considered

- **EndpointBaseline as the single source.** The builder reads its published files and the pack adds ref, severity and
  description. No double export, but building a pack depends on the other repository being cloned and current.
- **Same format, separate files (chosen by Joe).** Each repository works on its own. The two copies can drift.
- **CSV columns written as JSON.** Rejected: aligns nothing.

## The format

EndpointBaseline's `BaselineFile` (`src/lib/baseline.ts`), plus fields only the packs read. EndpointBaseline ignores
`pack`, `policies`, `compliancePolicies` and `test`.

```json
{
  "schemaVersion": 1,
  "baseline": { "id": "cis-win11-l1", "name": "CIS Microsoft Intune for Windows 11 Benchmark", "version": "5.0.0",
                "sourceUrl": null, "license": null, "retrieved": null },
  "pack": "cis-win11-intune-l1",
  "policies": ["W11_D_CISL1_*"],
  "compliancePolicies": ["W11_D_CISL1*"],
  "recommendations": [
    {
      "ref": "1.1",
      "target": { "type": "settingsCatalog", "id": "device_vendor_msft_policy_config_abovelock_allowcortanaabovelock" },
      "rule": { "op": "equals", "value": "device_vendor_msft_policy_config_abovelock_allowcortanaabovelock_0" },
      "test": {
        "severity": "High",
        "description": "Cortana should not answer voice requests while the device is locked.",
        "name": "Allow Cortana Above Lock",
        "valueName": "Block",
        "categoryPath": "Above Lock",
        "platform": "windows10"
      }
    }
  ]
}
```

- `baseline.id` is the id in EndpointBaseline's `tools/baselines.json`; `pack` is the pack folder.
- `children` is as EndpointBaseline has it, with `name` and `valueName` added to each child.
- Targets: `settingsCatalog`, `deviceConfiguration` (also used for compliance policies; the OData type tells them
  apart), `manual`, and a new `tenantSetting` with a `property`.
- A `manual` target with `test.skipReason` becomes an always-skipped test.
- Several entries with the same `ref` make one test that requires each of them (today's several setting ids).
- Entries with no `ref` are skipped and listed in a warning, as rows are today.
- `test` also takes the rest of the per-test parameters: `title`, `functionName`, `area`, `feature`, `product`,
  `level`, `remediation`, `cspUrl`, `cspTitle`, `investigate` (`patterns`, `reason`), `replace`, and `namedByChild`
  (a child numbered separately is named in the title). A test checks exactly the `children` listed.
- The build reads only the file and never calls the tenant.

### Rules

| Pack operator | Rule `op` | In EndpointBaseline today |
| --- | --- | --- |
| eq | `equals` | yes |
| ge / le | `atLeast` / `atMost` | yes |
| in | `onlyFrom` | yes |
| contains | `includes` | yes |
| ne, notIn | `notEquals`, `notOneOf` | new |
| gt, lt | `greaterThan`, `lessThan` | new |
| match, exists | `matches`, `exists` | new |

A rule of `exactly` has no pack operator today, so the builder rejects it and names the entry. The draft tool writes
lists as `onlyFrom`, as the CSV export does with `in`.

## Maester Pack Tools

- `Export-JLMaesterTestDefinition` replaces `Export-JLMaesterTestCsv`. It reads the tenant policies and writes the
  file with `ref` null and no severity. It never overwrites an existing file without `-Force`, because the file is now
  hand-edited and kept.
- `New-JLMaesterTest -Path` reads the JSON. It keeps today's behaviour: all or nothing, errors name the entry,
  `Get-MtTest` and `Test-MtPack` run once. An unknown field inside a recommendation stops the run. The generated
  `.ps1` and `.md` do not change for the same inputs.
- CSV support is removed. The single-test parameters stay.
- Definitions are committed in the packs repository as `definitions/<pack>.json`, outside the pack folders so the
  pack contents and checks are unaffected.

## EndpointBaseline

- Nothing is automated. No script, sync or CI job copies a definition from the packs repository; Joe adds one by hand
  when it is ready. The EndpointBaseline work below starts only when Joe says so.
- A baseline may have `tools/definitions/<id>.json` in this format. When it exists, the build uses it instead of the
  tenant export for that baseline. Entries with the same target are merged into one row.
- `tools/manual/<id>.json` moves to the same `recommendations` shape, with `manual` targets.
- The compare view, the table and the MCP dataset handle the new rule ops and `tenantSetting`. Their current handling
  of ops has not been read yet; the plan starts there.

## Order of work

1. Pack tools: format, reader, draft export, tests.
2. Build the new pack with it.
3. EndpointBaseline: read the format, when Joe says so. It is not part of the first implementation plan.

## Testing

Pester: a definition produces the same drafts as the equivalent single-test parameters; each operator; same-`ref`
grouping; skipped entries; unknown fields; no overwrite without `-Force`. EndpointBaseline: its existing test runner,
for definition reading, merging and each new op.

## Left to the builder

Function and file layout inside the module, message wording, how `ref` groups are ordered (default: file order).

## Open risks

- Redoing an existing pack as a new version works test by test (`replace`). Removing tests that a new benchmark
  version dropped is not covered here.
- A parent whose children are numbered separately appears as several entries with the same target; the plan must
  keep them separate tests in the packs (different `ref`) and one row on the site.
