# Changelog

## Unreleased

- Export-JLMaesterTestDefinition sets `baseline.retrieved` to the date of the export instead of leaving it empty.
- Fixed: Export-JLMaesterTestDefinition silently left out settings nested under a child, such as a dropdown under an
  option of another setting. It now writes an entry for every setting at any depth, listing the whole chain down to
  it. Re-export definitions made with an earlier version to get the missing entries.
- A definition entry that uses atLeast, atMost, greaterThan or lessThan on a value that is not a number, such as a
  choice option id, is now an error. It used to produce a test that could never pass.

## 0.4.0

- Breaking: New-JLMaesterBanner is gone, and New-JLMaesterPack no longer draws or declares a banner.
- Breaking: New-JLMaesterPack has no -Name. The pack's display name is -BenchmarkName.
- Export-JLMaesterTestDefinition fills in every ref as Category.Number, such as Firewall.3, instead of leaving it
  empty. Delete an entry to leave it out.
- Export-JLMaesterTestDefinition writes a setting's entry alone and one entry per child, instead of listing every
  child inside the setting's entry.
- Export-JLMaesterTestDefinition warns when policies set the same setting differently; the first value is written.
- New-JLMaesterPack tags a new pack Intune and Devices only; pass -Categories for the platform. It takes a benchmark
  version such as 24H1, and Ctrl+C no longer leaves a half-made pack.
- Test-JLMaesterPack stops when a -Pack name does not exist instead of checking only the others.
- Fixed: a typographic apostrophe in a title, name or value produced a test file that did not parse.
- Fixed: a definition entry without a target, or a child without a rule, failed with an unclear error.
- New-JLMaesterTest -FromPolicy reads the policies once, and -Path drafts each test once.

## 0.3.0

- Breaking: CSV files are gone. New-JLMaesterTest -Path reads a JSON definition, in EndpointBaseline's baseline format
  with a test block per recommendation, and builds from the file alone, without reading the tenant.
- Export-JLMaesterTestDefinition writes a definition from the tenant's policies and replaces Export-JLMaesterTestCsv.
  It does not replace an existing file without -Force.

## 0.2.1

- New-JLMaesterTest -Path splits an Expected cell on ';' only when the Operator is in, notIn or contains, or the row
  has several SettingDefinitionId. A value that holds ';', such as an SDDL string, now stays whole.
- New-JLMaesterTest -Path reads each Graph URI once per run instead of once per row.

## 0.2.0

- New-JLMaesterBanner draws a pack's assets/banner.png in IBM Plex Mono.
- New-JLMaesterPack now draws the banner for a new pack (Windows only; otherwise it warns).

## 0.1.0

First version: New-JLMaesterPack, New-JLMaesterTest, Find-JLIntuneSetting, Sync-JLMaesterHelper, Test-JLMaesterPack.
