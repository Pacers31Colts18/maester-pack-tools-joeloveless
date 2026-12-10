# Changelog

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
