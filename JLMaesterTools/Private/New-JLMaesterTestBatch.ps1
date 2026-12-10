function New-JLMaesterTestBatch {
    <#
    .SYNOPSIS
        New-JLMaesterTest -Path: one test per entry of a definition, all or nothing.

    .DESCRIPTION
        ConvertFrom-JLDefinition gives each test's parameters. Parameters passed with -Path apply to every test
        (-Defaults); an entry overrides them, except Pack, where -Pack overrides the file's.

        Every test is drafted first, and function names are checked for duplicates within the file. Tests are numbered
        in file order from the pack's next free test number. If any entry fails, nothing is written and the error lists
        every failing entry. Otherwise all are written, then Get-MtTest and Test-MtPack run once per pack; if they
        reject anything, every file the run touched is put back.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [hashtable] $Defaults,
        [Parameter(Mandatory)] [string] $RepoPath
    )

    $ErrorActionPreference = 'Stop'
    $definition = ConvertFrom-JLDefinition -Path $Path
    $skipped = @($definition.Skipped)
    if ($skipped.Count) { Write-Warning "Skipped $($skipped.Count) entries without a ref: $($skipped -join '; ')." }
    if (-not $definition.Entries.Count) { throw "$Path has no entry with a ref." }

    # --- Draft every entry --------------------------------------------------------------------------------------------
    # The drafts are not on disk, so each test of a pack gets the next number by hand, in file order.
    $nextNumber = @{}
    $entries = foreach ($item in $definition.Entries) {
        $params = @{} + $Defaults
        $params.RepoPath = $RepoPath
        foreach ($name in $item.Params.Keys) { $params[$name] = $item.Params[$name] }
        if (-not $params.Pack) { $params.Pack = $definition.Pack }
        $entry = [pscustomobject]@{ Entry = $item.Entry; Recommendation = $item.Ref; Params = $params; Draft = $null; Error = $item.Error }
        if (-not $entry.Error) {
            # A replace entry keeps its test's number and Severity, so it needs neither.
            $replace = $params.ContainsKey('Replace') -and $params.Replace
            $missing = @(@('Pack') + $(if (-not $replace) { 'Severity' }) | Where-Object { -not $params[$_] })
            if ($missing.Count) { $entry.Error = "missing $($missing -join ', ')" }
            else {
                try {
                    if (-not $replace) {
                        if (-not $nextNumber.ContainsKey($params.Pack)) {
                            $info = Resolve-JLPack -Repo (Resolve-JLPacksRepo -RepoPath $RepoPath) -Pack $params.Pack
                            $nextNumber[$params.Pack] = Get-JLNextTestNumber -TestsDir (Join-Path $info.Path 'tests') -Code ([string]$info.Manifest.Code)
                        }
                        $params.Number = $nextNumber[$params.Pack]
                        $nextNumber[$params.Pack] += 1
                    }
                    $entry.Draft = New-JLMaesterTest @params -DraftOnly -WhatIf:$false -Confirm:$false
                } catch { $entry.Error = $_.Exception.Message }
            }
        }
        $entry
    }
    $entries = @($entries)

    # Two entries of one file can't see each other in a draft: the same function in one pack.
    foreach ($group in @($entries | Where-Object { $_.Draft -and -not $_.Error } | Group-Object { "$($_.Params.Pack)|$($_.Draft.FunctionName)" } | Where-Object Count -GT 1)) {
        foreach ($entry in $group.Group) { $entry.Error = "$($entry.Draft.FunctionName) is the function of entries $(($group.Group.Entry) -join ' and '); set test.functionName" }
    }
    $failed = @($entries | Where-Object Error)
    if ($failed.Count) {
        $lines = @($failed | ForEach-Object { " - Entry $($_.Entry)$(if ($_.Recommendation) { " ($($_.Recommendation))" }): $($_.Error)" })
        throw "$($failed.Count) of $($entries.Count) test(s) in $Path failed; nothing was written.`n$($lines -join "`n")"
    }

    $summary = {
        param($Entry, [switch] $WithDrafts)
        $out = [ordered]@{
            Entry       = $Entry.Entry
            Id          = $Entry.Draft.Id
            Title       = $Entry.Draft.Title
            Area        = $Entry.Draft.Area
            Children    = (@($Entry.Draft.Children) | ForEach-Object { "$($_.DisplayName) = $($_.ValueDisplayName)" }) -join '; '
            Replaces    = $Entry.Draft.Replaces
            PackVersion = $Entry.Draft.PackVersion
        }
        if ($WithDrafts) { $out.Ps1 = $Entry.Draft.Ps1; $out.Markdown = $Entry.Draft.Markdown }
        [pscustomobject]$out
    }
    if (-not $PSCmdlet.ShouldProcess($Path, "Create $($entries.Count) test(s): $(($entries.Draft.Id) -join ', ')")) {
        return $entries | ForEach-Object { & $summary $_ -WithDrafts }
    }

    # --- Write every test, then check each pack once ------------------------------------------------------------------
    $repo = Resolve-JLPacksRepo -RepoPath $RepoPath
    $packs = @{}
    foreach ($pack in @($entries.Params.Pack | Select-Object -Unique)) { $packs[$pack] = Resolve-JLPack -Repo $repo -Pack $pack }
    $paths = @($entries.Draft.Files) + @($packs.Values | ForEach-Object { $_.FrameworkPath, $_.ReadmePath, $_.ManifestPath }) + (Join-Path $repo 'CHANGELOG.md')
    $state = Save-JLFileState -Path @($paths | Select-Object -Unique)
    # Undone in finally, not catch: a stopped run (Ctrl+C) skips catch blocks but still runs finally.
    $done = $false
    try {
        foreach ($entry in $entries) {
            $params = $entry.Params
            $null = New-JLMaesterTest @params -SkipPackCheck -WhatIf:$false -Confirm:$false
        }
        foreach ($pack in $packs.Keys) {
            $info = $packs[$pack]
            $tests = @(Get-MtTest -Path $info.Path)
            foreach ($entry in @($entries | Where-Object { $_.Params.Pack -eq $pack })) {
                $written = @($tests | Where-Object Id -EQ $entry.Draft.Id)
                if ($written.Count -ne 1) { throw "Get-MtTest did not find $($entry.Draft.Id) after writing it." }
                if (-not $written[0].IsValid) { throw "Get-MtTest rejects $($entry.Draft.Id): $(@($written[0].Errors | ForEach-Object { if ($_.Message) { $_.Message } else { "$_" } }) -join '; ')" }
                if ([string]$written[0].Benchmark.Requirement -ne $entry.Params.Recommendation) { throw "$($entry.Draft.Id) does not resolve to requirement $($entry.Params.Recommendation) of $($info.FrameworkKey)." }
            }
            $check = Test-MtPack $info.Path
            if (-not $check.IsValid -or $check.Risk -ne 'Low' -or @($check.Findings).Count) { throw "Test-MtPack rejects $($pack): $(@($check.Errors | ForEach-Object { $_.Message }) -join '; ')" }
        }
        $done = $true
    } catch {
        throw "Nothing was written from $($Path): $($_.Exception.Message)"
    } finally {
        if (-not $done) { Restore-JLFileState -State $state }
    }
    $entries | ForEach-Object { & $summary $_ }
}
