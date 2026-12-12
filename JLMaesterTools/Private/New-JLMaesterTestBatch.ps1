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
                        $number = $nextNumber[$params.Pack]
                        $nextNumber[$params.Pack] += 1
                    } else { $number = 0 }
                    $entry.Draft = New-JLMaesterTest @params -DraftNumber $number -WhatIf:$false -Confirm:$false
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
    try { Save-JLMaesterTest -Draft @($entries.Draft) -Repo (Resolve-JLPacksRepo -RepoPath $RepoPath) }
    catch { throw "Nothing was written from $($Path): $($_.Exception.Message)" }
    $entries | ForEach-Object { & $summary $_ }
}
