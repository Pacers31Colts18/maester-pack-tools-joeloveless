function Save-JLMaesterTest {
    <#
    .SYNOPSIS
        Writes drafted tests (New-JLMaesterTest's result objects): their files, framework requirement, README row,
        CHANGELOG line and version. All or nothing.

    .DESCRIPTION
        After writing, Get-MtTest must accept every test and Test-MtPack every pack written to; otherwise, or when the run
        is stopped, every file is put back as it was.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [object[]] $Draft,
        [Parameter(Mandatory)] [string] $Repo
    )

    $packs = @{}
    foreach ($name in @($Draft.Pack | Select-Object -Unique)) { $packs[$name] = Resolve-JLPack -Repo $Repo -Pack $name }
    $changelogPath = Join-Path $Repo 'CHANGELOG.md'
    $paths = @($Draft.Files) + @($packs.Values | ForEach-Object { $_.FrameworkPath, $_.ReadmePath, $_.ManifestPath }) + $changelogPath
    $state = Save-JLFileState -Path @($paths | Select-Object -Unique)
    # Undone in finally, not catch: a stopped run (Ctrl+C) skips catch blocks but still runs finally.
    $done = $false
    try {
        foreach ($test in $Draft) {
            # Read again: the tests before this one changed the framework file and maybe the version.
            $info = Resolve-JLPack -Repo $Repo -Pack $test.Pack
            $id = $test.Id
            Write-JLTextFile -Path $test.Files[0] -Text $test.Ps1
            Write-JLTextFile -Path $test.Files[1] -Text $test.Markdown

            # A replaced test keeps its framework requirement.
            if (-not $test.Replace) {
                $requirement = [ordered]@{ Id = $test.Recommendation }
                if ($test.Level) { $requirement.Level = $test.Level }
                $framework = $info.Framework
                $framework.Requirements = @(@($framework.Requirements | Where-Object { $null -ne $_ }) + [pscustomobject]$requirement | Sort-Object { Get-JLRecommendationSortKey -Recommendation ([string]$_.Id) })
                Write-JLFrameworkFile -Path $info.FrameworkPath -Framework $framework
            }

            # New tests have the highest number, so their row goes last; a replaced test's row is rewritten in place.
            $row = "| $id | $($test.Recommendation) | $($test.Title.Replace('|', '\|')) | $($test.Severity) |"
            $readme = @(Read-JLLine -Path $info.ReadmePath)
            $at = 0
            while ($at -lt $readme.Count -and -not $readme[$at].StartsWith("| $id |")) { $at++ }
            if ($at -lt $readme.Count) {
                $readme[$at] = $row
                Write-JLTextFile -Path $info.ReadmePath -Text ($readme -join "`n")
            } else {
                Add-JLMarkdownTableRow -Path $info.ReadmePath -Header '| ID | Recommendation # | Title | Severity |' -Row $row
            }

            $version = $test.PackVersion
            if ($version -ne [string]$info.Manifest.Version) { Set-JLPackVersion -ManifestPath $info.ManifestPath -Version $version -Confirm:$false }

            # A replaced test's line in this version's section is rewritten in place; a released one gets a new line.
            $line = "- **$id** $($test.Title)"
            $changelog = @(Read-JLLine -Path $changelogPath)
            $sectionStart = [array]::IndexOf($changelog, "## $($test.Pack) $version")
            $oldLine = -1
            if ($test.Replace -and $sectionStart -ge 0) {
                for ($i = $sectionStart + 1; $i -lt $changelog.Count -and -not $changelog[$i].StartsWith('## '); $i++) { if ($changelog[$i].StartsWith("- **$id** ")) { $oldLine = $i; break } }
            }
            if ($oldLine -ge 0) {
                $changelog[$oldLine] = $line
                Write-JLTextFile -Path $changelogPath -Text ($changelog -join "`n")
            } else {
                Add-JLChangelogLine -Path $changelogPath -Folder $test.Pack -Version $version -Line $line
            }
        }

        foreach ($name in $packs.Keys) {
            $info = $packs[$name]
            $written = @(Get-MtTest -Path $info.Path)
            foreach ($test in @($Draft | Where-Object Pack -EQ $name)) {
                $found = @($written | Where-Object Id -EQ $test.Id)
                if ($found.Count -ne 1) { throw "Get-MtTest did not find $($test.Id) after writing it." }
                if (-not $found[0].IsValid) { throw "Get-MtTest rejects $($test.Id): $(@($found[0].Errors | ForEach-Object { if ($_.Message) { $_.Message } else { "$_" } }) -join '; ')" }
                if ([string]$found[0].Benchmark.Requirement -ne $test.Recommendation) { throw "$($test.Id) does not resolve to requirement $($test.Recommendation) of $($info.FrameworkKey)." }
            }
            $check = Test-MtPack $info.Path
            if (-not $check.IsValid -or $check.Risk -ne 'Low' -or @($check.Findings).Count) { throw "Test-MtPack rejects $($name): $(@($check.Errors | ForEach-Object { $_.Message }) -join '; ')" }
        }
        $done = $true
    } finally {
        if (-not $done) { Restore-JLFileState -State $state }
    }
}
