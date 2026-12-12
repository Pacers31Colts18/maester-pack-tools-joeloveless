# PSScriptAnalyzer settings for the module; CI fails on any finding. Locally:
#   Invoke-ScriptAnalyzer -Path ./JLMaesterTools -Recurse -Settings ./PSScriptAnalyzerSettings.psd1
# The tests are not analyzed: their short helpers are called positionally on purpose.
@{
    IncludeDefaultRules = $true
    Severity            = @('Error', 'Warning', 'Information')
}
