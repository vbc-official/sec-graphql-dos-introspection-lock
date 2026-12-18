<#
.SYNOPSIS
PowerShell runner for standalone skill repository sec-graphql-dos-introspection-lock.
#>
[CmdletBinding()]
param(
    [ValidateSet('Info', 'Checklist', 'Template', 'Validate', 'InstallLocal')]
    [string]$Mode = 'Info',
    [string]$Path = '',
    [string]$TargetDir = '.agents/skills/sec-graphql-dos-introspection-lock'
)

$ErrorActionPreference = 'Stop'
$SkillId = '171'
$SkillSlug = 'sec-graphql-dos-introspection-lock'
$RepoUrl = 'https://github.com/vbc-official/sec-graphql-dos-introspection-lock.git'

$RequiredInputs = @(
    @{ Field = 'GraphQL Server & Schema'; Detail = 'Framework (Apollo, Yoga, Strawberry, etc.) and schema SDL with cyclic/nested types.' },
    @{ Field = 'Client Query Patterns'; Detail = 'Maximum legitimate query depth and pagination page sizes used by frontend/mobile apps.' },
    @{ Field = 'Auth & Tenant Context'; Detail = 'How user/tenant context is injected into GraphQL context and DataLoaders.' },
    @{ Field = 'Public vs. Persisted Queries'; Detail = 'Whether clients can send arbitrary queries or only allowlisted Persisted Queries (APQ/trusted documents).' }
)
$Checklist = @(
    'Production config disabling introspection, GraphiQL, and schema field suggestions.',
    'Validation plugins enforcing depth, alias, pagination, and complexity-cost limits.',
    'Per-request tenant-scoped DataLoaders and field-level authorization directives.',
    'Automated test suite covering depth bombs, alias brute-forcing, and introspection rejection.'
)

switch ($Mode) {
    'Info' {
        [PSCustomObject]@{
            Id = $SkillId
            Slug = $SkillSlug
            Title = 'Securing GraphQL APIs Against Depth/Cost DoS and Introspection Leaks'
            Category = 'Cybersecurity & AppSec'
            RequiredInputs = $RequiredInputs.Count
            ChecklistItems = $Checklist.Count
            CloneCommand = "git clone $RepoUrl $TargetDir"
        } | Format-List
    }
    'Checklist' {
        for ($i = 0; $i -lt $Checklist.Count; $i++) {
            Write-Output ("{0}. [ ] {1}" -f ($i + 1), $Checklist[$i])
        }
    }
    'Template' {
        $outPath = if ($Path) { $Path } else { "$SkillSlug-input.json" }
        $tpl = [ordered]@{}
        foreach ($item in $RequiredInputs) { $tpl[$item.Field] = '' }
        $tpl | ConvertTo-Json -Depth 4 | Set-Content -Path $outPath -Encoding UTF8
        Write-Output "Created template at $outPath"
    }
    'Validate' {
        if (-not $Path -or -not (Test-Path $Path)) { throw "Provide an existing JSON file via -Path." }
        $payload = Get-Content -Path $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        $missing = @()
        $present = @()
        foreach ($item in $RequiredInputs) {
            $f = $item.Field
            $val = $payload.$f
            if ($null -eq $val -or [string]::IsNullOrWhiteSpace([string]$val)) { $missing += $f } else { $present += $f }
        }
        [PSCustomObject]@{ Skill = $SkillSlug; Ready = ($missing.Count -eq 0); Present = $present; Missing = $missing } | ConvertTo-Json -Depth 4
        if ($missing.Count -gt 0) { exit 2 }
    }
    'InstallLocal' {
        git clone $RepoUrl $TargetDir
    }
}
