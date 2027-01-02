# Do the tests notice when the module is wrong? This breaks a copy of it, one line at a time, and runs
# them against each broken copy. A break that nobody notices is a missing test.
# Run it from the repo folder, with Pester 5 loaded.
$ErrorActionPreference = 'Stop'
$breaks = @(
    @('An old mistake counts after they got in', 'if ($code -eq 0) { continue }', ''),
    @('"Stay signed in?" counts as a failure', '$script:NormalSteps = 50140, 50097', '$script:NormalSteps = @(1)'),
    @('Every policy is blamed, not only the one that blocked', "`$_ -and `$_.result -eq 'failure'", '$_'),
    @('A refused log looks clean', "New-Finding -Level 'NotChecked' -Code 'NotChecked' -What `"Could", "`$null = New-Finding -Level 'NotChecked' -Code 'NotChecked' -What `"Could"),
    @('Only the first page is read', "`$next = if (Test-Has `$answer '@odata.nextLink')", '$next = if ($false)'),
    @('It gives up when Microsoft is busy', '$try -ge 4', '$try -ge 1'),
    @('A device that went quiet is judged on old answers', 'if ($days -ge $ValidDays)', 'if ($false)'),
    @('Rules the device passes are reported too', "if (`$rule.state -notin 'nonCompliant', 'error', 'conflict') { continue }", ''),
    @('Policies the device passes are opened too', "if (`$policy.state -notin 'nonCompliant', 'error', 'conflict') { continue }", ''),
    @('One rule in two policies is reported twice', '$key = "$($rule.setting)|$($rule.state)"', '$key = "$($policy.id)|$($rule.setting)|$($rule.state)"'),
    @('The device is blamed when two policies disagree', "if (`$rule.state -eq 'conflict')", 'if ($false)'),
    @('A rule Intune could not check counts as failed', "elseif (`$rule.state -eq 'error')", 'elseif ($false)'),
    @('The grace period is left out', "elseif (`$Device.complianceState -eq 'inGracePeriod')", 'elseif ($false)'),
    @('One unreadable device hides the others', 'Read-Part "the rules for $($device.deviceName)" ''DeviceManagementManagedDevices.Read.All'' { Get-OneDevice $device @when }', 'Get-OneDevice $device @when'),
    @('Forwarding inside the company raises an alarm', "-notin `$OurDomains", '-ne $null'),
    @('A rule that is switched off is not marked', "' (switched off now)'", "''"),
    @('Old second-step methods count as new', '.ToUniversalTime() -ge $start) {', '.Year -gt 1) {'),
    @('It stops early and says nothing', 'if ($next -and $items.Count -ge $Limit) { throw', 'if ($next -and $items.Count -ge $Limit) { return $items; throw'),
    @('Mail programs that use IMAP are not seen', '(IMAP|POP|EWS)', '(POP|EWS)'),
    @('Access to only their own files is not seen', 'Files\.Read(Write)?(\.All)?', 'Files\.Read(Write)?\.All'),
    @('An app without a readable name disappears', 'catch { "$($g.clientId)" }', 'catch { continue }'),
    @('A time before the log began looks clean', 'if ($start -lt $logBegins)', 'if ($false)'),
    @('delete = false counts as deleting', '-and $Object.$Name -eq $true', ''),
    @('An account that is on again is called switched off', 'if ($code -eq 50057)', 'if ($false)'),
    @('A policy nobody may see hides the whole reason', "if (Test-Has `$last 'appliedConditionalAccessPolicies')", 'if ($true)'),
    @('A mistyped name is blamed on a permission', "-match '404|NotFound' }", "-match 'nothing' }"),
    @('A failed sign-in from abroad counts as a break-in', '$_.status.errorCode -eq 0 -and (Test-Has', '(Test-Has')
)
# PowerShell 7 does this one by itself, so only 5.1 can notice.
if ($PSVersionTable.PSVersion.Major -lt 6) { $breaks += , @('A name with an apostrophe breaks the address', ".Replace(`"'`", '%27')", '') }

$root = Split-Path $PSScriptRoot
$copy = Join-Path ([IO.Path]::GetTempPath()) "m365-$([guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory $copy | Out-Null
Copy-Item "$root/M365Tickets", "$root/tests" $copy -Recurse
$file = "$copy/M365Tickets/M365Tickets.psm1"
$good = [IO.File]::ReadAllText($file)

function Get-Failed {
    $run = Invoke-Pester "$copy/tests/M365Tickets.Tests.ps1" -PassThru -Output None
    # Some must still pass: a module that can't be read proves nothing.
    if ($run.PassedCount -lt 1) { throw 'No test passed, so this proves nothing' }
    $run.FailedCount + $run.FailedContainersCount
}

$missed = 0
try {
    if (Get-Failed) { throw 'The tests must pass before anything is broken' }
    foreach ($b in $breaks) {
        if (($good.Length - $good.Replace($b[1], '').Length) -ne $b[1].Length) { throw "Update this list: '$($b[0])' no longer matches one place in the module" }
        [IO.File]::WriteAllText($file, $good.Replace($b[1], $b[2]))
        $failed = Get-Failed
        if (-not $failed) { $missed++ }
        '{0,-8} {1}' -f $(if ($failed) { 'noticed' } else { 'MISSED' }), $b[0]
    }
}
finally { Remove-Item $copy -Recurse -Force }
"$($breaks.Count - $missed) of $($breaks.Count) noticed"
# Pester leaves the last broken run behind as the exit code, so say which one counts.
exit [int][bool]$missed
