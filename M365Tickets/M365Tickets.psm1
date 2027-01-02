# Three questions a service desk gets about Microsoft 365: "why can't I sign in?", "why is my laptop
# blocked?" and "was I hacked?"
# Everything here only reads. Sign in first with Connect-MgGraph. The README lists the permissions.

Set-StrictMode -Version 2.0

# Microsoft documents hundreds of these codes. These are the ones a person can do something about.
# https://learn.microsoft.com/entra/identity-platform/reference-error-codes
$script:SignInCodes = @{
    50034  = 'NotFound', 'There is no account with this name here', 'Check the spelling, and whether they picked the right company or a personal account'
    50053  = 'Locked', 'Too many wrong passwords, or the address is blocked as malicious', 'Look at where the attempts came from first. If it was them, reset the password. If not, leave it locked and escalate'
    50055  = 'PasswordExpired', 'The password has expired', 'Have them change it, or reset it after checking who they are'
    50057  = 'Disabled', 'The account is switched off', 'Find out who switched it off and why before switching it on'
    50074  = 'MfaNotPassed', 'The second step was asked for and not passed', 'Ask if they still have the phone. If prompts came that they did not start, treat the password as stolen'
    50076  = 'MfaNeeded', 'This sign-in needs a second step', 'Have them sign in from a browser. An old app may not be able to ask for it'
    50079  = 'MfaNotSetUp', 'They have to set up a second step first', 'Send them to https://aka.ms/mfasetup, or give a Temporary Access Pass'
    50105  = 'NotAssigned', 'They have not been given this app', 'Find out which group gives the app, and ask its owner'
    50126  = 'WrongPassword', 'The user name or password was wrong', 'Check Caps Lock and the keyboard language, then reset the password after checking who they are'
    53000  = 'DeviceNotCompliant', 'The device does not meet the company rules', 'Run Get-DeviceProblem for them. It names the rule the device fails'
    53001  = 'DeviceNotJoined', 'The device is not joined to the company', 'Have them use a company device, or join this one if that is allowed'
    53003  = 'BlockedByPolicy', 'A Conditional Access policy blocked it', 'Do not turn the policy off. Show its owner this sign-in and ask what should happen'
    500121 = 'MfaFailed', 'The second step was refused, or it timed out', 'Ask if they pressed Deny. If they did not start the sign-in, treat the password as stolen'
}
# Part of a normal sign-in, not a failure: "stay signed in?" and the device proving itself.
$script:NormalSteps = 50140, 50097

# The rules in a Windows compliance policy, by the name Microsoft gives each one.
# https://learn.microsoft.com/graph/api/resources/intune-deviceconfig-windows10compliancepolicy?view=graph-rest-beta
# The restart advice: https://learn.microsoft.com/intune/device-security/compliance/ref-windows-settings
$script:DeviceRules = @{
    bitLockerEnabled         = 'BitLocker was off when Windows started', 'Check BitLocker. If it is on now, restart: Windows only measures it at start-up'
    storageRequireEncryption = 'The disk is not encrypted', 'Turn on BitLocker and let it finish. It may need a restart before Intune agrees'
    secureBootEnabled        = 'Secure Boot is off', 'It is turned on in the BIOS. Have the BitLocker recovery key ready first, because changing it can ask for the key'
    osMinimumVersion         = 'The system is too old', 'Run updates, restart, then sync'
    osMaximumVersion         = 'The system is newer than the rule allows', 'Do not go back a version. Ask the policy owner to raise the limit'
    antivirusRequired        = 'Windows sees no working antivirus', 'Open Windows Security and read what it says about virus protection'
    rtpEnabled               = 'Real-time protection is off', 'Turn it on in Windows Security. If it will not stay on, treat it as a possible infection'
    signatureOutOfDate       = 'The antivirus is out of date', 'Update it in Windows Security, then sync'
    activeFirewallRequired   = 'The Windows firewall is off', 'Turn it on. If it went off by itself, find out what did it'
    passwordRequired         = 'There is no password on the device', 'Have them set one, then sync'
    passwordMinimumLength    = 'The device password is too short', 'Have them set a longer one, then sync'
}

function Invoke-GraphRead {
    <# The only place that talks to Microsoft. GET only, follows pages, waits when told to, and never stops early in silence. #>
    param([Parameter(Mandatory)][string]$Uri, [int]$Limit = 20000)
    $items = New-Object System.Collections.Generic.List[object]
    $next = "https://graph.microsoft.com/v1.0/$Uri"
    while ($next) {
        $answer = $null
        for ($try = 1; -not $answer; $try++) {
            try { $answer = Invoke-MgGraphRequest -Method GET -Uri $next -OutputType PSObject -ErrorAction Stop }
            catch {
                # 429 means "too many requests, come back later". Anything else is for the caller.
                if ($try -ge 4 -or "$($_.Exception.Message)" -notmatch '429|TooManyRequests') { throw }
                Start-Sleep -Seconds ([math]::Pow(2, $try))
            }
        }
        if (-not (Test-Has $answer 'value')) { return $answer }
        foreach ($one in $answer.value) { $items.Add($one) }
        $next = if (Test-Has $answer '@odata.nextLink') { $answer.'@odata.nextLink' } else { $null }
        if ($next -and $items.Count -ge $Limit) { throw "There are more than $Limit entries, so not all of them were read" }
    }
    $items
}

function Test-Has { param($Object, [string]$Name) $null -ne $Object -and $null -ne $Object.PSObject.Properties[$Name] -and $null -ne $Object.$Name }

function Test-Missing { param($Problem) "$($Problem.Exception.Message)" -match '404|NotFound' }

function New-NotFound {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'It only builds an object')]
    param([string]$User)
    New-Finding 'NotFound' "There is no account called $User" 'Microsoft says it does not exist' 'Check the spelling, and whether it was deleted in the last 30 days'
}

function Format-UserId {
    param([string]$User)
    # An apostrophe is normal in a name, and a # is normal in a guest's. Neither may break the address.
    # Older .NET leaves the apostrophe alone, so that one is done by hand.
    [uri]::EscapeDataString($User).Replace("'", '%27')
}

function New-Finding {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'It only builds an object')]
    param([string]$Code, [string]$What, [string]$Evidence, [string]$Next, [string]$Level = 'Problem')
    [pscustomobject]@{ PSTypeName = 'M365Tickets.Finding'; Level = $Level; Code = $Code; What = $What; Evidence = $Evidence; Next = $Next }
}

function Read-Part {
    <# Runs one check. If Microsoft refuses, that becomes a finding. An unread log is not a clean log. #>
    param([string]$Name, [string]$Needs, [scriptblock]$Do)
    try { & $Do }
    catch {
        $fix = if ("$($_.Exception.Message)" -like 'There are more than*') { 'Ask about a shorter time' } else { "This needs $Needs" }
        New-Finding -Level 'NotChecked' -Code 'NotChecked' -What "Could not read $Name" `
            -Evidence "$($_.Exception.Message)" -Next "$fix. Until then it is unknown, not clean"
    }
}

function Get-SignInProblem {
    <#
    .SYNOPSIS
    Says why someone can't sign in to Microsoft 365.
    .EXAMPLE
    Get-SignInProblem huda@contoso.com | Format-List
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory, Position = 0)][string]$User, [int]$Hours = 24, [datetime]$Now = [datetime]::UtcNow)

    $id = Format-UserId $User
    $since = $Now.ToUniversalTime().AddHours(-$Hours).ToString('yyyy-MM-ddTHH:mm:ssZ')
    try { $account = Invoke-GraphRead "users/$id`?`$select=id,displayName,userPrincipalName,accountEnabled,usageLocation,assignedLicenses,licenseAssignmentStates" }
    catch {
        if (-not (Test-Missing $_)) { throw }
        return New-NotFound $User
    }

    if ($account.accountEnabled -eq $false) {
        $c = $script:SignInCodes[50057]
        New-Finding $c[0] $c[1] 'accountEnabled is false' $c[2]
    }
    if (-not @($account.assignedLicenses).Count) {
        New-Finding 'NoLicence' 'They have no licence, so mail and Teams will not open' 'No licences assigned' 'Add them to the licence group for their team'
    }
    foreach ($bad in @($account.licenseAssignmentStates | Where-Object { $_ -and $_.state -match 'Error' })) {
        $next = switch ($bad.error) {
            'CountViolation' { 'There are none left. Free one up or buy more' }
            'ProhibitedInUsageLocationViolation' { "Set their country first. It is '$($account.usageLocation)' now" }
            'MutuallyExclusiveViolation' { 'Two licences include the same service. Remove one' }
            'DependencyViolation' { 'It needs another licence first' }
            default { 'Open the licence page for this person and read the error' }
        }
        New-Finding 'LicenceFailed' 'A licence was given but did not take' "$($bad.error)" $next
    }

    Read-Part 'the sign-in log' 'AuditLog.Read.All, and Entra ID P1' {
        $log = @(Invoke-GraphRead "auditLogs/signIns?`$filter=userId eq '$($account.id)' and createdDateTime ge $since&`$top=100" | Sort-Object { [datetime]$_.createdDateTime } -Descending)
        $real = @($log | Where-Object { $_.status.errorCode -notin $script:NormalSteps })
        if (-not $real.Count) {
            New-Finding -Level 'Note' -Code 'NoAttempts' -What "Nothing in the log for the last $Hours hours" -Evidence "$($log.Count) entries" `
                -Next 'New entries can take a few minutes. If they just tried, the name they typed may be a different one'
            return
        }
        # One app can work while another fails, so look at the newest attempt for each.
        foreach ($app in $real | Group-Object appDisplayName) {
            $last = $app.Group[0]
            $code = [int]$last.status.errorCode
            if ($code -eq 0) { continue }
            # The log is the past. The account itself says how it is now.
            if ($code -eq 50057) {
                if ($account.accountEnabled -ne $false) {
                    New-Finding -Level 'Note' -Code 'WasDisabled' -What 'The account was switched off when they last tried. It is on now' -Evidence "$($last.appDisplayName)" -Next 'Ask them to try again'
                }
                continue
            }
            $same = @($app.Group | Where-Object { $_.status.errorCode -eq $code }).Count
            $known = $script:SignInCodes[$code]
            if (-not $known) { $known = "Code$code", "$($last.status.failureReason)", "Look up AADSTS$code at https://login.microsoftonline.com/error?code=$code" }
            # Microsoft leaves the policies out when this sign-in may not see them.
            $policies = @(if (Test-Has $last 'appliedConditionalAccessPolicies') { $last.appliedConditionalAccessPolicies }) | Where-Object { $_ -and $_.result -eq 'failure' } | ForEach-Object { $_.displayName }
            $evidence = "$($last.appDisplayName), $same time(s), last at $(([datetime]$last.createdDateTime).ToUniversalTime().ToString('yyyy-MM-dd HH:mm')) UTC from $(Format-Place $last)"
            if ($policies) { $evidence += ". Policy: $($policies -join ', ')" }
            elseif ($code -eq 53003) { $evidence += '. Microsoft did not name the policy. That needs a role such as Security Reader, or Policy.Read.ConditionalAccess for an app' }
            New-Finding $known[0] $known[1] $evidence $known[2]
        }
    }
}

function Get-DeviceProblem {
    <#
    .SYNOPSIS
    Says which company rule someone's device fails in Intune, and what to do about it.
    .EXAMPLE
    Get-DeviceProblem huda@contoso.com | Format-List
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory, Position = 0)][string]$User, [int]$ValidDays = 30, [datetime]$Now = [datetime]::UtcNow)

    $id = Format-UserId $User
    $when = @{ ValidDays = $ValidDays; Now = $Now }
    Read-Part 'their devices' 'DeviceManagementManagedDevices.Read.All, and an Intune licence' {
        try { $devices = @(Invoke-GraphRead "users/$id/managedDevices") }
        catch {
            if (-not (Test-Missing $_)) { throw }
            return New-NotFound $User
        }
        if (-not $devices.Count) {
            New-Finding -Level 'Note' -Code 'NoDevices' -What 'Intune has no device for them' -Evidence '0 devices' `
                -Next 'If the company only allows managed devices, they need one, or need to enrol this one'
        }
        foreach ($device in $devices) {
            # One device that can't be read must not hide the others.
            Read-Part "the rules for $($device.deviceName)" 'DeviceManagementManagedDevices.Read.All' { Get-OneDevice $device @when }
        }
    }
}

function Get-OneDevice {
    param($Device, [int]$ValidDays, [datetime]$Now)
    $name = "$($Device.deviceName) ($($Device.operatingSystem) $($Device.osVersion))"
    $sync = ([datetime]$Device.lastSyncDateTime).ToUniversalTime()
    # Intune writes the year 1 for a device that has never reported.
    $days = [math]::Floor(($Now.ToUniversalTime() - $sync).TotalDays)
    $seen = if ($sync.Year -lt 2000) { 'never synced' } else { "last synced $($sync.ToString('yyyy-MM-dd HH:mm')) UTC" }

    if ($days -ge $ValidDays) {
        # Its other answers are as old as that sync, so they would send someone to fix the wrong thing.
        return New-Finding 'DeviceSilent' "The device has not reported for $ValidDays days or more" "$name, $seen" `
            'Connect it to the internet and press Sync in the Company Portal. Look at the other rules after that'
    }
    if ($Device.complianceState -eq 'compliant') {
        return New-Finding -Level 'Note' -Code 'DeviceFine' -What 'Intune says this device meets the rules' -Evidence "$name, $seen" `
            -Next 'If it is still blocked, check they are using this device, and a browser that is signed in to the work account'
    }

    $failed = @{}
    foreach ($policy in Invoke-GraphRead "deviceManagement/managedDevices/$($Device.id)/deviceCompliancePolicyStates") {
        if ($policy.state -notin 'nonCompliant', 'error', 'conflict') { continue }
        foreach ($rule in Invoke-GraphRead "deviceManagement/managedDevices/$($Device.id)/deviceCompliancePolicyStates/$($policy.id)/settingStates") {
            if ($rule.state -notin 'nonCompliant', 'error', 'conflict') { continue }
            # The same rule is listed once for each policy and each person who signed in. It is one thing to fix.
            $key = "$($rule.setting)|$($rule.state)"
            if (-not $failed.ContainsKey($key)) { $failed[$key] = [pscustomobject]@{ Rule = $rule; Policies = @() } }
            if ($policy.displayName -notin $failed[$key].Policies) { $failed[$key].Policies += $policy.displayName }
        }
    }
    foreach ($key in $failed.Keys | Sort-Object) {
        $rule = $failed[$key].Rule
        $short = ("$($rule.setting)" -split '\.')[-1]
        $known = $script:DeviceRules[$short]
        $value = if ((Test-Has $rule 'currentValue') -and "$($rule.currentValue)") { ". It has: $($rule.currentValue)" } else { '' }
        $evidence = "$name, rule $short in '$($failed[$key].Policies -join "', '")'$value, $seen"
        if ($rule.state -eq 'conflict') {
            New-Finding 'RulesConflict' 'Two policies ask for different things' $evidence 'Nothing to fix on the device. Show this to whoever owns the policies'
        }
        elseif ($rule.state -eq 'error') {
            New-Finding 'RuleError' 'Intune could not check a rule' $evidence "Sync and wait. If it stays, look up error $($rule.errorCode)"
        }
        elseif ($known) { New-Finding 'RuleFailed' $known[0] $evidence $known[1] }
        else { New-Finding 'RuleFailed' "It fails the rule '$short'" $evidence 'Open this rule in the policy to see what it asks for' }
    }
    if (-not $failed.Count) {
        New-Finding 'NoReason' "Intune calls it '$($Device.complianceState)' without naming a rule" "$name, $seen" 'Sync it and look again. Also check that a compliance policy is assigned to it'
    }
    elseif ($Device.complianceState -eq 'inGracePeriod') {
        New-Finding -Level 'Note' -Code 'GracePeriod' -What 'It still works for now' -Evidence "until $(([datetime]$Device.complianceGracePeriodExpirationDateTime).ToUniversalTime().ToString('yyyy-MM-dd HH:mm')) UTC" -Next 'Fix it before then, or they will be blocked'
    }
}

function Format-Place {
    param($SignIn)
    $where = @(); if (Test-Has $SignIn 'location') { $where = @($SignIn.location.city, $SignIn.location.countryOrRegion | Where-Object { $_ }) }
    "$($SignIn.ipAddress)$(if ($where.Count) { " ($($where -join ', '))" })"
}

function Get-TakeoverSign {
    <#
    .SYNOPSIS
    Looks for what someone leaves behind after getting into a Microsoft 365 account.
    .DESCRIPTION
    A new password doesn't remove any of these. That's why they're the first thing to look for.
    .EXAMPLE
    Get-TakeoverSign huda@contoso.com -Since 2026-12-28 | Format-List
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory, Position = 0)][string]$User, [datetime]$Since = [datetime]::UtcNow.AddDays(-7), [string[]]$OurDomains = @(), [datetime]$Now = [datetime]::UtcNow)

    $id = Format-UserId $User
    try { $account = Invoke-GraphRead "users/$id`?`$select=id,userPrincipalName" }
    catch {
        if (-not (Test-Missing $_)) { throw }
        return New-NotFound $User
    }
    if (-not $OurDomains.Count) { $OurDomains = @(($account.userPrincipalName -split '@')[-1]) }
    $start = $Since.ToUniversalTime()
    $logBegins = $Now.ToUniversalTime().AddDays(-30)

    Read-Part 'the inbox rules' 'MailboxSettings.Read, signed in as an app. Your own sign-in only reaches your own mailbox' {
        foreach ($rule in Invoke-GraphRead "users/$id/mailFolders/inbox/messageRules") {
            if (-not (Test-Has $rule 'actions')) { continue }
            $to = @(foreach ($how in 'forwardTo', 'redirectTo', 'forwardAsAttachmentTo') {
                    if (Test-Has $rule.actions $how) { $rule.actions.$how | ForEach-Object { $_.emailAddress.address } }
                })
            $outside = @($to | Where-Object { ($_ -split '@')[-1] -notin $OurDomains })
            $off = if ((Test-Has $rule 'isEnabled') -and -not $rule.isEnabled) { ' (switched off now)' } else { '' }
            if ($outside.Count) {
                New-Finding 'MailForwarded' 'A rule sends their mail outside the company' "'$($rule.displayName)' sends to $($outside -join ', ')$off" `
                    'Ask them on the phone if they made it, not by email. Save a picture of it, then remove it'
            }
            elseif ((Test-On $rule.actions 'permanentDelete') -or (Test-On $rule.actions 'delete') -or
                ((Test-Has $rule.actions 'moveToFolder') -and (Test-On $rule.actions 'markAsRead'))) {
                New-Finding 'MailHidden' 'A rule deletes mail, or files it away as already read' "'$($rule.displayName)'$off" `
                    'Ask if they made it. Used to hide replies and security warnings'
            }
        }
    }

    Read-Part 'the second-step methods' 'UserAuthenticationMethod.Read.All, and an authentication role' {
        foreach ($m in Invoke-GraphRead "users/$id/authentication/methods") {
            # Microsoft uses both spellings, depending on the kind of method.
            $made = foreach ($n in 'createdDateTime', 'creationDateTime') { if (Test-Has $m $n) { $m.$n } }
            $kind = "$($m.'@odata.type')" -replace '^#microsoft\.graph\.' -replace 'AuthenticationMethod$'
            if ($kind -eq 'password') { continue }
            if (-not $made) {
                New-Finding -Level 'Note' -Code 'MethodNoDate' -What 'A second-step method without a date' -Evidence "$kind $(Get-Name $m)" -Next 'Read it out and ask if it is theirs'
            }
            elseif (([datetime]@($made)[0]).ToUniversalTime() -ge $start) {
                New-Finding 'NewMethod' 'A second-step method was added recently' "$kind $(Get-Name $m), added $(([datetime]@($made)[0]).ToUniversalTime().ToString('yyyy-MM-dd HH:mm')) UTC" `
                    'If it is not theirs, remove it before resetting the password. Otherwise they can be let back in with it'
            }
        }
    }

    Read-Part 'the apps they allowed' 'Directory.Read.All' {
        foreach ($g in Invoke-GraphRead "users/$id/oauth2PermissionGrants") {
            $risky = @("$($g.scope)".Trim() -split '\s+' | Where-Object { $_ -match '^(Mail\.(Read|ReadBasic|ReadWrite|Send)|MailboxSettings\.ReadWrite|(IMAP|POP|EWS)\.AccessAsUser\.All|SMTP\.Send|Files\.Read(Write)?(\.All)?|Sites\.(Read|ReadWrite|Manage|FullControl)\.All|Contacts\.Read(Write)?)(\.Shared)?$' })
            if ($risky.Count) {
                # The name is a help, not proof: whoever made the app chose it.
                $app = try { "'$((Invoke-GraphRead "servicePrincipals/$($g.clientId)`?`$select=displayName").displayName)' ($($g.clientId))" } catch { "$($g.clientId)" }
                New-Finding 'AppHasAccess' 'They allowed an app to reach their mail, files or contacts' "app $app can use $($risky -join ', ')" `
                    'Look the app up in Entra. A new password does not stop it. Removing its permission does'
            }
        }
    }

    Read-Part 'the sign-in log' 'AuditLog.Read.All, and Entra ID P1' {
        if ($start -lt $logBegins) {
            New-Finding -Level 'NotChecked' -Code 'NotChecked' -What 'Microsoft keeps the sign-in log for 30 days, and you asked about longer' -Evidence "Since $($start.ToString('yyyy-MM-dd'))" `
                -Next 'If the company sends its logs somewhere else, look there. Until then the time before is unknown, not clean'
        }
        $from = $start.AddDays(-14).ToString('yyyy-MM-ddTHH:mm:ssZ')
        $good = @(Invoke-GraphRead "auditLogs/signIns?`$filter=userId eq '$($account.id)' and createdDateTime ge $from&`$top=1000" |
                Where-Object { $_.status.errorCode -eq 0 -and (Test-Has $_ 'location') -and $_.location.countryOrRegion })
        $usual = @($good | Where-Object { ([datetime]$_.createdDateTime).ToUniversalTime() -lt $start } | ForEach-Object { $_.location.countryOrRegion } | Sort-Object -Unique)
        $recent = @($good | Where-Object { ([datetime]$_.createdDateTime).ToUniversalTime() -ge $start })
        if (-not $usual.Count -and $recent.Count) {
            New-Finding -Level 'Note' -Code 'NoHistory' -What 'Nothing older to compare with' -Evidence "recent: $(($recent | ForEach-Object { $_.location.countryOrRegion } | Sort-Object -Unique) -join ', ')" -Next 'Ask if they were there'
        }
        foreach ($c in $recent | Where-Object { $usual.Count -and $_.location.countryOrRegion -notin $usual } | Group-Object { $_.location.countryOrRegion }) {
            New-Finding 'NewCountry' 'A successful sign-in from a country they have not used lately' "$($c.Count) from $(Format-Place $c.Group[0]). Usually $($usual -join ', ')" `
                'Ask if they were travelling or using a VPN'
        }
    }
}

function Test-On { param($Object, [string]$Name) (Test-Has $Object $Name) -and $Object.$Name -eq $true }

function Get-Name { param($Method) foreach ($n in 'displayName', 'phoneNumber', 'emailAddress') { if (Test-Has $Method $n) { return $Method.$n } } }

Export-ModuleMember -Function Get-SignInProblem, Get-DeviceProblem, Get-TakeoverSign
