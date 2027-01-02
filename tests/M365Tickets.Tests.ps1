# A pretend Microsoft Graph. It answers in the shapes Microsoft documents, and refuses anything but a read.
BeforeAll {
    Set-StrictMode -Version 2.0
    function global:Invoke-MgGraphRequest { param($Method, $Uri, $OutputType) throw 'the tests must never reach Microsoft' }
    Import-Module "$PSScriptRoot/../M365Tickets/M365Tickets.psd1" -Force

    $script:Now = [datetime]::SpecifyKind('2027-01-10T12:00:00', 'Utc')
    $script:Huda = '{"id":"u1","displayName":"Huda Salem","userPrincipalName":"huda@contoso.com","accountEnabled":true,"usageLocation":"LY","assignedLicenses":[{"skuId":"s1"}],"licenseAssignmentStates":[{"state":"Active","error":"None"}]}'

    function New-SignIn($When, $Code, $App = 'Outlook', $Country = 'LY', $Policies = '[]') {
        '{{"createdDateTime":"{0}","appDisplayName":"{2}","ipAddress":"203.0.113.9","status":{{"errorCode":{1},"failureReason":"reason {1}"}},"location":{{"city":"","countryOrRegion":"{3}"}},"appliedConditionalAccessPolicies":{4}}}' -f $When, $Code, $App, $Country, $Policies
    }
    function Get-Codes($Found) { (@($Found) | Where-Object { $_ } | ForEach-Object Code) -join ',' }

    # What the pretend Graph knows: part of an address -> answer. 'deny' means 403.
    $script:World = @{}
    Mock Invoke-MgGraphRequest -ModuleName M365Tickets {
        if ($Method -ne 'GET') { throw "tried to $Method" }
        foreach ($key in $World.Keys | Sort-Object Length -Descending) {
            if ($Uri.Contains($key)) {
                $a = $World[$key]
                if ($a -is [scriptblock]) { $a = & $a }
                if ($a -eq 'deny') { throw 'Response status code does not indicate success: Forbidden (403).' }
                if ($a -match '^\[') { $a = "{`"value`":$a}" }
                return $a | ConvertFrom-Json
            }
        }
        throw 'Response status code does not indicate success: NotFound (404). ResourceNotFound'
    }
    Mock Start-Sleep -ModuleName M365Tickets { }
}
AfterAll { Remove-Item function:global:Invoke-MgGraphRequest -ErrorAction SilentlyContinue }

Describe 'Why someone cannot sign in' {
    BeforeEach {
        $script:World.Clear()
        $script:World['users/huda%40contoso.com?'] = $Huda
        $script:World['auditLogs/signIns'] = '[]'
    }

    It 'explains error <Code> as <Expected>' -TestCases @(
        @{ Code = 50126; Expected = 'WrongPassword' }, @{ Code = 50053; Expected = 'Locked' }
        @{ Code = 53003; Expected = 'BlockedByPolicy' }, @{ Code = 500121; Expected = 'MfaFailed' }
        @{ Code = 53000; Expected = 'DeviceNotCompliant' }, @{ Code = 99999; Expected = 'Code99999' }
    ) {
        $script:World['auditLogs/signIns'] = "[$(New-SignIn '2027-01-10T11:00:00Z' $Code)]"
        Get-Codes (Get-SignInProblem huda@contoso.com -Now $Now) | Should -Be $Expected
    }

    It 'names the policy that blocked them, and not the ones that did not' {
        $p = '[{"displayName":"Libya and Australia only","result":"failure"},{"displayName":"Require MFA","result":"success"}]'
        $script:World['auditLogs/signIns'] = "[$(New-SignIn '2027-01-10T11:00:00Z' 53003 'Outlook' 'FR' $p)]"
        $f = Get-SignInProblem huda@contoso.com -Now $Now
        $f.Evidence | Should -BeLike '*Libya and Australia only*'
        $f.Evidence | Should -Not -BeLike '*Require MFA*'
    }

    It 'says nothing when the last try worked, whatever came before' {
        $script:World['auditLogs/signIns'] = "[$(New-SignIn '2027-01-10T10:00:00Z' 50126),$(New-SignIn '2027-01-10T11:00:00Z' 0)]"
        Get-SignInProblem huda@contoso.com -Now $Now | Should -BeNullOrEmpty
    }

    It 'still sees one broken app behind a working one' {
        $script:World['auditLogs/signIns'] = "[$(New-SignIn '2027-01-10T10:00:00Z' 50105 'Payroll'),$(New-SignIn '2027-01-10T11:00:00Z' 0)]"
        $f = Get-SignInProblem huda@contoso.com -Now $Now
        $f.Code | Should -Be 'NotAssigned'
        $f.Evidence | Should -BeLike 'Payroll*'
    }

    It 'does not call "keep me signed in?" a failure' {
        $script:World['auditLogs/signIns'] = "[$(New-SignIn '2027-01-10T10:00:00Z' 0),$(New-SignIn '2027-01-10T11:00:00Z' 50140)]"
        Get-SignInProblem huda@contoso.com -Now $Now | Should -BeNullOrEmpty
    }

    It 'finds a switched-off account, a missing licence and a licence that failed' {
        $script:World['users/huda%40contoso.com?'] = $Huda -replace '"accountEnabled":true', '"accountEnabled":false' -replace '\[\{"skuId":"s1"\}\]', '[]' -replace '"Active","error":"None"', '"Error","error":"CountViolation"'
        $f = Get-SignInProblem huda@contoso.com -Now $Now
        Get-Codes $f | Should -Be 'Disabled,NoLicence,LicenceFailed,NoAttempts'
    }

    It 'says so when the account does not exist' {
        Get-Codes (Get-SignInProblem nobody@contoso.com -Now $Now) | Should -Be 'NotFound'
    }

    It 'never treats a log it could not read as a clean one' {
        $script:World['auditLogs/signIns'] = 'deny'
        $f = Get-SignInProblem huda@contoso.com -Now $Now
        $f.Level | Should -Be 'NotChecked'
        $f.Next | Should -BeLike '*AuditLog.Read.All*'
    }

    It 'waits and tries again when Microsoft is busy' {
        $script:Busy = 2
        $script:World['auditLogs/signIns'] = { if ($script:Busy-- -gt 0) { throw '429 TooManyRequests' }; '[]' }
        Get-Codes (Get-SignInProblem huda@contoso.com -Now $Now) | Should -Be 'NoAttempts'
        Should -Invoke Start-Sleep -ModuleName M365Tickets -Times 2 -Exactly
    }

    It 'reads the second page too' {
        $script:World['auditLogs/signIns'] = '{"value":[],"@odata.nextLink":"https://graph.microsoft.com/v1.0/PAGE2"}'
        $script:World['PAGE2'] = "[$(New-SignIn '2027-01-10T11:00:00Z' 50055)]"
        Get-Codes (Get-SignInProblem huda@contoso.com -Now $Now) | Should -Be 'PasswordExpired'
    }

    It 'copes with names that have an apostrophe or a #' {
        $script:World["users/o%27brien%23EXT%23%40contoso.com?"] = $Huda
        Get-Codes (Get-SignInProblem "o'brien#EXT#@contoso.com" -Now $Now) | Should -Be 'NoAttempts'
    }
}

Describe 'Why a device is blocked' {
    BeforeAll {
        function New-Device($Name, $State, $Sync = '2027-01-10T08:00:00Z') {
            '{{"id":"{0}","deviceName":"{0}","operatingSystem":"Windows","osVersion":"10.0.26100","complianceState":"{1}","lastSyncDateTime":"{2}","complianceGracePeriodExpirationDateTime":"2027-01-12T08:00:00Z"}}' -f $Name, $State, $Sync
        }
        function New-Rule($Setting, $State = 'nonCompliant', $Value = '') {
            '{{"setting":"Windows10CompliancePolicy.{0}","state":"{1}","currentValue":"{2}","errorCode":5}}' -f $Setting, $State, $Value
        }
    }
    BeforeEach {
        $script:World.Clear()
        $script:World['users/huda%40contoso.com/managedDevices'] = "[$(New-Device 'LT-07' 'noncompliant')]"
        $script:World['LT-07/deviceCompliancePolicyStates'] = '[{"id":"p1","displayName":"Laptops","state":"nonCompliant"},{"id":"p2","displayName":"Phones","state":"compliant"}]'
        $script:World['deviceCompliancePolicyStates/p1/settingStates'] = "[$(New-Rule 'bitLockerEnabled'),$(New-Rule 'secureBootEnabled' 'compliant')]"
    }

    It 'names the rule, the policy and the restart BitLocker needs' {
        $f = Get-DeviceProblem huda@contoso.com -Now $Now
        Get-Codes $f | Should -Be 'RuleFailed'
        $f.Evidence | Should -BeLike "LT-07*bitLockerEnabled in 'Laptops'*"
        $f.Next | Should -BeLike '*restart*'
    }

    It 'shows the value the device has' {
        $script:World['deviceCompliancePolicyStates/p1/settingStates'] = "[$(New-Rule 'osMinimumVersion' 'nonCompliant' '10.0.19045')]"
        (Get-DeviceProblem huda@contoso.com -Now $Now).Evidence | Should -BeLike '*It has: 10.0.19045*'
    }

    It 'reports a rule once when two policies have it' {
        $script:World['LT-07/deviceCompliancePolicyStates'] = '[{"id":"p1","displayName":"Laptops","state":"nonCompliant"},{"id":"p3","displayName":"Finance","state":"nonCompliant"}]'
        $script:World['deviceCompliancePolicyStates/p3/settingStates'] = "[$(New-Rule 'bitLockerEnabled')]"
        $f = @(Get-DeviceProblem huda@contoso.com -Now $Now)
        $f.Count | Should -Be 1
        $f[0].Evidence | Should -BeLike "*'Laptops', 'Finance'*"
    }

    It 'does not blame the device when policies disagree' {
        $script:World['deviceCompliancePolicyStates/p1/settingStates'] = "[$(New-Rule 'passwordMinimumLength' 'conflict')]"
        Get-Codes (Get-DeviceProblem huda@contoso.com -Now $Now) | Should -Be 'RulesConflict'
    }

    It 'does not say a rule failed when Intune could not check it' {
        $script:World['deviceCompliancePolicyStates/p1/settingStates'] = "[$(New-Rule 'bitLockerEnabled' 'error')]"
        $f = Get-DeviceProblem huda@contoso.com -Now $Now
        Get-Codes $f | Should -Be 'RuleError'
        $f.Next | Should -BeLike '*error 5*'
    }

    It 'gives the name of a rule it does not know' {
        $script:World['deviceCompliancePolicyStates/p1/settingStates'] = "[$(New-Rule 'somethingNew')]"
        (Get-DeviceProblem huda@contoso.com -Now $Now).What | Should -BeLike '*somethingNew*'
    }

    It 'asks for a sync first when the device went quiet (<Sync>)' -TestCases @(@{ Sync = '2026-12-01T08:00:00Z' }, @{ Sync = '0001-01-01T00:00:00Z' }) {
        $script:World['users/huda%40contoso.com/managedDevices'] = "[$(New-Device 'LT-07' 'noncompliant' $Sync)]"
        Get-Codes (Get-DeviceProblem huda@contoso.com -Now $Now) | Should -Be 'DeviceSilent'
    }

    It 'says how long is left in the grace period' {
        $script:World['users/huda%40contoso.com/managedDevices'] = "[$(New-Device 'LT-07' 'inGracePeriod')]"
        $f = Get-DeviceProblem huda@contoso.com -Now $Now
        Get-Codes $f | Should -Be 'RuleFailed,GracePeriod'
        $f[1].Evidence | Should -Be 'until 2027-01-12 08:00 UTC'
    }

    It 'still checks the second device when the first may not be read' {
        $script:World['users/huda%40contoso.com/managedDevices'] = "[$(New-Device 'LT-07' 'noncompliant'),$(New-Device 'LT-08' 'compliant')]"
        $script:World['LT-07/deviceCompliancePolicyStates'] = 'deny'
        Get-Codes (Get-DeviceProblem huda@contoso.com -Now $Now) | Should -Be 'NotChecked,DeviceFine'
    }

    It 'admits it when Intune gives no reason' {
        $script:World['LT-07/deviceCompliancePolicyStates'] = '[]'
        Get-Codes (Get-DeviceProblem huda@contoso.com -Now $Now) | Should -Be 'NoReason'
    }

    It 'says so when they have no device' {
        $script:World['users/huda%40contoso.com/managedDevices'] = '[]'
        Get-Codes (Get-DeviceProblem huda@contoso.com -Now $Now) | Should -Be 'NoDevices'
    }
}

Describe 'What someone left behind' {
    BeforeEach {
        $script:World.Clear()
        $script:World['users/huda%40contoso.com?'] = $Huda
        foreach ($k in 'messageRules', 'authentication/methods', 'oauth2PermissionGrants', 'auditLogs/signIns') { $script:World[$k] = '[]' }
        $script:Since = [datetime]::SpecifyKind('2027-01-08T00:00:00', 'Utc')
    }

    It 'finds nothing on a quiet account' {
        $script:World['messageRules'] = '[{"displayName":"Invoices","isEnabled":true,"actions":{"moveToFolder":"f1"}},{"displayName":"Boss","isEnabled":true,"actions":{"forwardTo":[{"emailAddress":{"address":"omar@contoso.com"}}]}}]'
        $script:World['authentication/methods'] = '[{"@odata.type":"#microsoft.graph.passwordAuthenticationMethod","createdDateTime":"2027-01-09T00:00:00Z"},{"@odata.type":"#microsoft.graph.fido2AuthenticationMethod","displayName":"Red key","creationDateTime":"2026-08-10T06:44:09Z"}]'
        $script:World['oauth2PermissionGrants'] = '[{"clientId":"c1","scope":" User.Read openid profile"}]'
        $script:World['auditLogs/signIns'] = "[$(New-SignIn '2027-01-02T10:00:00Z' 0),$(New-SignIn '2027-01-09T10:00:00Z' 0)]"
        Get-TakeoverSign huda@contoso.com -Since $Since | Should -BeNullOrEmpty
    }

    It 'finds all five things in one takeover' {
        $script:World['messageRules'] = '[{"displayName":".","isEnabled":true,"actions":{"forwardTo":[{"emailAddress":{"address":"x@evil.example"}}]}},{"displayName":"..","isEnabled":true,"actions":{"moveToFolder":"rss","markAsRead":true}}]'
        $script:World['authentication/methods'] = '[{"@odata.type":"#microsoft.graph.phoneAuthenticationMethod","phoneNumber":"+1 *****99"},{"@odata.type":"#microsoft.graph.fido2AuthenticationMethod","displayName":"My key","creationDateTime":"2027-01-09T03:10:00Z"}]'
        $script:World['oauth2PermissionGrants'] = '[{"clientId":"c9","scope":"Mail.ReadWrite offline_access"}]'
        $script:World['auditLogs/signIns'] = "[$(New-SignIn '2027-01-02T10:00:00Z' 0),$(New-SignIn '2027-01-09T03:00:00Z' 0 'Outlook' 'NL'),$(New-SignIn '2027-01-09T02:00:00Z' 50126 'Outlook' 'BR')]"
        $f = Get-TakeoverSign huda@contoso.com -Since $Since
        Get-Codes $f | Should -Be 'MailForwarded,MailHidden,MethodNoDate,NewMethod,AppHasAccess,NewCountry'
        ($f | Where-Object Code -EQ 'NewCountry').Evidence | Should -Not -BeLike '*BR*' -Because 'that one never got in'
    }

    It 'still reports a forwarding rule that is switched off' {
        $script:World['messageRules'] = '[{"displayName":"x","isEnabled":false,"actions":{"redirectTo":[{"emailAddress":{"address":"x@evil.example"}}]}}]'
        (Get-TakeoverSign huda@contoso.com -Since $Since).Evidence | Should -BeLike '*switched off now*'
    }

    It 'carries on past a part it may not read' {
        $script:World['messageRules'] = 'deny'
        $script:World['oauth2PermissionGrants'] = '[{"clientId":"c9","scope":"Mail.Send"}]'
        Get-Codes (Get-TakeoverSign huda@contoso.com -Since $Since) | Should -Be 'NotChecked,AppHasAccess'
    }

    It 'does not cry wolf when there is no history' {
        $script:World['auditLogs/signIns'] = "[$(New-SignIn '2027-01-09T10:00:00Z' 0)]"
        (Get-TakeoverSign huda@contoso.com -Since $Since).Level | Should -Be 'Note'
    }
}

# Each of these failed on v1.1.0. Most of them gave a clean or wrong answer without saying so.
Describe 'Faults in v1.1.0' {
    BeforeEach {
        $script:World.Clear()
        $script:World['users/huda%40contoso.com?'] = $Huda
        foreach ($k in 'messageRules', 'authentication/methods', 'oauth2PermissionGrants', 'auditLogs/signIns') { $script:World[$k] = '[]' }
        $script:Since = [datetime]::SpecifyKind('2027-01-08T00:00:00', 'Utc')
    }

    It 'sees an app that can read the mailbox with <Scope>' -TestCases @(
        @{ Scope = 'IMAP.AccessAsUser.All' }, @{ Scope = 'EWS.AccessAsUser.All' }, @{ Scope = 'POP.AccessAsUser.All' }, @{ Scope = 'SMTP.Send' }
        @{ Scope = 'Files.Read' }, @{ Scope = 'Files.ReadWrite' }, @{ Scope = 'Sites.Read.All' }, @{ Scope = 'Sites.FullControl.All' }
    ) {
        $script:World['oauth2PermissionGrants'] = "[{`"clientId`":`"c9`",`"scope`":`"openid $Scope`"}]"
        $f = Get-TakeoverSign huda@contoso.com -Since $Since -Now $Now
        Get-Codes $f | Should -Be 'AppHasAccess'
        $f.Evidence | Should -BeLike "*$Scope*"
    }

    It 'names the app, and still reports it when the name cannot be read' {
        $script:World['oauth2PermissionGrants'] = '[{"clientId":"c9","scope":"Mail.Read"},{"clientId":"c8","scope":"Mail.Read"}]'
        $script:World['servicePrincipals/c9'] = '{"displayName":"Mail Helper"}'
        $script:World['servicePrincipals/c8'] = 'deny'
        $f = @(Get-TakeoverSign huda@contoso.com -Since $Since -Now $Now)
        Get-Codes $f | Should -Be 'AppHasAccess,AppHasAccess'
        $f[0].Evidence | Should -BeLike '*Mail Helper*c9*'
        $f[1].Evidence | Should -BeLike '*c8*'
    }

    It 'finds a strange sign-in behind a thousand normal ones' {
        $many = (1..1000 | ForEach-Object { New-SignIn '2027-01-09T10:00:00Z' 0 }) -join ','
        $script:World['auditLogs/signIns'] = "{`"value`":[$many],`"@odata.nextLink`":`"https://graph.microsoft.com/v1.0/PAGE2`"}"
        $script:World['PAGE2'] = "[$(New-SignIn '2027-01-08T03:00:00Z' 0 'Outlook' 'NL'),$(New-SignIn '2027-01-02T10:00:00Z' 0)]"
        Get-Codes (Get-TakeoverSign huda@contoso.com -Since $Since -Now $Now) | Should -Be 'NewCountry'
    }

    It 'says so when there is more than it will read' {
        $script:World['LONG'] = '{"value":[{"a":1},{"a":2}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/LONG"}'
        InModuleScope M365Tickets { { Invoke-GraphRead 'LONG' -Limit 5 } | Should -Throw '*more than*' }
    }

    It 'says the log does not go back far enough' {
        # Microsoft keeps it for 30 days. Before that, nothing is known.
        $f = Get-TakeoverSign huda@contoso.com -Since $Now.AddDays(-45) -Now $Now
        Get-Codes $f | Should -Be 'NotChecked'
        $f.What | Should -BeLike '*30 days*'
    }

    It 'does not call a rule hidden when its delete is set to false' {
        $script:World['messageRules'] = '[{"displayName":"Invoices","isEnabled":true,"actions":{"delete":false,"permanentDelete":false,"moveToFolder":"f1","markAsRead":false}}]'
        Get-TakeoverSign huda@contoso.com -Since $Since -Now $Now | Should -BeNullOrEmpty
    }

    It 'still finds a rule that deletes with <Action>' -TestCases @(@{ Action = 'delete' }, @{ Action = 'permanentDelete' }) {
        $script:World['messageRules'] = "[{`"displayName`":`".`",`"isEnabled`":true,`"actions`":{`"$Action`":true}}]"
        Get-Codes (Get-TakeoverSign huda@contoso.com -Since $Since -Now $Now) | Should -Be 'MailHidden'
    }

    It 'does not say an account is switched off when it is on again' {
        $script:World['auditLogs/signIns'] = "[$(New-SignIn '2027-01-10T11:00:00Z' 50057)]"
        $f = Get-SignInProblem huda@contoso.com -Now $Now
        Get-Codes $f | Should -Be 'WasDisabled'
        $f.Level | Should -Be 'Note'
    }

    It 'says once that an account is switched off, and not that they can sign in' {
        $script:World['users/huda%40contoso.com?'] = $Huda -replace '"accountEnabled":true', '"accountEnabled":false' -replace '\[\{"skuId":"s1"\}\]', '[]'
        $script:World['auditLogs/signIns'] = "[$(New-SignIn '2027-01-10T11:00:00Z' 50057)]"
        $f = Get-SignInProblem huda@contoso.com -Now $Now
        Get-Codes $f | Should -Be 'Disabled,NoLicence'
        $f.What -join ' ' | Should -Not -BeLike '*can sign in*'
    }

    It 'still gives the reason when the policies are left out of the answer' {
        $script:World['auditLogs/signIns'] = "[$(New-SignIn '2027-01-10T11:00:00Z' 53003)]" -replace ',"appliedConditionalAccessPolicies":\[\]'
        $f = Get-SignInProblem huda@contoso.com -Now $Now
        Get-Codes $f | Should -Be 'BlockedByPolicy'
        $f.Evidence | Should -BeLike '*Policy.Read.ConditionalAccess*'
    }

    It '<Command> says a mistyped name does not exist, instead of blaming a permission' -TestCases @(@{ Command = 'Get-DeviceProblem' }, @{ Command = 'Get-TakeoverSign' }) {
        $script:World.Clear()
        Get-Codes (& $Command nobody@contoso.com) | Should -Be 'NotFound'
    }
}
