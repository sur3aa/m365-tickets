# Microsoft 365 tickets

[![tests](https://github.com/sur3aa/m365-tickets/actions/workflows/tests.yml/badge.svg)](https://github.com/sur3aa/m365-tickets/actions/workflows/tests.yml)

Three PowerShell commands for three questions a service desk gets about Microsoft 365: **"why can't I sign in?"**, **"why is my laptop blocked?"** and **"was I hacked?"** All three only read.

![A password reset doesn't remove what an attacker left behind](img/takeover.png)

> **Tested without Microsoft.** I don't have a company tenant to test on. The 53 tests use a pretend Microsoft Graph that answers in the shapes Microsoft documents. Try it on a test account before you rely on it.

## "Why can't I sign in?"

```console
PS> Get-SignInProblem huda@contoso.com | Format-List Code, What, Evidence, Next

Code     : BlockedByPolicy
What     : A Conditional Access policy blocked it
Evidence : Outlook, 1 time(s), last at 2027-01-10 11:00 UTC from 203.0.113.9 (FR). Policy: Libya and Australia only
Next     : Do not turn the policy off. Show its owner this sign-in and ask what should happen
```

It checks the account, its licences, and the newest sign-in to each app. So one broken app isn't hidden by another that works, and a wrong password from this morning isn't reported once they're in. It explains 13 sign-in errors in plain words and links to Microsoft's page for the rest.

## "Why is my laptop blocked?"

When the answer above is `DeviceNotCompliant`, this asks Intune which rule the device fails:

```console
PS> Get-DeviceProblem huda@contoso.com | Format-List Code, What, Evidence, Next

Code     : RuleFailed
What     : BitLocker was off when Windows started
Evidence : LT-07 (Windows 10.0.26100), rule bitLockerEnabled in 'Laptops', last synced 2027-01-10 08:00 UTC
Next     : Check BitLocker. If it is on now, restart: Windows only measures it at start-up
```

It looks at the last sync first. A device that has been quiet for 30 days fails because of that, and its other answers are just as old. It also says when two policies ask for different things, because then there is nothing to fix on the laptop.

## "Was I hacked?"

```powershell
Get-TakeoverSign huda@contoso.com -Since 2026-12-28 | Format-List
```

Resetting the password isn't enough, because it doesn't remove these:

| It looks for | Why it matters |
| --- | --- |
| Inbox rules that send mail outside the company | They keep getting a copy |
| Rules that delete mail or file it as read | They hide replies and warnings |
| A second-step method added recently | It can be a way back in |
| Apps allowed to read mail, files or contacts, including old mail programs (IMAP, POP, EWS) | Their access doesn't use the password |
| A successful sign-in from a new country | It may be how they got in |

Does the company have more than one mail domain? Add `-OurDomains contoso.com, contoso.ly`, or a rule that forwards to a colleague counts as outside.

Each one can be innocent, so the answer always includes what to ask the person. [What to do next, in order](docs/takeover.md).

## Set it up

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
git clone https://github.com/sur3aa/m365-tickets
Import-Module ./m365-tickets/M365Tickets
Connect-MgGraph -Scopes User.Read.All, AuditLog.Read.All, UserAuthenticationMethod.Read.All, Directory.Read.All, DeviceManagementManagedDevices.Read.All
```

These permissions only read, but they read a lot, so an administrator has to approve them. [Each one, and what it's for](docs/permissions.md).

If a permission or licence is missing, you get `NotChecked` for that part and the rest still runs. A log nobody could open is never reported as clean, and neither is one that was only partly read.

## Limits

- The sign-in log needs Entra ID P1. Without it you get `NotChecked`.
- Inbox rules of other people need an app sign-in. Your own account can only read your own mailbox, even as an administrator.
- Devices need Intune. The advice for each rule is written for Windows. For other systems you get the rule's name.
- Microsoft keeps the sign-in log for 30 days. Ask about longer and you get `NotChecked` for the rest.
- The log only has sign-ins where the person did something. An app that keeps working in the background with a stolen session isn't in it.
- Forwarding can also be set on the mailbox itself, without a rule. This can't see it. In Exchange Online PowerShell: `Get-Mailbox huda@contoso.com | Format-List Forwarding*, DeliverToMailboxAndForward`.
- It doesn't look at delegated mailboxes, Teams or SharePoint.
- It finds signs. It can't prove that nobody got in.

Tests run in Windows PowerShell 5.1 and PowerShell 7. Then [a script](tests/Test-TheTests.ps1) breaks the module 28 ways (27 in PowerShell 7), one at a time, to check that the tests notice. [Design notes](docs/design.md).

## Licence

MIT
