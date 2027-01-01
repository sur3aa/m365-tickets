# Microsoft 365 tickets

[![tests](https://github.com/sur3aa/m365-tickets/actions/workflows/tests.yml/badge.svg)](https://github.com/sur3aa/m365-tickets/actions/workflows/tests.yml)

Two PowerShell commands for two questions a service desk gets about Microsoft 365: **"why can't I sign in?"** and **"was I hacked?"** Both only read.

![A password reset doesn't remove what an attacker left behind](img/takeover.png)

> **Tested without Microsoft.** I don't have a company tenant to test on. The 21 tests use a pretend Microsoft Graph that answers in the shapes Microsoft documents. Try it on a test account before you rely on it.

## "Why can't I sign in?"

```console
PS> Get-SignInProblem huda@contoso.com | Format-List Code, What, Evidence, Next

Code     : BlockedByPolicy
What     : A Conditional Access policy blocked it
Evidence : Outlook, 1 time(s), last at 2027-01-10 11:00 UTC from 203.0.113.9 (FR). Policy: Libya and Australia only
Next     : Do not turn the policy off. Show its owner this sign-in and ask what should happen
```

It checks the account, its licences, and the newest sign-in to each app. So one broken app isn't hidden by another that works, and a wrong password from this morning isn't reported once they're in. It explains 13 sign-in errors in plain words and links to Microsoft's page for the rest.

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
| Apps allowed to read mail, files or contacts | Their access doesn't use the password |
| A successful sign-in from a new country | It may be how they got in |

Each one can be innocent, so the answer always includes what to ask the person. [What to do next, in order](docs/takeover.md).

## Set it up

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
git clone https://github.com/sur3aa/m365-tickets
Import-Module ./m365-tickets/M365Tickets
Connect-MgGraph -Scopes User.Read.All, AuditLog.Read.All, UserAuthenticationMethod.Read.All, Directory.Read.All
```

These permissions only read, but they read a lot, so an administrator has to approve them. [Each one, and what it's for](docs/permissions.md).

If a permission or licence is missing, you get `NotChecked` for that part and the rest still runs. A log nobody could open is never reported as clean.

## Limits

- The sign-in log needs Entra ID P1. Without it you get `NotChecked`.
- Inbox rules of other people need an app sign-in. Your own account can only read your own mailbox, even as an administrator.
- It doesn't look at delegated mailboxes, Teams or SharePoint.
- It finds signs. It can't prove that nobody got in.

Tests run in Windows PowerShell 5.1 and PowerShell 7. [Design notes](docs/design.md).

## Licence

MIT
