# Permissions

All of them only read. They're the lowest Microsoft lists for reading someone else's account.

| Permission | Used for | Without it |
| --- | --- | --- |
| `User.Read.All` | The account and its licences | Nothing works |
| `AuditLog.Read.All` | The sign-in log. Needs Entra ID P1 too, and a role such as Security Reader | `NotChecked` for sign-ins. With Reports Reader or Security Operator, no policy names |
| `UserAuthenticationMethod.Read.All` | Second-step methods. You also need a role such as Authentication Administrator | `NotChecked` for methods |
| `MailboxSettings.Read` | Inbox rules | `NotChecked` for rules |
| `Directory.Read.All` | Apps the person allowed, and their names | `NotChecked` for apps |
| `DeviceManagementManagedDevices.Read.All` | Their devices in Intune, and the rules each one fails. Needs an Intune licence too | `NotChecked` for devices |

## Signing in as yourself or as an app

No single sign-in does everything:

- **As yourself**, you can't read other people's inbox rules.
- **As an app**, Microsoft doesn't offer the list of allowed apps (`oauth2PermissionGrants` under a user).

Run `Get-TakeoverSign` as yourself first. For the rules, sign in with an app that has `MailboxSettings.Read`, or use `Get-InboxRule -Mailbox huda@contoso.com` in Exchange Online PowerShell. If you make an app, [limit which mailboxes it can open](https://learn.microsoft.com/exchange/permissions-exo/application-rbac).

Sources: [sign-ins](https://learn.microsoft.com/graph/api/signin-list), [inbox rules](https://learn.microsoft.com/graph/api/mailfolder-list-messagerules), [methods](https://learn.microsoft.com/graph/api/authentication-list-methods), [allowed apps](https://learn.microsoft.com/graph/api/user-list-oauth2permissiongrants), [devices](https://learn.microsoft.com/graph/api/intune-devices-manageddevice-list).
