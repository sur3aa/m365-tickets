# If the signs are real

Tell your security team first. If there isn't one, this order works:

1. **Save what you found.** `Get-TakeoverSign ... | Export-Csv`. The next steps erase some of it.
2. **Block sign-in** on the account. This buys time.
3. **Call the person** on a number you already have. Don't email them: someone else may be reading it.
4. **Remove second-step methods** that aren't theirs. Do it before the reset, or "forgot password" can let the attacker back in.
5. **Reset the password**, then **revoke every session**. Tokens already handed out can keep working for a while, usually up to about an hour.
6. **Remove the apps** they didn't allow. A reset doesn't.
7. **Remove the inbox rules**, and check forwarding on the mailbox itself. That's a separate setting, and this tool doesn't read it.
8. **Unblock**, with the person on the phone.
9. **Look at what was sent** while the attacker had access. Changed bank details in an invoice are the usual goal, so warn finance and the people who got mail.

Microsoft's own guide: [Respond to a compromised email account](https://learn.microsoft.com/defender-office-365/responding-to-a-compromised-email-account).
