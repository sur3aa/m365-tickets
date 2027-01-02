# Design notes

**An unread log isn't a clean log.** Every part runs on its own. If Microsoft refuses one, that becomes a `NotChecked` result with the permission it needs, and the other parts still run.

**Neither is a log that was partly read.** Version 1.1.0 stopped after 1,000 sign-ins and said nothing. In a busy account, the strange one could be number 1,001. Now it reads up to 20,000, and if there are more it says so.

**The account says how things are now, the log how they were.** The log can hold "account switched off" from this morning when it has been on again since noon. So that one comes from the account.

**The newest attempt decides, for each app.** People mistype, then get in. Reporting the old mistake wastes everyone's time. But looking only at the newest attempt overall hides the case where Outlook works and payroll doesn't.

**Two codes that aren't failures.** 50140 is the "stay signed in?" question and 50097 is the device proving itself. Both appear in the log with an error number during a normal sign-in.

**A quiet device gets one answer.** Intune marks a device as failing when it hasn't reported for 30 days, unless the company changed that number (`-ValidDays`). Everything else it says about that device is from the last report, so the command stops there and asks for a sync.

**The failed rules come from the live service, not the manual.** Microsoft's reference no longer has a page for the list of rules a device fails (`deviceCompliancePolicyStates`). It is still in the [published description of version 1.0](https://graph.microsoft.com/v1.0/$metadata), checked on 1 January 2027. If it goes away, you get `NotChecked`, not a clean answer.

**Dates in two spellings.** Microsoft calls the date `createdDateTime` on some second-step methods and `creationDateTime` on others, and leaves it off the rest. A tool that reads one spelling misses a new security key. Methods with no date are listed as a note, so a person can ask.

**Rules that are switched off still count.** Someone may have switched it off to hide it, and it can be switched on again.

**Names go into web addresses carefully.** Guests have a `#` in their account name, and in a web address that cuts off everything after it. Names like o'brien have an apostrophe.

**Policy names may be missing.** Microsoft leaves them out of the sign-in log for some roles, such as Reports Reader. Version 1.1.0 stumbled over that and gave no reason at all. Now you get the reason, and which role shows the policy.

**One place talks to Microsoft.** `Invoke-GraphRead` can only send GET. It follows extra pages and waits when told "too many requests". The pretend Graph in the tests throws an error for anything that isn't a read.
