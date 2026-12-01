# Credential Handling Policy (draft)

> Internal draft that describes how the AutoBid runner handles user credentials today. It is the factual basis for the consent and Terms of Service sections we still have to draft. It is not legal text and has not been reviewed by a lawyer.
>
> **AutoBid is an independent service. It is not affiliated with, endorsed by, or sponsored by CDSC (CDS and Clearing Limited) or MeroShare.**

## 1. What we store

| Data | How it is stored |
|---|---|
| MeroShare password | Encrypted (RSA-OAEP-SHA256, 3072-bit key). We store only the ciphertext. |
| Transaction PIN (MPIN) | Encrypted the same way, separately from the password. |
| CRN, username, client (DP) ID, bank details, kitta, price limit, contact info | Stored as plain values, because the service needs them to apply. |

- Each encrypted value is tied to its field (password or MPIN). An encrypted password cannot be used as an MPIN, or the other way round.
- Credentials are **write-only** for users. Users can replace their password, MPIN or CRN at any time, but nobody can view them, including the user and the operator.
- Only the runner has the private key that decrypts credentials. The storage layer (today a spreadsheet, later the backend) never has it.

## 1a. How credentials reach us (encryption on our server)

- When you enter or update your password or MPIN in the app, it is sent to our server over an encrypted connection (HTTPS).
- **Our server sees the value once, at that moment.** It encrypts it straight away with a public key and stores only the encrypted result. It doesn't keep the original value or write it to logs, files, error reports or backups.
- The server has only the public key, which can lock values but not unlock them. After encryption, **neither the server nor its operators can read your password or MPIN.** Only the runner, which applies on your behalf, can decrypt it (section 2).
- **Limitation:** while the value is being submitted, it exists unencrypted in the server's memory for the length of that one request. Someone who had taken control of the server at that moment, or a logging misconfiguration, could expose credentials submitted during that time. Credentials that were already stored would stay protected. We reduce this risk by keeping the private key off the server, not logging request contents, and limiting who can access the server.
- We may later move encryption into the app, so the value is encrypted on your phone before it is sent. Users will be told if that changes.

## 2. When we decrypt

- A credential is decrypted only at the moment it goes into a request to MeroShare:
  - The password is decrypted for login and for a forced password change.
  - The MPIN is decrypted only when an application is submitted.
- The decrypted value is placed straight into the request. Right after the request finishes, successfully or not, the buffers we control are overwritten with zeros. We keep no other reference to it.
- Decrypted values are never written to logs, spreadsheets, files, notifications or error messages.
- **Limitation:** the runtime (Python, the TLS library) can make internal copies that we cannot wipe. The runner is a short-lived process on a disposable cloud machine, and that memory is gone when the run ends.
- If a credential cannot be decrypted, no login is attempted for that account. The account is skipped and marked for the owner to update. If the MPIN cannot be decrypted, no application is submitted for that account in that run.
- If MeroShare rejects the MPIN, it is not sent again in the same run (section 4a).

## 3. Forced password change by MeroShare (password rotation)

### 3.1 Background

MeroShare may require a user to change their password before they can continue, for example when the password has expired under MeroShare's password policy. If the service did not respond to this requirement, the account could not log in and no applications could be submitted until the user acted.

### 3.2 Authority granted to the service

By enabling auto-apply, the user **authorizes the service to carry out a password rotation on their MeroShare account on their behalf** whenever MeroShare requires a password change during an automated run. The rotation consists of the following steps, performed automatically and without asking the user at that moment:

1. Change the account password to a **temporary password** that the service controls.
2. Log in with the temporary password.
3. Change the password **back to the user's existing password**, restoring the account to its prior, known state.
4. Log in again and continue with the application.

The service uses this authority only when MeroShare requires a password change during a run, and only to restore the user's existing password. It does not use it to set a password of its own choosing permanently, or for any other purpose.

### 3.3 Effect on MeroShare's mandatory password change

The user acknowledges and accepts the following:

- **The purpose of MeroShare's forced change is not achieved.** After a successful rotation, MeroShare records that the password was changed and stops requiring a change. However, the password in effect is the same as before. The rotation therefore satisfies MeroShare's requirement procedurally but does not produce a new password.
- **Manual logins are unaffected.** Because MeroShare treats the password as changed, the user can keep logging in manually (on the MeroShare website or app) with their existing password, and MeroShare will not prompt for another change until its policy requires one again.
- **Responsibility for real password changes remains with the user.** The service does not replace the security benefit of a genuine password change. After a rotation the user is notified ("Password refreshed") and advised to set a new password in MeroShare and update it in the app. Whether and when to do so is the user's decision and responsibility.

### 3.4 Risk of an incomplete rotation

- For a few seconds during the rotation the account's password is the temporary one.
- If step 3 fails (for example a network error, or MeroShare rejecting the change), **the account remains on the temporary password**. The likelihood is low, but it cannot be ruled out.
- In that case the account is paused, the failure is logged, the user is told in their run report ("Reset needed") to reset their MeroShare password through MeroShare's own reset process and update it in the app, and the service team is alerted in the end-of-run team alert so it can follow up.
- Until the user resets their password, they may be unable to log in to MeroShare manually with their usual password.

### 3.5 Safeguards

- The temporary password is held only as a runner secret (environment variable). It never appears in logs, notifications, spreadsheets or the code repository, and it is never shared with the user or with hosts.
- The user's existing password is handled as described in section 2: it is decrypted only for the request that needs it and wiped afterwards.
- The service does not retry a failed rotation within the same run, to avoid locking the account (see section 4).

## 4. Failures and account safety

- After a failed login, the service stops working on that account for the run. It does not retry, to avoid an account lockout.
- An account that fails (wrong password, expired account, missing bank link, decryption failure) is skipped. Other accounts are still processed.
- We keep only the minimum operational records: timestamp, account username, step, outcome and a short reason. We don't keep credentials, and we don't keep portfolio data unless a feature needs it.

### 4a. Rejections when an application is submitted

Login can succeed and MeroShare can still reject the application itself. The service recognises these cases:

| MeroShare's answer | What the service does in that run | What the host sees (section 5) |
|---|---|---|
| **Wrong transaction PIN (MPIN)** | Stops submitting for that account. It does not try the PIN again on the account's other open issues, because repeated wrong PINs can lock the PIN. | **Wrong PIN**, paused. Update the MPIN in the app. |
| **Invalid CRN** | Stops submitting for that account, because every application would fail with the same CRN. | **Invalid CRN**, paused. Update the CRN in the app. |
| **Applied kitta below the issue's minimum** | Only that issue fails. The account's other issues are still applied. The service does not raise the kitta on its own. | **Failed** for that issue, with the note "Your kitta is below this issue's minimum". |
| Any other rejection | Only that issue fails. | **Failed** for that issue, with the note "Submission error". |

- Other accounts are always processed, whatever happens to one account.
- The records keep only a short reason code (`WRONG_MPIN`, `INVALID_CRN`, `KITTA_BELOW_MINIMUM`). MeroShare's response text is not stored, because the request that produced it contained the PIN.
- **Limitation:** the spreadsheet has no "needs update" state yet, so an account with a wrong PIN or CRN is tried again **once** on the next run (one submission, then it stops again). Once the backend marks such accounts "needs update", they will not be tried again until the user updates the PIN or CRN.

## 5. Run report emails

After each run, every host (the person managing a group of accounts) gets one email for their own accounts only. To keep it short and useful, it lists account-level details **only for accounts that need the host's attention**:

| Shown in the email | Not shown |
|---|---|
| An application was **applied** in this run | No open issue applies to the account |
| An application was **reapplied** (the earlier attempt could not lock the amount: insufficient balance) | An application still **in process** from an earlier run (not repeated every day) |
| **Paused**: a login problem (wrong password, expired, immature account), a **wrong PIN** or **invalid CRN** found while applying (section 4a), an account left on the temporary password (section 3), an account that could not be checked because of a technical issue (retried next run), or an application that failed (for example, kitta below the issue's minimum) | |
| **Password refreshed**: MeroShare forced a password change and the service set it back to the user's same password. The account keeps applying; the host is advised to set a new password and update it in the app | |

- Accounts left on the temporary password are also collected across all hosts. At the end of the run the team gets **one** alert for the whole batch, not one per host. It is grouped by host and contains the host's contact details, account names and the last 3 characters of the MeroShare username, never a password. This lets someone follow up before the next run.
- A wrong PIN or invalid CRN is shown **once per account**, not once per issue, and counts as one paused account, the same as a wrong password.
- The email always states the total, for example "5 of your 7 accounts need attention", so the host knows every account was checked.
- If no account needs attention, no email is sent for that run.
- The email never contains credentials. It shows the account holder's name and only the last 3 characters of the MeroShare username, after four asterisks (for example `****021`).
- The email goes only to the host's address on record. Hosts don't receive information about other hosts' accounts.

## 6. Open items before the T&S

- [ ] Notify the owner automatically when an account is skipped or left on the temporary password.
- [ ] Define a key rotation procedure, and what happens to stored ciphertext when the key is rotated.
- [ ] Require password rotation every 365 days (from the design notes).
- [ ] Decide whether a user can opt out of automatic password rotation (section 3.2). If they opt out, a forced change would pause the account until the user changes the password themselves.
- [ ] Have the section 3 authorization and acknowledgements captured as explicit consent in the app (for example a checkbox at sign-up), and record when consent was given.
- [ ] Decide on data retention periods for execution logs.
- [ ] Stop retrying accounts with a wrong PIN or invalid CRN on later runs until the user updates them (section 4a limitation; needs the backend's "needs update" state).
- [ ] Decide whether the service may raise the kitta to an issue's minimum on its own, and up to what limit, or always leave that to the user (section 4a).
- [ ] Decide whether wrong PIN / invalid CRN accounts should also go into the end-of-run team alert (today only accounts left on the temporary password do).
- [ ] Confirm the server's logging, error reporting (Sentry) and proxy settings never record credential request bodies (section 1a), before launch.
- [ ] Decide whether and when to move encryption into the app (section 1a).
