# Credential Handling Policy (draft)

> Internal draft that describes how the AutoBid runner handles user credentials today. It is the factual basis for the consent and Terms of Service sections we still have to draft. It is not legal text and has not been reviewed by a lawyer.

## 1. What we store

| Data | How it is stored |
|---|---|
| MeroShare password | Encrypted (RSA-OAEP-SHA256, 3072-bit key). We store only the ciphertext. |
| Transaction PIN (MPIN) | Encrypted the same way, separately from the password. |
| CRN, username, client (DP) ID, bank details, kitta, price limit, contact info | Stored as plain values, because the service needs them to apply. |

- Each encrypted value is tied to its field (password or MPIN). An encrypted password cannot be used as an MPIN, or the other way round.
- Credentials are **write-only** for users. Users can replace their password, MPIN or CRN at any time, but nobody can view them, including the user and the operator.
- Only the runner has the private key that decrypts credentials. The storage layer (today a spreadsheet, later the backend) never has it.

## 2. When we decrypt

- A credential is decrypted only at the moment it goes into a request to MeroShare:
  - The password is decrypted for login and for a forced password change.
  - The MPIN is decrypted only when an application is submitted.
- The decrypted value is placed straight into the request. Right after the request finishes, successfully or not, the buffers we control are overwritten with zeros. We keep no other reference to it.
- Decrypted values are never written to logs, spreadsheets, files, notifications or error messages.
- **Limitation:** the runtime (Python, the TLS library) can make internal copies that we cannot wipe. The runner is a short-lived process on a disposable cloud machine, and that memory is gone when the run ends.
- If a credential cannot be decrypted, no login is attempted for that account. The account is skipped and marked for the owner to update.

## 3. Forced password change by MeroShare

MeroShare sometimes requires a password change (for example, when a password has expired). In that case the service needs the user's consent to do the following, automatically:

1. Change the account password to a **temporary password** that the service controls.
2. Log in with the temporary password.
3. Change the password **back to the user's existing password**.
4. Log in again and continue with the application.

Consequences the user should agree to:
- For a few seconds the account's password is the temporary one.
- If step 3 fails (network error, MeroShare rejects the change), **the account stays on the temporary password**. The failure is logged, and the account owner must be told to reset their password.
- The user's password does not actually change. The service keeps the existing password so the user doesn't have to update it in the app.
- The temporary password is held as a runner secret (environment variable). It never appears in logs or in the code repository.

## 4. Failures and account safety

- After a failed login, the service stops working on that account for the run. It does not retry, to avoid an account lockout.
- An account that fails (wrong password, expired account, missing bank link, decryption failure) is skipped. Other accounts are still processed.
- We keep only the minimum operational records: timestamp, account username, step, outcome and a short reason. We don't keep credentials, and we don't keep portfolio data unless a feature needs it.

## 5. Open items before the T&S

- [ ] Notify the owner automatically when an account is skipped or left on the temporary password.
- [ ] Define a key rotation procedure, and what happens to stored ciphertext when the key is rotated.
- [ ] Require password rotation every 365 days (from the design notes).
- [ ] Decide on data retention periods for execution logs.
