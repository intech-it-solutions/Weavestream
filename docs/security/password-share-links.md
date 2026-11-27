---
label: Password Share Links
icon: link
order: 450
description: The documented exception that lets a password leave the vault through a link, and the controls around it.
---

# Password Share and Request Links

Weavestream normally decrypts a stored secret only for a signed-in, authorised user. **Share links** and **request links** are a deliberate, audited exception to that rule. They exist so staff can send a customer a password, or ask a customer for one, without giving the customer an account.

## What each link does

- **Share link.** An anonymous holder can view one password, plus the extra fields the creator chose (username, URL, TOTP, notes), a limited number of times. For TOTP the holder receives the **current code**, never the secret.
- **Request link.** An anonymous holder can **write** the fields the creator asked for. A request link never returns any stored value, not even the entry's name. Old values stay restorable from [version history](/features/passwords/#version-history).

## Why it is an exception

A link's authority comes from possessing the URL, not from a session. The authority is created by a signed-in user who holds `password.reveal` (share) or `password.write` (request), who can read that password, and who is on its internal allow-list if it has one. The link can never grant more than that creator could.

## Controls

| Control | How it works |
|---|---|
| Off by default | The instance switch **Password share and request links** is off on a new instance. While it is off, no link can be created and every existing link answers as unavailable. Turning it on or off needs `settings.manage`, a recent step-up and an interactive session, and is audited as `settings.password_share_links.toggle`. |
| Strong, hashed tokens | The token is 32 random bytes in base64url. Only its SHA-256 hash is stored, and lookup is by that hash. The token is shown once, in the URL returned when the link is created. It is never logged, audited or listed again. |
| Expiry | A share link lasts at most 30 days (default 24 hours). A request link lasts at most 30 days (default 72 hours). |
| Limited views | A share link allows 1 to 10 views (default 1). A view is consumed atomically by the `POST` that reveals the password. Opening the page (`GET`) never uses one, so a link scanner or a prefetch cannot burn a view. |
| Single use | A request link accepts one submission. Consuming the link and writing the values happen in one database transaction, so a failed write never spends the link. |
| Revocable | Staff can revoke a link at any time. |
| Dies with its source | A link stops working when its password is archived, when the switch is turned off, or when its creator is deactivated. |
| Audited | Creating, viewing, submitting and revoking are all audit rows, and the anonymous ones record the IP address (see [Audit Log](/security/audit-log/)). |
| Rate limited | Public endpoints are throttled per IP. |
| One answer for every failure | Unknown, expired, used, revoked and disabled links, and links to archived passwords, all return the same `404 LinkUnavailable`, so a caller learns nothing. |
| No caching or indexing | Pages and API responses send `Cache-Control: no-store`, `X-Robots-Tag: noindex` and `Referrer-Policy: no-referrer`. |
| No echo | A submission returns `{ "ok": true }` and nothing else. |
| API keys excluded | Creating, listing and revoking links is interactive only. An API key or AI connection can never mint a link. |

## What it does not protect against

- Anyone who obtains the URL before it expires or is used can use it. Send it over a channel you trust, keep the expiry short, and use a single view.
- A customer who forwards a share link can pass on the password; the first view uses it up.
- The link creator is responsible for the choice of recipient. The audit trail shows who created each link and from which IP it was used.
- A share link reveals the password as it is at the moment of the view, not at creation. If the password is rotated, the link shows the new value.

## CSRF note

The public endpoints skip the CSRF check (`@SkipCsrf()`). A visitor has no session cookie, so there is no cookie authority for a forged request to ride on; the bearer token in the URL is the only credential. Throttling and the atomic consume limit abuse.
