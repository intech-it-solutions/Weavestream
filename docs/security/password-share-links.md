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
- **Request link.** An anonymous holder can **submit** the fields the creator asked for. A request link never returns any stored value, not even the entry's name. A submission **does not change the credential**: it waits, encrypted, in a review queue until a signed-in staff member accepts or rejects it.

## Why it is an exception

A link's authority comes from possessing the URL, not from a session. The authority is created by a signed-in user who holds `password.reveal` (share) or `password.write` (request), who can read that password, and who is on its internal allow-list if it has one. The link can never grant more than that creator could, and **that is re-checked on every use**: on each lookup, reveal and submit the creator must still be active, still hold the permission for the company, and still be able to read the password (allow-list, membership and contractor expiry). A share link whose password now requires a reason to view stops working **unless the creator gave a reason when making it** (the link records that a reason was given, never the reason text, which is in the audit row). A share link made before the policy changed, without a reason, is dead. Any failure is the same `404`.

## Controls

| Control | How it works |
|---|---|
| Off by default | The instance switch **Password share and request links** is off on a new instance. While it is off, no link can be created and every existing link answers as unavailable. Turning it on or off needs `settings.manage`, a recent step-up and an interactive session, and is audited as `settings.password_share_links.toggle`. |
| Strong, hashed tokens | The token is 32 random bytes in base64url. Only its SHA-256 hash is stored, and lookup is by that hash. The token is shown once, in the URL returned when the link is created. It is never logged, audited or listed again. |
| Token never in a path | The link is `https://<host>/s#<token>` (share) or `/r#<token>` (request). The part after `#` is a URL fragment, which a browser never sends to any server. The page reads it and posts it in a JSON body to `POST /public/password-links/lookup`, `/reveal` or `/submit`. There is no route with the token in the path or query, so no access log, proxy log or error report can record it. As defence in depth, one shared redactor rewrites anything after `/public/password-links/` in the access log, the error log, the problem response `instance`, rate-limit audit rows and IP-block audit rows, and the free-text members of an error response (`detail`, `title`, and any string extension such as Nest's "Cannot GET <path>" for an unmatched route) are run through the same redactor; request bodies of these routes are never logged. |
| Expiry | A share link lasts at most 30 days (default 24 hours). A request link lasts at most 30 days (default 72 hours). |
| Limited views | A share link allows 1 to 10 views (default 1). A view is consumed atomically by the `POST` to `/reveal`. Looking a link up never uses one, so a link scanner or a prefetch cannot burn a view. The availability checks, the view and the decryption are one transaction, so a failed decrypt gives the view back. |
| Single use | A request link accepts one submission. The availability checks, consuming the link and storing the submission happen in one database transaction, so a failed save never spends the link and a link revoked a moment ago cannot still land one. |
| Review queue | A submission is stored as `PENDING`, each value encrypted with the vault key under context bound to the company, the submission and the field. Staff can **reveal** the values (audited), **accept** them or **reject** them. Accepting applies them through the normal edit path **as the accepting user**, so permissions, history and `updatedBy` are the usual ones. The accept is one database transaction: the claim, the write to the credential and the wipe commit together or not at all, so a failed accept leaves the submission `PENDING` with its values and a decided submission never keeps values. Rejecting, accepting or superseding wipes the stored values and the submitter IP address. A newer accepted submission marks older pending ones `SUPERSEDED`. If the credential was edited after the submission, staff are warned before accepting. |
| Revocable | Staff can revoke a link at any time. |
| Dies with its source | A link stops working when its password is archived, when the switch is turned off, or when its creator is deactivated. |
| Audited | Creating, viewing, submitting and revoking, and staff revealing, accepting and rejecting a submission, are all audit rows, and the anonymous ones record the IP address (see [Audit Log](/security/audit-log/)). |
| Headers | The pages `/s` and `/r` **and** the public link API responses (`/api/v1/public/password-links/*`, which pass through the web tier) send `Referrer-Policy: no-referrer` and `Cache-Control: no-store`. |
| Rate limited | Public endpoints are throttled per IP. |
| One answer for every failure | Unknown, expired, used, revoked and disabled links, and links to archived passwords, all return the same `404 LinkUnavailable`, so a caller learns nothing. |
| No caching or indexing | Pages and API responses send `Cache-Control: no-store`, `X-Robots-Tag: noindex` and `Referrer-Policy: no-referrer`. |
| No echo | A submission returns `{ "ok": true }` and nothing else. |
| API keys excluded | Creating, listing and revoking links, and the whole review queue, are interactive only. An API key or AI connection can never mint a link or read a submission. Listing submissions needs `password.write`, matching who can create request links. |
| Least visibility | The staff link list shows share links only to people who hold `password.reveal` and request links only to people who hold `password.write`. |
| Housekeeping | Creating a link, turning the switch on or off, and staff opening the submissions list all run a best-effort clean-up: links that expired over 30 days ago and submissions nobody reviewed in 30 days are deleted, and a sweep nulls the stored values and the submitter IP on any submission that is no longer `PENDING`. |

## What it does not protect against

- Anyone who obtains the URL before it expires or is used can use it. Send it over a channel you trust, keep the expiry short, and use a single view.
- A customer who forwards a share link can pass on the password; the first view uses it up.
- Anyone with a request link can submit text. Nothing reaches the credential until staff accept it, so check what you accept.
- The link creator is responsible for the choice of recipient. The audit trail shows who created each link and from which IP it was used.
- A share link reveals the password as it is at the moment of the view, not at creation. If the password is rotated, the link shows the new value.

## CSRF note

The public endpoints skip the CSRF check (`@SkipCsrf()`). A visitor has no session cookie, so there is no cookie authority for a forged request to ride on; the bearer token in the request body is the only credential. Throttling and the atomic consume limit abuse.
