---
label: Client Portal
icon: browser
order: 720
description: Read-only per-tenant portal for client users, with server-side field scoping.
---

# Client Portal

Each tenant in Weavestream has a dedicated **Client Portal** — a read-only interface where `CLIENT_USER` accounts can view the data their operator has chosen to share with them.

## URL Structure

The client portal is accessible at:

```
https://your-instance.com/portal/<company-slug>
```

Each tenant has a unique slug. Client users are granted access to specific companies via [Memberships](/features/users/).

## What Client Users Can See

Nothing, until someone shows it to them. A record appears in the portal only when **all** of these hold:

1. The portal is switched on for the company.
2. The client user has a membership in the company.
3. The record's own flag is on.
4. Neither the record nor the company is archived.

| Section | What has to be on |
|---|---|
| Articles | The article's **Visible to clients** |
| Assets | The asset's own flag. Inside a shown asset, each field also needs **Visible to clients** |
| Asset types | Listed only when the client can see at least one asset of that type |
| Linked assets | Named only when the linked asset is shown too |
| Passwords | The password's **Visible to clients** |
| Domains | The domain's **Visible to clients**. Check details stay with staff |
| Files and photos | The record they belong to is shown. A file in an asset field also needs that field to be visible; a file attached to the asset itself needs its own flag |
| Company | Name and logo only. Contact details only where they are switched on for the company |

With the portal off, a client user sees nothing of the company, including its name in lists, and its address shows a neutral page.

!!!warning Switches that do not have a screen yet
The portal switch, the flag on an asset or a file, the contact details switch and the rules below are stored and enforced, but the admin screens to set them come in a later release. Until then the portal shows nothing from any company.
!!!

### New records

Everything starts hidden: hand-made, imported, copied, synced and created by the AI assistant. The one exception is a rule that shows new assets of one type in one company. A rule is applied once, when the asset is created; it never changes existing assets.

A sync never writes the flag of an existing record, and creates articles hidden. Archiving an asset or article by hand (also an article folder with its articles) turns its flag off, so a later sync that brings it back does not show it. A sync that archives a record keeps its flag, and a sync that brings that record back shows it again if the flag was on. Restoring an archived asset, article, password or domain brings it back hidden. Restoring an asset brings back, hidden, only the passwords that were archived together with it, also by an earlier archive by hand that a sync undid (found in the audit log). Restoring a company brings it back with its portal off. Restoring an older version of an article never turns its flag on. Discarding a draft that changed the flag hides the article, even if its last published version was shown. A layout save that does not mention a field's flag leaves it as it was. A layout save is refused (409) when the layout changed since it was opened, and one that does not send the layout `version` it was based on can hide a field but never show one.

### What is closed

Client users reach a fixed list of read routes. Everything else is refused: AI chat, AI apps (MCP), API keys, IPAM, expiries, related items, tags, stars, exports, version history and its restore, alerts, SSO settings, and linking or unlinking a single sign-on account. Search is open and finds only what is shown. They can change their own account and nothing else.

## Server-Side Enforcement

Visibility is decided on the **server**, in the query, with one shared rule for lists, single records, files and search. Hidden fields are removed before the response is sent, and a hidden record answers the same as one that does not exist.

## Client User Access

Client users have one global role, `CLIENT_USER`, and a **read-only** membership in each tenant they can open. There are no separate client administrator or viewer roles: a client user cannot manage other client users, create or edit content, or reach the admin interface. Operators manage client accounts and memberships from the admin interface.

Tags are shared across all tenants, so the tag list is closed to client users. Tag names still appear on the assets a client user can open.

## Authentication

Client users log in through the same login form as operators, at `/login`. After authentication, they are redirected to their portal. Client users cannot access the admin interface — any attempt to navigate to `/admin` routes returns a 403.

Forced TOTP MFA applies to all accounts, including client users.

## Credential Access in the Portal

Passwords marked `visibleToClients` are accessible in the portal. The same access controls apply as in the admin vault:

- Reveal audit trail (every decryption logged)
- Optional reason-to-view prompt
- User whitelist restrictions

## Customising What Clients See

From the admin interface, operators control visibility per record:

- **Articles** — **Visible to clients** on each article
- **Asset fields** — **Visible to clients** per field in the layout builder
- **Passwords** — **Visible to clients** per password record
- **Domains** — **Visible to clients** per domain
