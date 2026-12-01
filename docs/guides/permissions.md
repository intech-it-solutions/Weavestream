---
label: Permissions & RBAC
icon: shield
order: 800
description: Assign roles and manage user access across global and per-tenant scopes.
---

# Permissions & RBAC

Weavestream uses three orthogonal RBAC axes: a **global role**, a per-user **default tenant access** (`globalAccess`), and **per-tenant memberships**. Platform-admin actions are gated by **capabilities**. All authorization is evaluated from a single resolver.

## RBAC Model

```
User account
├── Global role (SUPER_ADMIN / OPERATOR / CONTRACTOR / CLIENT_USER)
├── Default tenant access (OPERATOR only: FULL / READONLY / NONE)
├── Platform capabilities (OPERATOR only)
└── Per-tenant memberships (FULL / READONLY)
```

## Global Roles

| Role | What they can do |
|---|---|
| `SUPER_ADMIN` | Full access to all tenants and all platform capabilities |
| `OPERATOR` | Staff role; tenant access comes from `globalAccess` + explicit memberships |
| `CONTRACTOR` | Per-tenant only, memberships require `expiresAt`, no capabilities or `globalAccess` |
| `CLIENT_USER` | Tenant end-user; read-only only |

## Membership Roles (`memberships.role`)

| Membership | Read | Write |
|---|---|---|
| `FULL` | ✓ | ✓ |
| `READONLY` | ✓ | ✗ |

An explicit membership overrides default tenant access for that tenant.

### Password Access on a Membership

For operators and contractors, each membership also has **Password access**: **Use global policy** (the default), **Allow**, or **Deny**. This controls credentials without their own internal-access list in that company. It does not grant company access or change the membership's read/write role. A credential with its own list uses that list first; super admins always retain access, and client users follow **Visible to clients**.

Set the override on the company **Members** page or under **Users → (user) → Companies**. Creating or changing an override, changing its expiry, or revoking it requires an interactive session and step-up authentication. Expiry and revocation end the override; adding a revoked membership again defaults to **Use global policy**. Bulk adds also use that default. See [Company Password Access Override](/features/passwords/#company-password-access-override) for the rule order and examples.

## Default Tenant Access (`users.globalAccess`)

Only applies to `OPERATOR` users when they do **not** have an explicit membership for a tenant.

| Value | Effect |
|---|---|
| `FULL` | Read/write on unassigned tenants |
| `READONLY` | Read-only on unassigned tenants |
| `NONE` | No access unless explicitly assigned membership |

## Platform Capabilities (`users.platformCapabilities`)

Capabilities gate platform-admin tasks. `SUPER_ADMIN` has all capabilities implicitly.

| Capability | Grants |
|---|---|
| `COMPANY_MANAGE` | Create, edit, archive, and restore tenants |
| `INTEGRATION_MANAGE` | Configure integrations and trigger manual sync runs |
| `LAYOUT_MANAGE` | Create and edit global asset layouts and fields |
| `TAG_MANAGE` | Rename and delete global tags |
| `USER_MANAGE` | Create and edit users; promotion to/from `SUPER_ADMIN` remains `SUPER_ADMIN`-only |
| `MEMBERSHIP_MANAGE` | Manage tenant memberships across any tenant |
| `AUDIT_READ` | View the global audit log |
| `SETTINGS_MANAGE` | Edit workspace settings, branding, tenant terminology, and email settings |
| `EXPORT_CREATE` | Trigger company vault-archive PDF exports |
| `ALERT_MANAGE` | Create, edit, and archive alert configurations |
| `SECURITY_READ` | View the Security Center: login activity, lockouts, throttle blocks, egress blocks, and cross-user sessions |
| `IP_RULE_MANAGE` | Create, update, and delete global IP allow/deny rules |
| `BACKUP_MANAGE` | Create, edit, run, and download scheduled PostgreSQL backup exports |

### Who Can Manage Which Account

`USER_MANAGE` does not put a user above every account. Unless you are a `SUPER_ADMIN`, the following are refused for a `SUPER_ADMIN`, and for an account that holds a platform capability you do not hold or a higher default tenant access than yours:

- editing, deactivating or reactivating the account
- generating a setup or password reset link, and resetting MFA
- revoking its sessions, API keys and AI connections from the Security Center

Generating a setup or password reset link (creating a user generates one), resetting MFA and changing a `CLIENT_USER` to another role also compare what the account can open. They are refused when:

- the account has a membership in a tenant where your own access is lower. `MEMBERSHIP_MANAGE` lifts this rule
- the account can open passwords that you cannot. `MEMBERSHIP_MANAGE` lifts this for the password access set on a membership, but not for the global password access list
- a password's own access list names the account and not you. Only a `SUPER_ADMIN` is exempt

A setup link is checked again when it is used, against the person who generated it as they are then. If that person was deactivated, lost `USER_MANAGE` or no longer covers the account, the link is invalid; generate a new one.

The user page lists every membership to a `SUPER_ADMIN`, with `MEMBERSHIP_MANAGE`, when your default tenant access is `READONLY` or `FULL`, and on your own page. Otherwise it lists only memberships of tenants you can open, and counts the others.

You can manage an account whose access equals yours, and your own. Capabilities and global access you do not hold cannot be granted either. When an account is given more capabilities or global access, or stops being a `CLIENT_USER`, setup links that someone else issued for it stop working; generate a new one if the user still needs it.

Creating a user together with a tenant membership needs `USER_MANAGE` **and** `MEMBERSHIP_MANAGE`, and a step-up confirmation. Without `MEMBERSHIP_MANAGE`, create the user on its own and ask someone with that capability to add the membership.

The manager preset grants common operational capabilities (`COMPANY_MANAGE`, `INTEGRATION_MANAGE`, `LAYOUT_MANAGE`, `TAG_MANAGE`, `USER_MANAGE`, `MEMBERSHIP_MANAGE`, `AUDIT_READ`, `SECURITY_READ`, `IP_RULE_MANAGE`). Sensitive capabilities such as `SETTINGS_MANAGE`, `EXPORT_CREATE`, `ALERT_MANAGE`, and `BACKUP_MANAGE` should be granted deliberately.

## Assigning Global Roles

Global roles are set when creating a user account from **Admin → Users → New User**. They can be changed later by a `SUPER_ADMIN` from the user's profile page.

!!!warning Changing a global role
Changing a user from `OPERATOR` to `CLIENT_USER` revokes all their operator memberships. The change takes effect on the next API request — active sessions are not immediately invalidated.
!!!

## Granting Tenant Access

1. Navigate to **Admin → Memberships** or the tenant's **Members** page
2. Click **Add Member**
3. Search for the user by name or email
4. Select `FULL` or `READONLY`
5. For Contractors: set an `expiresAt` date

The user gains access immediately.

## Removing Tenant Access

1. Open the membership from **Admin → Memberships** or the tenant's **Members** page
2. Click **Remove**

Access is revoked on the next API request. There is no grace period.

## Contractor Expiry

When a `CONTRACTOR` membership reaches its `expiresAt` timestamp, every subsequent API request from that user returns a `403 Forbidden` response. The user's account remains active — they can still log in — but all tenant access is blocked.

To extend a contractor's access, update the `expiresAt` date on their membership.

## `SUPER_ADMIN` Access

`SUPER_ADMIN` users do not need memberships — they have unrestricted access to all tenants automatically. You cannot grant a `SUPER_ADMIN` a per-tenant membership (it would be redundant).

## Visibility Flags vs RBAC

RBAC controls **who can access which tenant**. Visibility flags (`visibleToClients`) and the company's portal switch control **what content within a tenant** a client user can see; everything starts hidden. Whatever a membership says, a client user is read-only and reaches only the routes listed for the [client portal](/features/client-portal/).

Both layers are enforced server-side.

## Resolution Order

For tenant-scoped checks, the resolver evaluates in this order:

1. `SUPER_ADMIN` => allow.
2. If action requires a capability, require it (or `SUPER_ADMIN`) or deny.
3. Active tenant membership (`FULL` / `READONLY`) overrides default access.
4. Fall back to `users.globalAccess` for `OPERATOR` users.

## Recommended Setup for an MSP

| User type | Global role | Memberships |
|---|---|---|
| Internal IT lead | `SUPER_ADMIN` | — (unrestricted) |
| Internal technician | `OPERATOR` | `FULL` on assigned clients (`globalAccess=NONE`) |
| External auditor | `CONTRACTOR` | `READONLY` on relevant clients, with expiry date |
| Client contact | `CLIENT_USER` | `READONLY` on their tenant |
| Senior operator | `OPERATOR` | `FULL` where needed + selected platform capabilities |
