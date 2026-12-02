# Client portal: opt-in-per-company visibility (design note)

A short note on the one piece that needs discussion before any code: the client-visibility
filter. Written so you can judge the shape and size before we agree an approach. The other three
pieces (the per-company disable switch, the "not found" wording, the hardening fixes) come as their
own small PRs.

## What it adds, in one line

A client user sees nothing of a company until that company's portal is switched on, and then only
the individual records flagged visible to clients. One rule, applied at every read path.

## The rule (the whole of it)

A single module, `apps/api/src/client-visibility/client-visibility.ts` (~100 lines), holds one
definition in three equivalent forms, checked against the same rows in a DB spec:

```ts
// Companies a client may know of.
clientCompanyWhere()  =>  { portalEnabled: true, archivedAt: null }

// Records a client may see (assets, articles, passwords, domains).
clientRecordWhere()   =>  { visibleToClients: true, archivedAt: null, company: clientCompanyWhere() }

// Spread the rule only for a client caller, nothing for staff.
clientOnly(role)      =>  isClientReader(role) ? clientRecordWhere() : {}
```

Plus a loaded-row form (`isShownToClients`) and a raw-SQL form (`clientRecordSql`) for the search
paths. There is a second, similar helper for uploads (~115 lines).

## How it is applied

Roughly 130 one-line call-sites across about 20 read services. Every one is the same pattern:
spread the client rule, last, into a `where` that already carries `companyId`. For example:

```ts
// articles.service.ts — list
Object.assign(where, clientOnly(actor.role));
// articles.service.ts — read by id
where: { id, companyId, ...clientOnly(actor.role) }
// search.service.ts — raw SQL
AND ${clientRecordSql('src')}
```

There is no bespoke logic per entity. It is one rule, repeated, the same way your tenant scoping
already adds the company filter to each query.

## Why call-sites and not a Prisma middleware

Your tenant middleware deliberately **rejects** a query that is missing its company scope rather
than **injecting** scope for it. We kept client-visibility to that same spirit: explicit at the
query, auditable, and no hidden injection of a security filter. A middleware that silently added
the client rule would be harder to review and could not cover the raw-SQL search paths anyway. So
the breadth is a consequence of being explicit, not of the rule being large.

## The one sign-in touch point

The only part that touches sign-in is a single filter on the memberships returned by `/auth/me`, so
a client only resolves companies whose portal is on. That is the one place worth your eyes first.

## Size

- Shared helpers: ~100 lines (`client-visibility.ts`) + ~115 lines (uploads variant).
- Application: ~130 one-line call-sites across ~20 services.
- A migration that adds the `visibleToClients` flags, all defaulting to hidden.

## Suggested PR order

1. Per-company disable switch (the `Company.portalEnabled` flag + the admin control to operate it).
2. "Not found" instead of "forbidden" on direct client hits.
3. The hardening fixes (can be one PR or three).
4. The visibility filter, only once we have agreed the model: brought in as a few small PRs grouped
   by area (articles and folders; passwords; assets, relations and search; domains, IPAM and
   expiries; the assistant tools) rather than one large one.

## Still on our side

The admin control to turn a company's portal on and off is built (branch
`feat/portal-enable-toggle`, pending commit and PR). Until it ships it is a direct database update;
the switch itself already exists and behaves as above.
