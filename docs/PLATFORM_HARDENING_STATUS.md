# Imperium Finance Global — platform hardening status

Last reviewed: 21 December 2026

## Scope and current state

This document records the checks completed against the repository and the connected Supabase project. It is not a certification of a regulated financial institution, payment system, or production banking platform.

### Website changes committed on this branch

- Confirmed the public contact link uses `imperiumfinanceglob@outlook.com`; the old `contact@imperium.example` placeholder is absent.
- Deferred dashboard loading out of the Supabase auth-state callback. The callback no longer awaits database requests while the auth event lock is held.
- Removed the duplicate initial `getSession()` bootstrap; the Supabase `INITIAL_SESSION` event is the single session bootstrap path.
- Made client and administrator transaction amounts use the currency of the related account rather than always formatting as GBP.
- Changed absent account balances to display an em dash rather than suggesting that an account exists with a zero balance.
- Kept the dashboard visible if sign-out fails, and displayed an error instead of presenting a false signed-out state.

## Supabase verification status

The project metadata reports the Supabase project as active. However, database inspection calls currently fail with PostgreSQL password-authentication errors for both the read-only database user and the migration-listing connection. Consequently, this review could not verify:

- The actual table definitions, constraints, indexes, foreign keys, or migration history.
- Row Level Security enablement and policies for profiles, accounts, transactions, administrators, and audit records.
- Whether the `admin_create_transaction` RPC exists and implements authorization, row locking, atomic balance updates, idempotency, and audit logging.
- Whether account ownership and administrator access are enforced by database policies rather than relying on browser visibility.

No database schema, RLS policy, RPC, or migration was changed.

## Edge Function

The project exposes an active `quick-action` function with JWT verification disabled. Its retrieved source is a greeting/demo endpoint, not a financial transaction service. It must not be used to authorize or process deposits, withdrawals, transfers, or account changes. Before any production use, either remove/disable this demo endpoint or replace it with a narrowly scoped, authenticated implementation and verify its authorization model.

## Production blockers — do not enable real-money activity

1. Restore authorized database inspection access and review the complete schema, migrations, RLS policies, grants, triggers, and RPC source.
2. Implement and test server-side ledger operations. Every posting must be atomic, idempotent, authorized, auditable, currency-aware, and protected against concurrent balance changes. Clients must never write balances directly.
3. Add real deposit/withdrawal/transfer provider integrations only after selecting licensed providers and documenting settlement, reconciliation, chargebacks, limits, and failure handling. No provider credentials or integration details were supplied during this review.
4. Complete identity verification/KYC, AML and sanctions screening, fraud controls, complaints handling, privacy/data-retention controls, and jurisdiction-specific legal/compliance review before accepting customers or funds.
5. Add automated tests for authentication, account isolation, administrator authorization, transaction invariants, concurrency, replay/idempotency, and failure recovery; run staging and security tests before deployment.
6. Verify production hosting, HTTPS, domain/DNS, secrets management, backups, monitoring, alerting, incident response, and deployment rollback.

## Scope of this branch

The current repository is a single-page HTML/CSS/JavaScript website with a Supabase client portal and a basic administrator interface. The code changes above improve several client-side behaviors but do not turn the site into a complete core-banking platform. Do not describe deposits, withdrawals, transfers, cards, investments, or other services as operational until their backend, provider, legal, and operational controls have been implemented and independently verified.

## Deployment

Changes are on the working branch `platform/hardening-and-dashboard`. They have not been deployed to the live site or merged into `main`.
