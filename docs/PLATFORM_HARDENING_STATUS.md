# Imperium Finance Global — platform hardening status

Last reviewed: 21 December 2026

## Scope and current state

This document records checks completed against the repository and connected Supabase project. It is not a certification of a regulated financial institution, payment system, or production banking platform.

### Website changes committed on this branch

- Confirmed the public contact link uses `imperiumfinanceglob@outlook.com`; the old placeholder is absent.
- Deferred dashboard loading out of the Supabase auth-state callback so it does not await database requests while the auth event lock is held.
- Removed the duplicate initial `getSession()` bootstrap; the Supabase `INITIAL_SESSION` event is the single session bootstrap path.
- Made client and administrator transaction amounts use the currency of the related account rather than always formatting as GBP.
- Changed absent account balances to display an em dash rather than suggesting an account exists with a zero balance.
- Kept the dashboard visible if sign-out fails and displayed an error instead of presenting a false signed-out state.
- Updated the administrator transaction RPC call to send a positive amount; the database determines the debit/credit sign from the transaction type.

## Supabase verification and changes

The connected project was inspected directly. The project is active and healthy. The five public application tables have RLS enabled. The current database has no client/account/transaction rows.

Changes applied and verified:

- Revoked anonymous execution on exposed privileged functions.
- Disabled authenticated execution on the duplicate and unsafe legacy `admin_create_transaction` overloads. Kept the single overload used by the website.
- Hardened the active administrator transaction function: it requires an authenticated administrator, validates account/type/amount/description/status, locks the account row, prevents negative debits, writes an audit record, and changes the balance only for `completed` transactions. Pending, failed, and reversed records do not alter the account balance.
- Revoked authenticated execution on legacy administrator credit, debit, client-list, and set-balance RPCs that the current website does not call.
- Kept the `is_admin()` helper available to authenticated requests because the administrator RLS policy and protected administrator function depend on it.
- Rewrote five RLS policies to evaluate `auth.uid()` as a scalar subquery, removing the five corresponding RLS initialization-plan performance warnings.
- Added indexes for six foreign-key columns: `accounts.profile_id`, `audit_logs.actor_id`, `audit_logs.target_account_id`, `audit_logs.target_profile_id`, `audit_logs.transaction_id`, and `transactions.account_id`.
- Verified that the Auth user-created trigger is attached to `auth.users`, and the public-schema RLS event trigger is enabled.

After these changes, the Supabase advisor no longer reports the earlier anonymous SECURITY DEFINER warnings or RLS initialization-plan warnings. Remaining warnings are the intentionally exposed, administrator-guarded transaction RPC, the boolean `is_admin()` helper, and disabled leaked-password protection.

The database changes have been applied through Supabase migrations. No account balances or transaction records were changed; the application tables were empty during inspection. The transaction RPC has not been exercised against a real account, because there are no account rows and no real-money workflow should be tested against live customer funds.

## Remaining security and production blockers

1. Enable Supabase Auth leaked-password protection in the project’s Authentication password/security settings. This is an Auth dashboard configuration item; it was not changed by the database migrations.
2. Review whether the website’s administrator transaction RPC should remain exposed in the public API schema. It performs an internal `auth.uid()` and `is_admin()` check, but Supabase’s advisor still flags SECURITY DEFINER functions callable by authenticated users.
3. Add automated tests for administrator and customer access, transaction statuses, debit limits, concurrency, replay/idempotency, and failure recovery. The active RPC has not yet been integration-tested with a test account.
4. Implement server-side deposit, withdrawal, and transfer workflows only after selecting and integrating licensed payment providers, with settlement, reconciliation, chargeback, limits, and failure handling.
5. Complete identity verification/KYC, AML and sanctions screening, fraud controls, complaints handling, privacy/data-retention controls, and jurisdiction-specific legal/compliance review before accepting customers or funds.
6. Verify production hosting, HTTPS, domain/DNS, secrets management, backups, monitoring, alerting, incident response, and deployment rollback.

## Edge Function

The project exposes an active `quick-action` function with JWT verification disabled. Its retrieved source is a greeting/demo endpoint, not a financial transaction service. It must not be used to authorize or process deposits, withdrawals, transfers, or account changes. Before production use, either remove/disable this demo endpoint or replace it with a narrowly scoped, authenticated implementation and verify its authorization model.

## Scope of this branch

The repository is a single-page HTML/CSS/JavaScript website with a Supabase client portal and a basic administrator interface. The changes above improve client-side behavior and database security, but do not turn the site into a complete core-banking platform. Do not describe deposits, withdrawals, transfers, cards, investments, or other services as operational until their backend, provider, legal, and operational controls have been implemented and independently verified.

## Deployment

Website changes are on the working branch `platform/hardening-and-dashboard` and have not been deployed to the live site or merged into `main`. Supabase database migrations have been applied to the connected project.