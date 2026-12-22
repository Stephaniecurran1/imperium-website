# Imperium Finance Global — platform hardening status

Last reviewed: 22 December 2026

## Scope and current state

This document records checks completed against the repository and connected Supabase project. It is not a certification of a regulated financial institution, payment system, or production banking platform.

### Website changes committed on this branch

- Confirmed the public contact link uses `imperiumfinanceglob@outlook.com`; the old placeholder is absent.
- Added a client password-recovery request screen and password-update screen using Supabase Auth; recovery requests use a generic response to avoid confirming whether an email has an account.
- Pinned the browser-loaded Supabase JavaScript client to exact version `2.102.0` rather than the moving major-version CDN tag.
- Added static smoke tests for password recovery and the pinned client version.
- Deferred dashboard loading out of the Supabase auth-state callback so it does not await database requests while the auth event lock is held.
- Removed the duplicate initial `getSession()` bootstrap; the `INITIAL_SESSION` event is the single session bootstrap path.
- Made client and administrator transaction amounts use the currency of the related account rather than always formatting as GBP.
- Changed absent account balances to display an em dash rather than suggesting an account exists with a zero balance.
- Kept the dashboard visible if sign-out fails and displayed an error instead of presenting a false signed-out state.
- Updated administrator transaction requests to include a persistent idempotency key for safe retries.
- Displayed transaction signs from transaction type while keeping stored amounts positive, matching the database constraint.

## Supabase verification and changes

The connected project `cicaewedvqhzyiuhvpsg` is currently `ACTIVE_HEALTHY` on PostgreSQL 17. The five public application tables have RLS enabled. The latest read-only count found 3 account rows and 1 profile row, with 0 transaction rows and 0 audit rows. These existing account records were not inspected for personal details or used as test fixtures because their test/live status is unknown. A further applied migration adds administrator-only SELECT access to `accounts` and `transactions`, using the existing `is_admin()` check, so the administrator dashboard can list all accounts and related transactions while ordinary customers remain restricted to their own rows.

The database reports these applied migrations:

- `20261222071015_harden_admin_transaction_rpc_overloads`
- `20261222071044_tighten_unused_admin_rpcs_and_optimize_rls`
- `20261222071444_add_admin_read_access_to_accounts_and_transactions`
- `20261222071524_consolidate_customer_and_admin_read_policies`
- `20261222072341_add_admin_transaction_idempotency_and_positive_amounts`
- `20261222072758_move_security_definer_helpers_to_private_schema`

Changes applied and verified:

- Revoked anonymous execution on exposed privileged functions.
- Disabled authenticated execution on the duplicate and unsafe legacy `admin_create_transaction` overloads. Kept the single overload used by the website.
- Hardened the active administrator transaction function: it requires an authenticated administrator, validates account/type/amount/description/status, locks the account row, prevents negative debits, writes an audit record, and changes the balance only for `completed` transactions. Pending, failed, and reversed records do not alter the account balance.
- The active RPC defaults `p_status` to `completed` and requires a UUID idempotency key from the website.
- Added a unique partial index on transaction idempotency keys and an advisory transaction lock so concurrent retries using the same key are serialised.
- The browser persists the pending key and request details in tab-scoped session storage across page reloads. If the form differs from a pending request, the original details are restored before retrying.
- A repeated request with the same key and identical details returns the original transaction result; reusing a key with different details is rejected.
- Added `balance_before` to transaction records so an idempotent replay returns the original balance values.
- Stored transaction amounts remain positive to satisfy the existing database CHECK constraint; debit/credit direction is represented by `transaction_type`. The website now renders signs from that type.
- Revoked authenticated execution on legacy administrator credit, debit, client-list, and set-balance RPCs that the current website does not call.
- Moved the SECURITY DEFINER implementation of `is_admin()` and the administrator transaction implementation into the unexposed `private` schema. The public API functions are SECURITY INVOKER wrappers; RLS policies call the private helper directly.
- Restricted private helper and transaction-function execution to authenticated users, revoked anonymous/PUBLIC execution, and kept the internal transaction function's administrator check.
- Rewrote five RLS policies to evaluate `auth.uid()` as a scalar subquery, removing the five corresponding RLS initialization-plan performance warnings.
- Added administrator SELECT access to all accounts and transactions while preserving customer-only visibility. Consolidated each table's customer/admin conditions into one authenticated SELECT policy to avoid duplicate permissive-policy performance warnings. Verified the final policy definitions in `pg_policies`.
- Added indexes for six foreign-key columns: `accounts.profile_id`, `audit_logs.actor_id`, `audit_logs.target_account_id`, `audit_logs.target_profile_id`, `audit_logs.transaction_id`, and `transactions.account_id`.
- Verified the Auth user-created trigger is attached to `auth.users`, and the public-schema RLS event trigger is enabled.
- Verified that anonymous execution is revoked for the privileged functions inspected. Authenticated execution remains enabled only for the active admin transaction RPC and `is_admin()` among the inspected admin functions.

After moving the privileged implementations into the `private` schema and replacing the public functions with SECURITY INVOKER wrappers, the latest Supabase security advisor no longer reports either SECURITY DEFINER exposure. The only remaining security advisor warning is leaked-password protection, which is unavailable on the current plan. The private schema must remain excluded from the project's exposed Data API schemas; verify this in the Dashboard before production.

The database changes have been applied through Supabase migrations. The new idempotency columns and index, six-argument RPC signature, and authenticated execute grant were verified after migration. No account balances or transaction records were changed during this review. Although account rows exist, they have not been verified as safe test fixtures, so the transaction RPC has not been integration-tested against them. The active RPC must not be exercised against live customer funds.

## Repository reproducibility and automated tests

The working branch contains the single-page website, repository documentation, restored Supabase migration files, a dependency-free Node.js test harness, and a GitHub Actions workflow. The applied transaction idempotency migration is also committed under `supabase/migrations/` so the database change is reviewable and reproducible.

The automated suite checks inline JavaScript parsing, approved support email, absence of browser service-role secrets, protected admin RPC payload shape, transaction idempotency key usage, positive amount storage, transaction sign rendering, admin data-query paths, and auth callback behavior. These remain static smoke tests; they do not replace authenticated integration tests for admin/customer access, transaction status behavior, debit limits, concurrency, replay behavior, and failure recovery.

## Remaining security and production blockers

1. Configure the deployed website origin as an allowed Supabase Auth redirect URL and verify the password-reset email template/SMTP delivery. The new recovery flow is implemented in code but cannot be confirmed end-to-end until the redirect allowlist and email delivery are configured and tested.
2. Enable Supabase Auth leaked-password protection in the project's Authentication → Sign In / Providers → Email settings by turning on “Prevent use of leaked passwords”. This is an Auth dashboard configuration item; it has not been changed by the database migrations. Supabase documents that the feature is available on Pro plan and above. See https://supabase.com/docs/guides/auth/password-security#password-strength-and-leaked-password-protection.
3. Verify that the `private` schema remains excluded from the exposed Data API schemas in the Supabase Dashboard.
4. Review the restored migration files and verify that a clean staging project can apply them in order without drift or destructive side effects.
5. Add authenticated integration tests for administrator and customer access, transaction statuses, debit limits, concurrency, replay/idempotency, and failure recovery. The new CI checks are static smoke tests only; the active RPC has not yet been integration-tested with a confirmed test account.
6. Implement server-side deposit, withdrawal, and transfer workflows only after selecting and integrating licensed payment providers, with settlement, reconciliation, chargeback, limits, and failure handling.
7. Complete identity verification/KYC, AML and sanctions screening, fraud controls, complaints handling, privacy/data-retention controls, and jurisdiction-specific legal/compliance review before accepting customers or funds.
8. Verify production hosting, HTTPS, domain/DNS, secrets management, backups, monitoring, alerting, incident response, and deployment rollback.

## Edge Function

The project exposes an active `quick-action` function with JWT verification disabled. Its retrieved source is a greeting/demo endpoint, not a financial transaction service. It must not be used to authorize or process deposits, withdrawals, transfers, or account changes. Before production use, either remove/disable this demo endpoint or replace it with a narrowly scoped, authenticated implementation and verify its authorization model. No change was made to this live Edge Function during this review.

## Scope of this branch

The changes above improve client-side behavior and database security, but do not turn the site into a complete core-banking platform. Do not describe deposits, withdrawals, transfers, cards, investments, or other services as operational until their backend, provider, legal, and operational controls have been implemented and independently verified.

## Deployment

Website changes are on the working branch `platform/hardening-and-dashboard` and have not been deployed to the live site or merged into `main`. Supabase database migrations have been applied to the connected project.
