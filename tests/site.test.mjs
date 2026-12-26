import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const html = readFileSync(new URL("../index.html", import.meta.url), "utf8");
const inlineScripts = [...html.matchAll(/<script(?:\s[^>]*)?>([\s\S]*?)<\/script>/gi)]
  .map((match) => match[1])
  .filter((script) => script.trim().length > 0);

test("the page contains inline JavaScript and every inline script parses", () => {
  assert.ok(inlineScripts.length > 0, "expected at least one inline script");
  for (const [index, script] of inlineScripts.entries()) {
    assert.doesNotThrow(() => new Function(script), `inline script ${index + 1} should parse`);
  }
});

test("the public support email is the approved Imperium address", () => {
  assert.match(html, /imperiumfinanceglob@outlook\.com/i);
  assert.doesNotMatch(html, /contact@imperium\.example/i);
});

test("the browser does not contain a Supabase service-role secret", () => {
  assert.doesNotMatch(html, /service_role|sb_secret_[A-Za-z0-9_]+/i);
});

test("Supabase client is loaded from an exact pinned version", () => {
  assert.match(html, /@supabase\/supabase-js@2\.102\.0/);
  assert.doesNotMatch(html, /@supabase\/supabase-js@2(?:["']|<)/);
});

test("client password recovery supports request, recovery session, and password update", () => {
  assert.match(html, /id="recoveryForm"/);
  assert.match(html, /id="newPasswordForm"/);
  assert.match(html, /resetPasswordForEmail\(email,\s*\{/);
  assert.match(html, /redirectTo:window\.location\.origin \+ window\.location\.pathname/);
  assert.match(html, /event === "PASSWORD_RECOVERY" && session/);
  assert.match(html, /supabaseClient\.auth\.updateUser\(\{\s*password:password\s*\}\)/);
  assert.match(html, /passwords do not match/i);
  assert.match(html, /Keep the response generic to avoid revealing whether an account exists/);
});

test("administrator transaction requests use the protected RPC and positive amount", () => {
  assert.match(html, /\.rpc\(\s*"admin_create_transaction_with_effective_date"/);
  assert.match(html, /p_amount\s*:\s*Math\.abs\(amount\)/);
  assert.match(html, /p_transaction_type\s*:\s*type/);
  assert.match(html, /p_idempotency_key\s*:\s*pendingAdminTransaction\.key/);
  assert.match(html, /window\.crypto\.randomUUID\(\)/);
  assert.match(html, /window\.sessionStorage\.setItem\(/);
  assert.match(html, /window\.sessionStorage\.getItem\(/);
  assert.match(html, /window\.sessionStorage\.removeItem\(/);
  assert.match(html, /if\(error && error\.code\)/);
});

test("transaction amounts are displayed using transaction type, not signed storage", () => {
  assert.match(html, /Math\.abs\(Number\(transaction\.amount\)\)/);
  assert.match(html, /String\(transaction\.transaction_type \|\| ""\)\.toLowerCase\(\) !== "debit"/);
});

test("the database migration enforces replay protection and positive stored amounts", () => {
  const migration = readFileSync(
    new URL("../supabase/migrations/20261222072341_add_admin_transaction_idempotency_and_positive_amounts.sql", import.meta.url),
    "utf8"
  );
  assert.match(migration, /create unique index if not exists transactions_idempotency_key_uidx/i);
  assert.match(migration, /pg_advisory_xact_lock\(hashtextextended\(p_idempotency_key::text, 0\)\)/i);
  assert.match(migration, /balance_before, balance_after, status, idempotency_key/i);
  assert.match(migration, /v_description, p_amount, coalesce\(v_account\.balance, 0\), v_new_balance/i);
  assert.match(migration, /Idempotency key was already used with different transaction details/i);
});

test("public privileged RPC wrappers use invoker security and private implementations", () => {
  const migration = readFileSync(
    new URL("../supabase/migrations/20261222072758_move_security_definer_helpers_to_private_schema.sql", import.meta.url),
    "utf8"
  );
  assert.match(migration, /create schema if not exists private/i);
  assert.match(migration, /create or replace function private\.admin_create_transaction/i);
  assert.match(migration, /create or replace function public\.admin_create_transaction[\s\S]*?security invoker/i);
  assert.match(migration, /create or replace function private\.is_admin[\s\S]*?security definer/i);
  assert.match(migration, /create or replace function public\.is_admin[\s\S]*?security invoker/i);
});

test("administrator authorization uses the protected is_admin RPC, not the unexposed admin_users table", () => {
  assert.match(html, /supabaseClient\.rpc\("is_admin"\)/);
  assert.match(html, /if\(\s*data\s*===\s*true\s*\)/);
  assert.doesNotMatch(html, /\.from\("admin_users"\)/);
});

test("administrator dashboard reads are present for accounts and transactions", () => {
  assert.match(html, /async function loadAdminData\s*\(/);
  assert.match(html, /async function loadAdminTransactions\s*\(/);
  assert.match(html, /\.from\("accounts"\)/);
  assert.match(html, /\.from\("transactions"\)/);
});

test("auth-state callback does not await database work under the auth lock", () => {
  const callbackStart = html.indexOf("supabaseClient.auth.onAuthStateChange(");
  assert.notEqual(callbackStart, -1, "auth-state listener should exist");
  const callbackEnd = html.indexOf("\n);", callbackStart);
  assert.notEqual(callbackEnd, -1, "auth-state listener should close");
  const callback = html.slice(callbackStart, callbackEnd);
  assert.doesNotMatch(callback.replace(/\/\/.*$/gm, ""), /\bawait\b/);
  assert.match(callback, /setTimeout\(\(\) => \{ loadDashboard\(\); \}, 0\)/);
});

test("client portal includes profile, email verification and password update controls", () => {
  assert.match(html, /id="profileEmail"/);
  assert.match(html, /id="profileVerification"/);
  assert.match(html, /id="portalNewPassword"/);
  assert.match(html, /supabaseClient\.auth\.updateUser\(\{password\}\)/);
});

test("client transaction activity supports search, filtering and CSV export", () => {
  assert.match(html, /id="transactionSearch"/);
  assert.match(html, /id="transactionTypeFilter"/);
  assert.match(html, /function filterClientTransactions\(/);
  assert.match(html, /function exportClientTransactions\(/);
  assert.match(html, /\.limit\(100\)/);
});

test("customer-facing support, complaints, privacy and terms are available", () => {
  for (const id of ["help-centre", "complaints", "customer-security", "customer-rights", "faq", "privacy", "terms"]) {
    assert.match(html, new RegExp('id="' + id + '"'));
  }
});


test("administrator account overview supports account search and status filtering", () => {
  assert.match(html, /id="adminAccountSearch"/);
  assert.match(html, /id="adminAccountStatusFilter"/);
  assert.match(html, /function filterAdminAccounts\(\)/);
  assert.match(html, /adminAccountRecords\.filter\(account/);
  assert.match(html, /account\.status===status/);
});

test("administrator client search includes customer and linked account numbers", () => {
  assert.match(html, /profile\.customer_account_number,\.\.\.linkedAccountNumbers/);
  assert.match(html, /account\.account_number/);
  assert.match(html, /profile\.customer_account_number\|\|"No customer number"/);
});

test("administrator client management is present and uses the protected Profile table", () => {
  assert.match(html, /id="adminClientManagement"/);
  assert.match(html, /id="adminClientSearch"/);
  assert.match(html, /async function loadAdminClients\s*\(/);
  assert.match(html, /\.from\("Profile"\)/);
  assert.match(html, /function filterAdminClients\s*\(/);
  assert.match(html, /function showAdminClientDetail\s*\(/);
  assert.match(html, /adminAccountRecords\.filter\(account => account\.profile_id === profileId\)/);
  assert.doesNotMatch(html, /Read-only view/);
  assert.match(html, /Account actions/);
  assert.doesNotMatch(html, /\.from\("admin_users"\)|\.from\("audit_logs"\)/);
});

 
test("administrator can record successful or unsuccessful transaction outcomes", () => {
  assert.match(html, /id="adminTransactionOutcome"/);
  assert.match(html, /option value="completed">Successful/);
  assert.match(html, /option value="failed">Not successful/);
  assert.match(html, /p_status:outcome/);
  assert.match(html, /does not change the account balance/i);
});

test("administrator can show a chosen sender and description in customer transaction history", () => {
  assert.match(html, /id="adminTransactionSource"/);
  assert.ok(html.includes('description + " — From " + source'));
  assert.match(html, /p_description:displayDescription/);
  assert.match(html, /transaction\.description\|\|\"Account transaction\"/);
  assert.match(html, /administrator identity is kept only in the private audit record/i);
});

test("administrator can set an effective date while preserving the actual entry timestamp", () => {
  assert.match(html, /id="adminEffectiveDate" type="date"/);
  assert.match(html, /admin_create_transaction_with_effective_date/);
  assert.match(html, /p_effective_date:effectiveDate/);
  assert.ok(html.includes("transaction.effective_date || transaction.created_at"));
  assert.ok(html.includes("effectiveDate > getLocalDateInputValue()"));
  const migration = readFileSync(
    new URL("../supabase/migrations/20261222173000_add_backdated_transaction_effective_dates.sql", import.meta.url),
    "utf8"
  );
  assert.match(migration, /add column if not exists effective_date date/i);
  assert.match(migration, /p_effective_date date/i);
  assert.match(migration, /entry_timestamp/i);
  assert.ok(migration.includes("revoke all on function public.admin_create_transaction_with_effective_date"));
});


test("customer account applications use authenticated submission and admin review RPCs", () => {
  assert.match(html, /id="accountApplicationForm"/);
  assert.match(html, /submit_account_application/);
  assert.match(html, /admin_review_account_application/);
  assert.match(html, /pending activation/i);
  assert.match(html, /id="adminAccountApplications"/);
  assert.doesNotMatch(html, /service_role|sb_secret_[A-Za-z0-9_]+/i);
});

test("account application migration restricts writes and records administrator decisions", () => {
  const migration = readFileSync(
    new URL("../supabase/migrations/20261222190000_add_customer_account_applications.sql", import.meta.url),
    "utf8"
  );
  assert.match(migration, /enable row level security/i);
  assert.match(migration, /applicant_id = \(select auth\.uid\(\)\)/i);
  assert.match(migration, /private\.is_admin\(\)/i);
  assert.match(migration, /security definer/i);
  assert.match(migration, /administrator authorization required/i);
  assert.match(migration, /pending_activation/i);
  assert.match(migration, /account_application_approved/i);
  assert.match(migration, /account_application_rejected/i);
  assert.match(migration, /revoke all on public\.account_applications from public, anon, authenticated/i);
});


test("account verification review is admin-recorded, customer-readable and does not activate accounts", () => {
  assert.match(html, /account_verification_reviews/);
  assert.match(html, /admin_update_account_verification/);
  assert.match(html, /identity_confirmed/);
  assert.match(html, /address_confirmed/);
  assert.match(html, /contact_confirmed/);
  assert.match(html, /application_details_confirmed/);
  assert.match(html, /account remains pending activation/i);
  assert.match(html, /Do not upload or store identity documents here/i);
  assert.doesNotMatch(html, /service_role|sb_secret_[A-Za-z0-9_]+/i);
});

test("verification review migration protects records and requires every check before completion", () => {
  const migration = readFileSync(
    new URL("../supabase/migrations/20261222200000_add_account_verification_reviews.sql", import.meta.url),
    "utf8"
  );
  assert.match(migration, /enable row level security/i);
  assert.match(migration, /applicant_id = \(select auth\.uid\(\)\)/i);
  assert.match(migration, /private\.is_admin\(\)/i);
  assert.match(migration, /administrator authorization required/i);
  assert.match(migration, /all verification checks must be complete/i);
  assert.match(migration, /account_verification_review_updated/i);
  assert.match(migration, /revoke all on public\.account_verification_reviews from public, anon, authenticated/i);
  assert.match(migration, /pending_activation/i);
});


test("account and transaction tables allow authenticated reads only and revoke browser writes", () => {
  const migration = readFileSync(
    new URL("../supabase/migrations/20261222210000_harden_ledger_table_grants.sql", import.meta.url),
    "utf8"
  );
  assert.match(migration, /alter table public\.accounts enable row level security/i);
  assert.match(migration, /alter table public\.transactions enable row level security/i);
  assert.match(migration, /revoke all on table public\.accounts, public\.transactions from public, anon, authenticated/i);
  assert.match(migration, /grant select on table public\.accounts, public\.transactions to authenticated/i);
});


test("profile table grants restrict access to authenticated reads and updates", () => {
  const migration = readFileSync(
    new URL("../supabase/migrations/20261222211000_harden_profile_table_grants.sql", import.meta.url),
    "utf8"
  );
  assert.match(migration, /alter table public\."Profile" enable row level security/i);
  assert.match(migration, /revoke all on table public\."Profile" from public, anon, authenticated/i);
  assert.match(migration, /grant select, update on table public\."Profile" to authenticated/i);
});


test("customer balances exclude accounts pending activation", () => {
  const html = readFileSync(new URL("../index.html", import.meta.url), "utf8");
  assert.match(html, /const availableAccounts = allAccounts\.filter\(account => account\.status === "active"\)/);
  assert.match(html, /Your account application has been approved, but account setup is still pending/);
  assert.match(html, /id="accountAccessNotice"/);
});

test("public information pages explain fees, eligibility, current availability and accessibility", () => {
  for (const id of ["fees-and-charges", "eligibility", "service-availability", "accessibility"]) {
    assert.match(html, new RegExp('id="' + id + '"'));
    assert.match(html, new RegExp('href="#' + id + '"'));
  }
  assert.match(html, /does not currently execute live deposits, withdrawals or transfers/i);
  assert.match(html, /does not open a bank account, create a deposit relationship or guarantee acceptance/i);
  assert.match(html, /appropriately authorised provider/i);
});

test("customer payment service pages are provider-ready but do not imply live payment processing", () => {
  for (const phrase of ["Add money", "Withdraw money", "Make a transfer", "How payments will work", "Request funding", "Request withdrawal", "Request transfer"]) {
    assert.ok(html.includes(phrase), `expected payment service content: ${phrase}`);
  }
  assert.match(html, /Request review available/);
  assert.match(html, /Funding not yet available|Request funding/);
  assert.match(html, /not currently connected to a payment provider/i);
  assert.match(html, /provider's actual status/i);
});


test("customer payment requests are recorded separately from ledger transactions", () => {
  assert.match(html, /submit_payment_request/);
  assert.match(html, /payment_requests/);
  assert.match(html, /loadCustomerPaymentRequests/);
  assert.match(html, /no money has been moved/i);
  assert.match(html, /account balance has not changed/i);
  assert.match(html, /does not create a ledger entry/i);
});

test("administrator can approve, decline or keep customer payment requests pending", () => {
  assert.match(html, /loadAdminPaymentRequests/);
  assert.match(html, /reviewPaymentRequest/);
  assert.match(html, /approved/);
  assert.match(html, /declined/);
  assert.match(html, /pending/);
  assert.match(html, /admin_review_payment_request/);
});

test("payment request migration protects customer ownership and audits admin decisions without ledger posting", () => {
  const migration = readFileSync(
    new URL("../supabase/migrations/20261222220000_add_admin_managed_payment_requests.sql", import.meta.url),
    "utf8"
  );
  assert.match(migration, /enable row level security/i);
  assert.match(migration, /customer_id = \(select auth\.uid\(\)\) or \(select private\.is_admin\(\)\)/i);
  assert.match(migration, /revoke all on public\.payment_requests from public, anon, authenticated/i);
  assert.match(migration, /grant select on public\.payment_requests to authenticated/i);
  assert.match(migration, /private\.admin_review_payment_request/i);
  assert.match(migration, /payment_request_reviewed/i);
  assert.match(migration, /no funds moved and no ledger balance changed/i);
  assert.doesNotMatch(migration, /insert into public\.transactions|update public\.accounts/i);
});


test("administrator sign-in opens and focuses the administration workspace", () => {
  assert.match(html, /if\(isAdmin\)\s*\{[\s\S]*?adminSection\.classList\.add\("show"\)[\s\S]*?await loadAdminData\(\)[\s\S]*?adminSection\.scrollIntoView/);
  assert.match(html, /async function showAdminSection\(\)[\s\S]*?adminSection\.classList\.add\("show"\)/);
  assert.doesNotMatch(html, /adminSection\.classList\.toggle\("show"\)/);
});


test("administrator gets a separate workspace with an explicit return to the client portal", () => {
  assert.match(html, /id="clientPortalButton"/);
  assert.match(html, /async function showCustomerPortal\(/);
  assert.match(html, /dashboard\.classList\.add\("admin-mode"\)/);
  assert.match(html, /\.dashboard\.admin-mode \.dashboard-content > :not\(#adminSection\)/);
  assert.match(html, /dashboardTitle/);
});

test("account references and balances are clearly disclosed as internal records without a connected provider", () => {
  assert.match(html, /Imperium reference:/);
  assert.match(html, /not confirmation of externally held or safeguarded funds/i);
  assert.match(html, /Internal record · provider not connected/);
});


test("client portal overview summarises record counts and links to key customer tasks", () => {
  for (const id of ["portal-account-overview","portalAccountCount","portalTransactionCount","portalPaymentRequestCount"]) {
    assert.ok(html.includes('id="' + id + '"'), "missing " + id);
  }
  assert.match(html, /These figures count internal platform records only/i);
  assert.match(html, /transactionCount\.textContent=String\(clientTransactionRecords\.length\)/);
  assert.match(html, /requestCount\.textContent=String\(\(data\|\|\[\]\)\.length\)/);
  assert.match(html, /href="#portal-account-overview"/);
});

test("administrator overview displays live counts from loaded account and review records", () => {
  assert.match(html, /id="adminMetricAccounts"/);
  assert.match(html, /id="adminMetricApplications"/);
  assert.match(html, /id="adminMetricPayments"/);
  assert.match(html, /filter\(request=>request\.status==="pending"\)/);
  assert.match(html, /filter\(application=>application\.status==="pending"\)/);
  assert.match(html, /customer account records currently loaded/i);
  assert.match(html, /pending requests in the latest review list/i);
});

test("administrator application and payment queues can be searched and filtered by status", () => {
  assert.match(html, /id="adminPaymentSearch"/);
  assert.match(html, /id="adminPaymentStatus"/);
  assert.match(html, /id="adminApplicationSearch"/);
  assert.match(html, /id="adminApplicationStatus"/);
  assert.match(html, /function filterAdminReviewRows/);
  assert.match(html, /data-review-status=/);
  assert.match(html, /data-review-search=/);
  assert.match(html, /matchesStatus&&matchesSearch/);
});


test("administrator review queues report visible record counts and clear no-match states", () => {
  assert.match(html, /id="adminApplicationCount" aria-live="polite"/);
  assert.match(html, /id="adminPaymentCount" aria-live="polite"/);
  assert.match(html, /id="adminApplicationEmpty" hidden/);
  assert.match(html, /id="adminPaymentEmpty" hidden/);
  assert.match(html, /Showing "\+visible\+" of "\+rows\.length/);
  assert.match(html, /empty\.hidden=visible!==0/);
  assert.match(html, /No applications match these filters/);
  assert.match(html, /No payment requests match these filters/);
});

test("administrator can approve applications independently of customer crediting", () => {
  assert.match(html, /You may approve this application before any funds are credited/i);
  assert.match(html, /zero-balance account record pending activation; crediting is a separate action/i);
  assert.match(html, /reviewAccountApplication\(.*approved/);
});



test("administrator client details provide audited account status actions for each linked account", () => {
  assert.match(html, /<th>Account actions<\/th>/);
  assert.match(html, /adminQuickAccountStatus\('\$\{escapeHtml\(account\.id\)\}','active','\$\{escapeHtml\(profileId\)\}'\)/);
  assert.match(html, /adminQuickAccountStatus\('\$\{escapeHtml\(account\.id\)\}','deactivated','\$\{escapeHtml\(profileId\)\}'\)/);
  assert.match(html, /adminQuickAccountStatus\('\$\{escapeHtml\(account\.id\)\}','pending_activation','\$\{escapeHtml\(profileId\)\}'\)/);
  assert.match(html, /async function adminQuickAccountStatus\(accountId,status,returnToProfileId=null\)/);
  assert.match(html, /if\(returnToProfileId\) showAdminClientDetail\(returnToProfileId\)/);
});

test("administrator account creation reads the RPC result before displaying the assigned account number", () => {
  assert.match(html, /const \{data,error\}=await supabaseClient\.rpc\("admin_create_account"/);
  assert.match(html, /const createdAccount=Array\.isArray\(data\)\?data\[0\]:data/);
  assert.match(html, /createdAccount\?\.account_number/);
  assert.doesNotMatch(html, /Imperium reference: "\+\(data\?\.account_number/);
});

test("administrator account controls use protected RPCs and preserve zero-balance pending activation", () => {
  assert.match(html, /id="adminAccountAssetControls"/);
  assert.match(html, /admin_create_account/);
  assert.match(html, /admin_update_account_status/);
  assert.match(html, /pending_activation/);
  assert.match(html, /No external bank account will be opened/i);
  assert.match(html, /Account status updated and audited/i);
});

test("administrator investment asset records are audited, customer-scoped and archived rather than deleted", () => {
  assert.match(html, /id="adminAssetsList"/);
  assert.match(html, /admin_save_account_asset/);
  assert.match(html, /admin_archive_account_asset/);
  assert.match(html, /not live market quotes/i);
  assert.match(html, /not prove ownership, custody or execution/i);
  const migration = readFileSync(
    new URL("../supabase/migrations/20261223010852_admin_account_and_asset_management.sql", import.meta.url),
    "utf8"
  );
  assert.match(migration, /alter table public\.account_assets enable row level security/i);
  assert.match(migration, /a\.profile_id=\(select auth\.uid\(\)\) or \(select private\.is_admin\(\)\)/i);
  assert.match(migration, /revoke all on public\.account_assets from public,anon,authenticated/i);
  assert.match(migration, /private\.admin_save_account_asset[\s\S]*?security definer/i);
  assert.match(migration, /private\.admin_archive_account_asset[\s\S]*?security definer/i);
  assert.match(migration, /admin_asset_archived/i);
  assert.match(migration, /admin_account_status_changed/i);
  assert.doesNotMatch(migration, /delete from public\.account_assets/i);
});


test("approved applications receive unique Imperium references automatically", () => {
  assert.match(html, /Application approved\. Imperium reference/);
  assert.match(html, /createdAccount\?\.account_number/);
  assert.match(html, /Imperium reference/);
  const migration = readFileSync(
    new URL("../supabase/migrations/20261223013500_automatic_account_references_and_quick_status.sql", import.meta.url),
    "utf8"
  );
  assert.match(migration, /create sequence if not exists private\.imperium_account_reference_seq/i);
  assert.match(migration, /create unique index if not exists accounts_account_number_unique_idx/i);
  assert.match(migration, /v_reference:=lpad\(nextval\('private\.imperium_account_reference_seq'\)::text,10,'0'\)/i);
  assert.match(migration, /account_application_approved[\s\S]*?imperium_reference/i);
  assert.match(migration, /where account_number is null/i);
  assert.match(migration, /Internal Imperium reference; not an externally issued bank account number/i);
});

test("administrator account overview provides quick activate, deactivate and pending actions", () => {
  for (const status of ["active", "deactivated", "pending_activation"]) {
    assert.match(html, new RegExp("adminQuickAccountStatus\\('\\$\\{escapeHtml\\(account\\.id\\)\\}','" + status + "'\\)"));
  }
  assert.match(html, /function adminQuickAccountStatus\(/);
  assert.match(html, /admin_update_account_status/);
  assert.match(html, /A reason is required for every account status change/);
  assert.match(html, /deactivated/);
});


test("administrator can backdate customer registration while preserving the real profile creation timestamp", () => {
  assert.match(html, /registration_date/);
  assert.match(html, /adminCustomerRegistrationDate/);
  assert.match(html, /adminUpdateCustomerRegistrationDate/);
  assert.match(html, /admin_update_customer_registration_date/);
  assert.doesNotMatch(html, /<span>System record created<\/span>/);
  assert.match(html, /corrected date replaces the previously displayed date/i);
  const migration = readFileSync(
    new URL("../supabase/migrations/20261223013332_admin_customer_registration_dates.sql", import.meta.url),
    "utf8"
  );
  assert.match(migration, /add column if not exists registration_date date/i);
  assert.match(migration, /set registration_date = "Created_at"::date/i);
  assert.match(migration, /p_registration_date > current_date/i);
  assert.match(migration, /admin_customer_registration_date_changed/i);
  assert.match(migration, /actual_profile_created_at_preserved/i);
  assert.match(migration, /security invoker/i);
  assert.match(migration, /revoke all on function public\.admin_update_customer_registration_date/i);
});


test("each customer receives a distinct Imperium customer account number and actual registration date is clearly labelled", () => {
  assert.match(html, /customer_account_number/);
  assert.match(html, /Customer account number/);
  assert.match(html, /Actual registration date/);
  assert.match(html, /Administrator-corrected/);
  const migration = readFileSync(
    new URL("../supabase/migrations/20261223014500_customer_account_numbers_and_registration_date_label.sql", import.meta.url),
    "utf8"
  );
  assert.match(migration, /imperium_customer_reference_seq/i);
  assert.match(migration, /IFG-/);
  assert.match(migration, /create unique index if not exists profile_customer_account_number_unique/i);
  assert.match(migration, /before insert on public\."Profile"/i);
  assert.match(migration, /registration_date_updated_at/);
  assert.match(migration, /registration_date_updated_by/);
  assert.match(migration, /actual_profile_created_at_preserved/);
});


test("administrator can export the currently filtered account overview as CSV", () => {
  assert.match(html, /onclick="exportAdminAccounts\(\)"/);
  assert.match(html, /function exportAdminAccounts\(\)/);
  assert.match(html, /adminAccountRecords\.filter\(account/);
  assert.match(html, /imperium-account-records-/);
  assert.match(html, /These are internal platform records/);
});
