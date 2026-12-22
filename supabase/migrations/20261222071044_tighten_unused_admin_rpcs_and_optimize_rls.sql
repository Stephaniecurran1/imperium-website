revoke execute on function public.admin_credit_account(uuid, numeric, text)
  from public, anon, authenticated;
revoke execute on function public.admin_debit_account(uuid, numeric, text)
  from public, anon, authenticated;
revoke execute on function public.admin_get_clients()
  from public, anon, authenticated;
revoke execute on function public.admin_set_balance(uuid, numeric, text, timestamptz)
  from public, anon, authenticated;

drop policy "Users can update their own profile" on public."Profile";
create policy "Users can update their own profile"
on public."Profile" for update to authenticated
using ((select auth.uid()) = id)
with check ((select auth.uid()) = id);

drop policy "Users can view their own profile" on public."Profile";
create policy "Users can view their own profile"
on public."Profile" for select to authenticated
using ((select auth.uid()) = id);

drop policy "Users can view their own accounts" on public.accounts;
create policy "Users can view their own accounts"
on public.accounts for select to authenticated
using (profile_id = (select auth.uid()));

drop policy "Users can view their own audit entries" on public.audit_logs;
create policy "Users can view their own audit entries"
on public.audit_logs for select to authenticated
using (actor_id = (select auth.uid()));

drop policy "Users can view their own transactions" on public.transactions;
create policy "Users can view their own transactions"
on public.transactions for select to authenticated
using (
  account_id in (
    select a.id
    from public.accounts a
    where a.profile_id = (select auth.uid())
  )
);

create index if not exists accounts_profile_id_idx
  on public.accounts(profile_id);
create index if not exists audit_logs_actor_id_idx
  on public.audit_logs(actor_id);
create index if not exists audit_logs_target_account_id_idx
  on public.audit_logs(target_account_id);
create index if not exists audit_logs_target_profile_id_idx
  on public.audit_logs(target_profile_id);
create index if not exists audit_logs_transaction_id_idx
  on public.audit_logs(transaction_id);
create index if not exists transactions_account_id_idx
  on public.transactions(account_id);
