drop policy "Users can view their own accounts" on public.accounts;
drop policy "Admins can view all accounts" on public.accounts;
create policy "Users and admins can view permitted accounts"
on public.accounts
for select
to authenticated
using (
  profile_id = (select auth.uid())
  or (select public.is_admin())
);

drop policy "Users can view their own transactions" on public.transactions;
drop policy "Admins can view all transactions" on public.transactions;
create policy "Users and admins can view permitted transactions"
on public.transactions
for select
to authenticated
using (
  account_id in (
    select a.id
    from public.accounts a
    where a.profile_id = (select auth.uid())
       or (select public.is_admin())
  )
);
