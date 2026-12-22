create policy "Admins can view all accounts"
on public.accounts
for select
to authenticated
using (public.is_admin());

create policy "Admins can view all transactions"
on public.transactions
for select
to authenticated
using (public.is_admin());
