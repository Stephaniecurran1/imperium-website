create policy "Admins can view client profiles"
on public."Profile"
for select
to authenticated
using (public.is_admin());
