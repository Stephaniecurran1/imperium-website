-- Give customer profiles a separately editable registration date while preserving Created_at.
alter table public."Profile"
  add column if not exists registration_date date;

update public."Profile"
set registration_date = "Created_at"::date
where registration_date is null;

alter table public."Profile"
  alter column registration_date set default current_date,
  alter column registration_date set not null;

create or replace function private.admin_update_customer_registration_date(
  p_profile_id uuid,
  p_registration_date date,
  p_reason text
) returns public."Profile"
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_profile public."Profile";
  v_previous_date date;
begin
  if auth.uid() is null or not private.is_admin() then
    raise exception 'Administrator authorization required';
  end if;
  if p_profile_id is null then
    raise exception 'Choose a customer';
  end if;
  if p_registration_date is null or p_registration_date > current_date then
    raise exception 'Registration date must be today or an earlier date';
  end if;
  if nullif(trim(coalesce(p_reason,'')), '') is null or char_length(p_reason) > 500 then
    raise exception 'A reason of up to 500 characters is required';
  end if;

  select * into v_profile
  from public."Profile"
  where id = p_profile_id
  for update;

  if not found then
    raise exception 'Customer profile not found';
  end if;

  v_previous_date := v_profile.registration_date;

  update public."Profile"
  set registration_date = p_registration_date
  where id = p_profile_id
  returning * into v_profile;

  insert into public.audit_logs(actor_id, action, target_profile_id, details)
  values (
    auth.uid(),
    'admin_customer_registration_date_changed',
    p_profile_id,
    jsonb_build_object(
      'previous_registration_date', v_previous_date,
      'new_registration_date', p_registration_date,
      'reason', trim(p_reason),
      'actual_profile_created_at_preserved', v_profile."Created_at"
    )
  );

  return v_profile;
end;
$function$;

create or replace function public.admin_update_customer_registration_date(
  p_profile_id uuid,
  p_registration_date date,
  p_reason text
) returns public."Profile"
language sql
security invoker
set search_path = ''
as $function$
  select private.admin_update_customer_registration_date(
    p_profile_id, p_registration_date, p_reason
  );
$function$;

revoke all on function private.admin_update_customer_registration_date(uuid,date,text) from public, anon, authenticated;
grant execute on function private.admin_update_customer_registration_date(uuid,date,text) to authenticated;
revoke all on function public.admin_update_customer_registration_date(uuid,date,text) from public, anon, authenticated;
grant execute on function public.admin_update_customer_registration_date(uuid,date,text) to authenticated;
