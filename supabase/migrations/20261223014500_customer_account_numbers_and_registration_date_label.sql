-- Assign every customer a unique Imperium customer account reference.
create sequence if not exists private.imperium_customer_reference_seq
  start with 1 increment by 1 minvalue 1;

alter table public."Profile"
  add column if not exists customer_account_number text,
  add column if not exists registration_date_updated_at timestamptz,
  add column if not exists registration_date_updated_by uuid;

create or replace function private.assign_customer_account_number()
returns trigger
language plpgsql
security definer
set search_path = ''
as $function$
begin
  if new.customer_account_number is null or btrim(new.customer_account_number) = '' then
    new.customer_account_number :=
      'IFG-' || lpad(nextval('private.imperium_customer_reference_seq'::regclass)::text, 10, '0');
  end if;
  return new;
end;
$function$;

drop trigger if exists assign_customer_account_number_before_insert on public."Profile";
create trigger assign_customer_account_number_before_insert
before insert on public."Profile"
for each row execute function private.assign_customer_account_number();

update public."Profile"
set customer_account_number =
  'IFG-' || lpad(nextval('private.imperium_customer_reference_seq'::regclass)::text, 10, '0')
where customer_account_number is null or btrim(customer_account_number) = '';

create unique index if not exists profile_customer_account_number_unique
  on public."Profile"(customer_account_number);

alter table public."Profile"
  alter column customer_account_number set not null;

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
  set registration_date = p_registration_date,
      registration_date_updated_at = now(),
      registration_date_updated_by = auth.uid()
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
      'registration_date_updated_at', v_profile.registration_date_updated_at,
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

revoke all on function private.assign_customer_account_number() from public, anon, authenticated;
revoke all on function private.admin_update_customer_registration_date(uuid,date,text) from public, anon, authenticated;
grant execute on function private.admin_update_customer_registration_date(uuid,date,text) to authenticated;
revoke all on function public.admin_update_customer_registration_date(uuid,date,text) from public, anon, authenticated;
grant execute on function public.admin_update_customer_registration_date(uuid,date,text) to authenticated;
