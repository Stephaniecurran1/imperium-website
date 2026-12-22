-- Customer account applications: customer-submitted requests, administrator review,
-- and pending-activation account records. No external payment rails are implied.

create table if not exists public.account_applications (
  id uuid primary key default gen_random_uuid(),
  applicant_id uuid not null references auth.users(id) on delete cascade,
  full_name text not null check (char_length(trim(full_name)) between 2 and 120),
  phone text not null check (char_length(trim(phone)) between 5 and 40),
  country text not null check (char_length(trim(country)) between 2 and 80),
  account_type text not null check (account_type in ('current','savings','investment')),
  currency text not null default 'GBP' check (currency in ('GBP','EUR','USD')),
  status text not null default 'pending' check (status in ('pending','approved','rejected')),
  decision_note text,
  reviewed_by uuid references auth.users(id),
  reviewed_at timestamptz,
  created_account_id uuid references public.accounts(id),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint account_applications_review_state_check check (
    (status = 'pending' and reviewed_by is null and reviewed_at is null and created_account_id is null)
    or (status = 'rejected' and reviewed_by is not null and reviewed_at is not null and created_account_id is null)
    or (status = 'approved' and reviewed_by is not null and reviewed_at is not null and created_account_id is not null)
  )
);

create index if not exists account_applications_applicant_created_idx
  on public.account_applications (applicant_id, created_at desc);
create index if not exists account_applications_pending_created_idx
  on public.account_applications (created_at asc) where status = 'pending';
create unique index if not exists account_applications_one_pending_per_user_uidx
  on public.account_applications (applicant_id) where status = 'pending';

alter table public.account_applications enable row level security;

drop policy if exists "Applicants and admins can view account applications" on public.account_applications;
create policy "Applicants and admins can view account applications"
  on public.account_applications for select to authenticated
  using (applicant_id = (select auth.uid()) or (select private.is_admin()));

revoke all on public.account_applications from public, anon, authenticated;
grant select on public.account_applications to authenticated;

create or replace function private.submit_account_application(
  p_full_name text,
  p_phone text,
  p_country text,
  p_account_type text,
  p_currency text
)
returns public.account_applications
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_user_id uuid := auth.uid();
  v_application public.account_applications;
begin
  if v_user_id is null then
    raise exception 'Sign-in required';
  end if;
  if char_length(trim(coalesce(p_full_name,''))) not between 2 and 120
     or char_length(trim(coalesce(p_phone,''))) not between 5 and 40
     or char_length(trim(coalesce(p_country,''))) not between 2 and 80 then
    raise exception 'Please provide a valid name, phone number and country';
  end if;
  if p_account_type not in ('current','savings','investment') then
    raise exception 'Choose a valid account type';
  end if;
  if p_currency not in ('GBP','EUR','USD') then
    raise exception 'Choose a supported currency';
  end if;
  if exists (
    select 1 from public.account_applications
    where applicant_id = v_user_id and status = 'pending'
  ) then
    raise exception 'You already have an application awaiting review';
  end if;

  insert into public.account_applications
    (applicant_id, full_name, phone, country, account_type, currency)
  values
    (v_user_id, trim(p_full_name), trim(p_phone), trim(p_country), p_account_type, p_currency)
  returning * into v_application;

  return v_application;
end;
$function$;

create or replace function public.submit_account_application(
  p_full_name text,
  p_phone text,
  p_country text,
  p_account_type text,
  p_currency text
)
returns public.account_applications
language sql
security invoker
set search_path = ''
as $function$
  select private.submit_account_application(
    p_full_name, p_phone, p_country, p_account_type, p_currency
  );
$function$;

create or replace function private.admin_review_account_application(
  p_application_id uuid,
  p_decision text,
  p_decision_note text default null
)
returns public.account_applications
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_application public.account_applications;
  v_email text;
  v_account public.accounts;
begin
  if auth.uid() is null or not private.is_admin() then
    raise exception 'Administrator authorization required';
  end if;
  if p_decision is null or p_decision not in ('approved','rejected') then
    raise exception 'Choose approve or reject';
  end if;
  if char_length(coalesce(p_decision_note,'')) > 500 then
    raise exception 'Review note must be 500 characters or fewer';
  end if;

  select * into v_application
  from public.account_applications
  where id = p_application_id
  for update;

  if not found then
    raise exception 'Application not found';
  end if;
  if v_application.status <> 'pending' then
    raise exception 'This application has already been reviewed';
  end if;

  if p_decision = 'approved' then
    select email into v_email from auth.users where id = v_application.applicant_id;
    insert into public."Profile" as existing_profile (id, full_name, email)
    values (v_application.applicant_id, v_application.full_name, v_email)
    on conflict (id) do update
      set full_name = excluded.full_name,
          email = coalesce(excluded.email, existing_profile.email);

    insert into public.accounts
      (profile_id, account_type, currency, balance, status, account_number)
    values
      (v_application.applicant_id, v_application.account_type, v_application.currency, 0, 'pending_activation', null)
    returning * into v_account;

    update public.account_applications
    set status = 'approved',
        decision_note = nullif(trim(coalesce(p_decision_note,'')),''),
        reviewed_by = auth.uid(),
        reviewed_at = now(),
        created_account_id = v_account.id,
        updated_at = now()
    where id = p_application_id
    returning * into v_application;

    insert into public.audit_logs
      (actor_id, action, target_profile_id, target_account_id, details)
    values
      (auth.uid(), 'account_application_approved', v_application.applicant_id,
       v_account.id, jsonb_build_object('application_id', v_application.id,
       'account_type', v_application.account_type, 'currency', v_application.currency));
  else
    update public.account_applications
    set status = 'rejected',
        decision_note = nullif(trim(coalesce(p_decision_note,'')),''),
        reviewed_by = auth.uid(),
        reviewed_at = now(),
        updated_at = now()
    where id = p_application_id
    returning * into v_application;

    insert into public.audit_logs
      (actor_id, action, target_profile_id, details)
    values
      (auth.uid(), 'account_application_rejected', v_application.applicant_id,
       jsonb_build_object('application_id', v_application.id,
       'decision_note', v_application.decision_note));
  end if;

  return v_application;
end;
$function$;

create or replace function public.admin_review_account_application(
  p_application_id uuid,
  p_decision text,
  p_decision_note text default null
)
returns public.account_applications
language sql
security invoker
set search_path = ''
as $function$
  select private.admin_review_account_application(
    p_application_id, p_decision, p_decision_note
  );
$function$;

revoke all on function private.submit_account_application(text,text,text,text,text) from public, anon;
revoke all on function private.admin_review_account_application(uuid,text,text) from public, anon;
grant execute on function private.submit_account_application(text,text,text,text,text) to authenticated;
grant execute on function private.admin_review_account_application(uuid,text,text) to authenticated;

revoke all on function public.submit_account_application(text,text,text,text,text) from public, anon;
revoke all on function public.admin_review_account_application(uuid,text,text) from public, anon;
grant execute on function public.submit_account_application(text,text,text,text,text) to authenticated;
grant execute on function public.admin_review_account_application(uuid,text,text) to authenticated;
