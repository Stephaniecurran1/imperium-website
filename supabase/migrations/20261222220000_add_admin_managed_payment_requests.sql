-- Customer payment requests with explicit administrator review.
-- Administrator approval records an internal decision only. It never posts a ledger entry
-- or changes an account balance; provider confirmation must be implemented separately.

create table if not exists public.payment_requests (
  id uuid primary key default gen_random_uuid(),
  request_reference text not null unique,
  customer_id uuid not null references auth.users(id) on delete restrict,
  account_id uuid not null references public.accounts(id) on delete restrict,
  service_type text not null check (service_type in ('funding','withdrawal','transfer')),
  amount numeric(20,2) not null check (amount > 0),
  currency text not null check (currency in ('GBP','EUR','USD')),
  recipient_name text check (recipient_name is null or char_length(recipient_name) <= 120),
  recipient_reference text check (recipient_reference is null or char_length(recipient_reference) <= 160),
  customer_note text check (customer_note is null or char_length(customer_note) <= 500),
  status text not null default 'pending' check (status in ('pending','approved','declined')),
  admin_note text check (admin_note is null or char_length(admin_note) <= 500),
  reviewed_by uuid references auth.users(id),
  reviewed_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint payment_request_review_fields check (
    (status = 'pending' and reviewed_by is null and reviewed_at is null)
    or (status in ('approved','declined') and reviewed_by is not null and reviewed_at is not null)
  )
);

create index if not exists payment_requests_customer_created_idx
  on public.payment_requests(customer_id, created_at desc);
create index if not exists payment_requests_status_created_idx
  on public.payment_requests(status, created_at asc);

alter table public.payment_requests enable row level security;
drop policy if exists "Customers and admins can view payment requests" on public.payment_requests;
create policy "Customers and admins can view payment requests"
  on public.payment_requests for select to authenticated
  using (customer_id = (select auth.uid()) or (select private.is_admin()));

revoke all on public.payment_requests from public, anon, authenticated;
grant select on public.payment_requests to authenticated;

create or replace function private.submit_payment_request(
  p_account_id uuid,
  p_service_type text,
  p_amount numeric,
  p_recipient_name text default null,
  p_recipient_reference text default null,
  p_customer_note text default null
)
returns public.payment_requests
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_account public.accounts;
  v_request public.payment_requests;
  v_reference text;
begin
  if auth.uid() is null then
    raise exception 'Please sign in before submitting a request';
  end if;
  if p_service_type is null or p_service_type not in ('funding','withdrawal','transfer') then
    raise exception 'Choose a valid payment service';
  end if;
  if p_amount is null or p_amount <= 0 or p_amount > 100000000 then
    raise exception 'Enter a valid positive amount';
  end if;
  if char_length(coalesce(p_recipient_name,'')) > 120
     or char_length(coalesce(p_recipient_reference,'')) > 160
     or char_length(coalesce(p_customer_note,'')) > 500 then
    raise exception 'One or more request details are too long';
  end if;
  if p_service_type in ('withdrawal','transfer')
     and (nullif(trim(coalesce(p_recipient_name,'')),'') is null
       or nullif(trim(coalesce(p_recipient_reference,'')),'') is null) then
    raise exception 'Enter the recipient name and destination details';
  end if;

  select * into v_account
  from public.accounts
  where id = p_account_id and profile_id = auth.uid()
  for share;

  if not found or v_account.status <> 'active' then
    raise exception 'Choose one of your active accounts';
  end if;

  v_reference := 'IR-' || upper(substr(replace(gen_random_uuid()::text,'-',''),1,12));

  insert into public.payment_requests (
    request_reference, customer_id, account_id, service_type, amount, currency,
    recipient_name, recipient_reference, customer_note
  ) values (
    v_reference, auth.uid(), v_account.id, p_service_type, round(p_amount,2), v_account.currency,
    nullif(trim(coalesce(p_recipient_name,'')), ''),
    nullif(trim(coalesce(p_recipient_reference,'')), ''),
    nullif(trim(coalesce(p_customer_note,'')), '')
  ) returning * into v_request;

  insert into public.audit_logs(actor_id, action, target_profile_id, target_account_id, details)
  values (
    auth.uid(), 'payment_request_submitted', auth.uid(), v_account.id,
    jsonb_build_object('request_id',v_request.id,'reference',v_request.request_reference,
      'service_type',v_request.service_type,'amount',v_request.amount,'currency',v_request.currency)
  );
  return v_request;
end;
$function$;

create or replace function public.submit_payment_request(
  p_account_id uuid,
  p_service_type text,
  p_amount numeric,
  p_recipient_name text default null,
  p_recipient_reference text default null,
  p_customer_note text default null
)
returns public.payment_requests
language sql
security invoker
set search_path = ''
as $function$
  select private.submit_payment_request(
    p_account_id,p_service_type,p_amount,p_recipient_name,p_recipient_reference,p_customer_note
  );
$function$;

create or replace function private.admin_review_payment_request(
  p_request_id uuid,
  p_status text,
  p_admin_note text default null
)
returns public.payment_requests
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_request public.payment_requests;
begin
  if auth.uid() is null or not private.is_admin() then
    raise exception 'Administrator authorization required';
  end if;
  if p_status is null or p_status not in ('pending','approved','declined') then
    raise exception 'Choose pending, approved or declined';
  end if;
  if char_length(coalesce(p_admin_note,'')) > 500 then
    raise exception 'Administrator note must be 500 characters or fewer';
  end if;

  select * into v_request
  from public.payment_requests
  where id = p_request_id
  for update;
  if not found then
    raise exception 'Payment request not found';
  end if;

  update public.payment_requests
  set status = p_status,
      admin_note = nullif(trim(coalesce(p_admin_note,'')),''),
      reviewed_by = case when p_status = 'pending' then null else auth.uid() end,
      reviewed_at = case when p_status = 'pending' then null else now() end,
      updated_at = now()
  where id = p_request_id
  returning * into v_request;

  insert into public.audit_logs(actor_id, action, target_profile_id, target_account_id, details)
  values (
    auth.uid(), 'payment_request_reviewed', v_request.customer_id, v_request.account_id,
    jsonb_build_object('request_id',v_request.id,'reference',v_request.request_reference,
      'status',v_request.status,'admin_note',v_request.admin_note,
      'decision_meaning','Internal Imperium review only; no funds moved and no ledger balance changed')
  );
  return v_request;
end;
$function$;

create or replace function public.admin_review_payment_request(
  p_request_id uuid,
  p_status text,
  p_admin_note text default null
)
returns public.payment_requests
language sql
security invoker
set search_path = ''
as $function$
  select private.admin_review_payment_request(p_request_id,p_status,p_admin_note);
$function$;

revoke all on function private.submit_payment_request(uuid,text,numeric,text,text,text) from public, anon;
grant execute on function private.submit_payment_request(uuid,text,numeric,text,text,text) to authenticated;
revoke all on function public.submit_payment_request(uuid,text,numeric,text,text,text) from public, anon;
grant execute on function public.submit_payment_request(uuid,text,numeric,text,text,text) to authenticated;

revoke all on function private.admin_review_payment_request(uuid,text,text) from public, anon;
grant execute on function private.admin_review_payment_request(uuid,text,text) to authenticated;
revoke all on function public.admin_review_payment_request(uuid,text,text) from public, anon;
grant execute on function public.admin_review_payment_request(uuid,text,text) to authenticated;
