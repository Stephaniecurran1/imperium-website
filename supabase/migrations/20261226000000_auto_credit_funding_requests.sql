-- Automatically credit newly submitted Add money requests when an administrator approves them.
-- Existing requests are deliberately marked ineligible to avoid duplicating credits
-- that may already have been entered manually before this feature existed.

alter table public.payment_requests
  add column if not exists ledger_transaction_id uuid
    references public.transactions(id) on delete restrict,
  add column if not exists auto_credit_eligible boolean not null default false;

alter table public.payment_requests
  alter column auto_credit_eligible set default true;

comment on column public.payment_requests.ledger_transaction_id is
  'The single internal ledger transaction created when an eligible funding request is approved.';
comment on column public.payment_requests.auto_credit_eligible is
  'True for funding requests submitted after automatic crediting was introduced. Existing requests remain false to prevent duplicate credits.';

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
  v_request public.payment_requests%rowtype;
  v_previous_status text;
  v_note text;
  v_credit jsonb;
  v_transaction_id uuid;
  v_transaction_reference text;
begin
  if auth.uid() is null or not private.is_admin() then
    raise exception 'Administrator authorization required';
  end if;
  if p_request_id is null then
    raise exception 'Payment request ID is required';
  end if;
  if lower(trim(coalesce(p_status,''))) not in ('pending','approved','declined') then
    raise exception 'Choose pending, approved or declined';
  end if;

  v_note := nullif(trim(coalesce(p_admin_note,'')), '');
  if char_length(coalesce(v_note,'')) > 500 then
    raise exception 'Administrator note must be 500 characters or fewer';
  end if;

  select * into v_request
    from public.payment_requests
   where id = p_request_id
   for update;
  if not found then
    raise exception 'Payment request not found';
  end if;

  v_previous_status := v_request.status;
  if v_previous_status is distinct from lower(trim(p_status))
     and v_previous_status <> 'pending'
     and v_note is null then
    raise exception 'Enter a reason when overriding a previous decision';
  end if;

  if lower(trim(p_status)) = 'approved'
     and v_request.service_type = 'funding'
     and v_request.auto_credit_eligible
     and v_request.ledger_transaction_id is null then
    v_credit := private.admin_create_transaction(
      v_request.account_id,
      'credit',
      v_request.amount,
      'Add-money request ' || v_request.request_reference,
      'completed',
      md5('imperium-payment-request:' || v_request.id::text)::uuid
    );
    if coalesce((v_credit->>'success')::boolean,false) is not true then
      raise exception 'The requested account credit could not be confirmed';
    end if;
    v_transaction_id := (v_credit->>'transaction_id')::uuid;
    v_transaction_reference := v_credit->>'transaction_reference';
    if v_transaction_id is null then
      raise exception 'The account credit did not return a transaction reference';
    end if;
    update public.payment_requests
       set ledger_transaction_id = v_transaction_id
     where id = p_request_id;
  elsif lower(trim(p_status)) = 'approved'
        and v_request.service_type = 'funding'
        and v_request.auto_credit_eligible
        and v_request.ledger_transaction_id is not null then
    v_transaction_id := v_request.ledger_transaction_id;
    select transaction_reference into v_transaction_reference
      from public.transactions where id = v_transaction_id;
  end if;

  update public.payment_requests
     set status = lower(trim(p_status)),
         admin_note = v_note,
         reviewed_by = case when lower(trim(p_status)) = 'pending' then null else auth.uid() end,
         reviewed_at = case when lower(trim(p_status)) = 'pending' then null else now() end,
         updated_at = now()
   where id = p_request_id
   returning * into v_request;

  insert into public.audit_logs(
    actor_id, action, target_profile_id, target_account_id, transaction_id, details
  )
  values (
    auth.uid(),
    'payment_request_reviewed',
    v_request.customer_id,
    v_request.account_id,
    v_transaction_id,
    jsonb_build_object(
      'request_id', v_request.id,
      'reference', v_request.request_reference,
      'previous_status', v_previous_status,
      'new_status', v_request.status,
      'admin_note', v_note,
      'service_type', v_request.service_type,
      'requested_amount', v_request.amount,
      'currency', v_request.currency,
      'ledger_transaction_id', v_transaction_id,
      'ledger_transaction_reference', v_transaction_reference,
      'automatically_credited', v_transaction_id is not null,
      'decision_meaning', 'Internal platform ledger record only; no external funds movement is represented'
    )
  );
  return v_request;
end;
$function$;

revoke all on function private.admin_review_payment_request(uuid,text,text) from public, anon, authenticated;
grant execute on function private.admin_review_payment_request(uuid,text,text) to authenticated;
