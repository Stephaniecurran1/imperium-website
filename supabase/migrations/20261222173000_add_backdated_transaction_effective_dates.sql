alter table public.transactions
  add column if not exists effective_date date;

update public.transactions
   set effective_date = created_at::date
 where effective_date is null;

alter table public.transactions
  alter column effective_date set default current_date,
  alter column effective_date set not null;

create index if not exists transactions_account_effective_date_idx
  on public.transactions (account_id, effective_date desc, created_at desc);

create or replace function private.admin_create_transaction(
  p_account_id uuid,
  p_transaction_type text,
  p_amount numeric,
  p_description text,
  p_status text,
  p_idempotency_key uuid,
  p_effective_date date
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_account public.accounts%rowtype;
  v_existing public.transactions%rowtype;
  v_transaction_id uuid;
  v_transaction_created_at timestamptz;
  v_reference text;
  v_signed_amount numeric;
  v_new_balance numeric;
  v_status text;
  v_type text;
  v_description text;
begin
  if auth.uid() is null then
    raise exception 'Authentication required';
  end if;

  if not private.is_admin() then
    raise exception 'Administrator authorization required';
  end if;

  if p_idempotency_key is null then
    raise exception 'An idempotency key is required';
  end if;

  v_type := lower(trim(coalesce(p_transaction_type, '')));
  v_status := lower(trim(coalesce(p_status, 'completed')));
  v_description := trim(coalesce(p_description, ''));

  if v_type not in ('credit', 'debit') then
    raise exception 'Transaction type must be credit or debit';
  end if;

  if p_account_id is null then
    raise exception 'Account ID is required';
  end if;

  if p_amount is null or p_amount <= 0 then
    raise exception 'Transaction amount must be greater than zero';
  end if;

  if v_description = '' then
    raise exception 'Transaction description is required';
  end if;

  if v_status not in ('completed', 'pending', 'failed', 'reversed') then
    raise exception 'Invalid transaction status';
  end if;

  if p_effective_date is null or p_effective_date > current_date then
    raise exception 'Effective date must be today or earlier';
  end if;

  perform pg_advisory_xact_lock(hashtextextended(p_idempotency_key::text, 0));

  select *
    into v_existing
    from public.transactions
   where idempotency_key = p_idempotency_key;

  if found then
    if v_existing.account_id <> p_account_id
       or lower(v_existing.transaction_type) <> v_type
       or v_existing.amount <> p_amount
       or v_existing.description <> v_description
       or lower(v_existing.status) <> v_status
       or v_existing.effective_date <> p_effective_date then
      raise exception 'Idempotency key was already used with different transaction details';
    end if;

    return jsonb_build_object(
      'success', true,
      'replayed', true,
      'transaction_id', v_existing.id,
      'transaction_reference', v_existing.transaction_reference,
      'account_id', v_existing.account_id,
      'balance_before', v_existing.balance_before,
      'balance_after', v_existing.balance_after,
      'amount', case when v_type = 'debit' then -v_existing.amount else v_existing.amount end,
      'status', v_existing.status,
      'effective_date', v_existing.effective_date,
      'created_at', v_existing.created_at
    );
  end if;

  select *
    into v_account
    from public.accounts
   where id = p_account_id
   for update;

  if not found then
    raise exception 'Account not found';
  end if;

  if lower(coalesce(v_account.status, '')) <> 'active' then
    raise exception 'Account is not active';
  end if;

  v_signed_amount := case when v_type = 'credit' then p_amount else -p_amount end;
  v_new_balance := coalesce(v_account.balance, 0);

  if v_status = 'completed' then
    v_new_balance := v_new_balance + v_signed_amount;
    if v_type = 'debit' and v_new_balance < 0 then
      raise exception 'Insufficient account balance';
    end if;
  end if;

  v_reference := 'IMP-' || upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 12));

  insert into public.transactions (
    account_id, transaction_reference, transaction_type,
    description, amount, balance_before, balance_after, status,
    idempotency_key, effective_date
  ) values (
    v_account.id, v_reference, v_type,
    v_description, p_amount, coalesce(v_account.balance, 0), v_new_balance,
    v_status, p_idempotency_key, p_effective_date
  ) returning id, created_at into v_transaction_id, v_transaction_created_at;

  if v_status = 'completed' then
    update public.accounts
       set balance = v_new_balance, updated_at = now()
     where id = v_account.id;
  end if;

  insert into public.audit_logs (
    actor_id, action, target_profile_id, target_account_id,
    transaction_id, details
  ) values (
    auth.uid(), 'create_transaction', v_account.profile_id,
    v_account.id, v_transaction_id,
    jsonb_build_object(
      'transaction_reference', v_reference,
      'transaction_type', v_type,
      'amount', p_amount,
      'signed_amount', v_signed_amount,
      'description', v_description,
      'status', v_status,
      'idempotency_key', p_idempotency_key,
      'balance_before', coalesce(v_account.balance, 0),
      'balance_after', v_new_balance,
      'effective_date', p_effective_date,
      'entry_timestamp', v_transaction_created_at
    )
  );

  return jsonb_build_object(
    'success', true,
    'replayed', false,
    'transaction_id', v_transaction_id,
    'transaction_reference', v_reference,
    'account_id', v_account.id,
    'balance_before', coalesce(v_account.balance, 0),
    'balance_after', v_new_balance,
    'amount', v_signed_amount,
    'status', v_status,
    'effective_date', p_effective_date,
    'created_at', v_transaction_created_at
  );
end;
$function$;

revoke all on function private.admin_create_transaction(uuid, text, numeric, text, text, uuid, date)
  from PUBLIC, anon, authenticated;
grant execute on function private.admin_create_transaction(uuid, text, numeric, text, text, uuid, date)
  to authenticated;

create or replace function private.admin_create_transaction(
  p_account_id uuid,
  p_transaction_type text,
  p_amount numeric,
  p_description text,
  p_status text default 'completed',
  p_idempotency_key uuid default null
)
returns jsonb
language sql
security definer
set search_path = ''
as $function$
  select private.admin_create_transaction(
    p_account_id,
    p_transaction_type,
    p_amount,
    p_description,
    p_status,
    p_idempotency_key,
    current_date
  );
$function$;

revoke all on function private.admin_create_transaction(uuid, text, numeric, text, text, uuid)
  from PUBLIC, anon, authenticated;
grant execute on function private.admin_create_transaction(uuid, text, numeric, text, text, uuid)
  to authenticated;

create or replace function public.admin_create_transaction(
  p_account_id uuid,
  p_transaction_type text,
  p_amount numeric,
  p_description text,
  p_status text,
  p_idempotency_key uuid,
  p_effective_date date
)
returns jsonb
language sql
security invoker
set search_path = ''
as $function$
  select private.admin_create_transaction(
    p_account_id,
    p_transaction_type,
    p_amount,
    p_description,
    p_status,
    p_idempotency_key,
    p_effective_date
  );
$function$;

revoke all on function public.admin_create_transaction(uuid, text, numeric, text, text, uuid, date)
  from PUBLIC, anon, authenticated;
grant execute on function public.admin_create_transaction(uuid, text, numeric, text, text, uuid, date)
  to authenticated;
