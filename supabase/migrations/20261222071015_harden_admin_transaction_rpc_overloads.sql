create or replace function public.admin_create_transaction(
  p_account_id uuid,
  p_transaction_type text,
  p_amount numeric,
  p_description text,
  p_status text default 'completed'
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $function$
declare
  v_account public.accounts%rowtype;
  v_transaction_id uuid;
  v_reference text;
  v_signed_amount numeric;
  v_new_balance numeric;
  v_status text;
  v_type text;
begin
  if auth.uid() is null then
    raise exception 'Authentication required';
  end if;

  if not public.is_admin() then
    raise exception 'Administrator authorization required';
  end if;

  v_type := lower(trim(coalesce(p_transaction_type, '')));
  v_status := lower(trim(coalesce(p_status, 'completed')));

  if v_type not in ('credit', 'debit') then
    raise exception 'Transaction type must be credit or debit';
  end if;

  if p_account_id is null then
    raise exception 'Account ID is required';
  end if;

  if p_amount is null or p_amount <= 0 then
    raise exception 'Transaction amount must be greater than zero';
  end if;

  if p_description is null or length(trim(p_description)) = 0 then
    raise exception 'Transaction description is required';
  end if;

  if v_status not in ('completed', 'pending', 'failed', 'reversed') then
    raise exception 'Invalid transaction status';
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

  -- Only completed transactions change the available account balance.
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
    description, amount, balance_after, status
  ) values (
    v_account.id, v_reference, v_type,
    trim(p_description), v_signed_amount, v_new_balance, v_status
  ) returning id into v_transaction_id;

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
      'description', trim(p_description),
      'status', v_status,
      'balance_before', v_account.balance,
      'balance_after', v_new_balance
    )
  );

  return jsonb_build_object(
    'success', true,
    'transaction_id', v_transaction_id,
    'transaction_reference', v_reference,
    'account_id', v_account.id,
    'balance_before', v_account.balance,
    'balance_after', v_new_balance,
    'amount', v_signed_amount,
    'status', v_status
  );
end;
$function$;

revoke execute on function public.admin_create_transaction(uuid, text, text, numeric, text)
  from public, anon, authenticated;

revoke execute on function public.admin_create_transaction(uuid, text, text, numeric, timestamptz)
  from public, anon, authenticated;
