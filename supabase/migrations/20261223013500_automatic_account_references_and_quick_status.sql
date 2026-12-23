-- Assign unique Imperium references on approval and add one-click account status controls.
create sequence if not exists private.imperium_account_reference_seq as bigint start with 1000000000;

update public.accounts
set account_number = lpad(nextval('private.imperium_account_reference_seq')::text,10,'0'),
    updated_at = now()
where account_number is null;

create unique index if not exists accounts_account_number_unique_idx
  on public.accounts(account_number)
  where account_number is not null;

create or replace function private.admin_review_account_application(
  p_application_id uuid, p_decision text, p_decision_note text default null
) returns public.account_applications
language plpgsql security definer set search_path = ''
as $function$
declare v_application public.account_applications; v_email text; v_account public.accounts; v_reference text;
begin
  if auth.uid() is null or not private.is_admin() then raise exception 'Administrator authorization required'; end if;
  if p_decision is null or p_decision not in ('approved','rejected') then raise exception 'Choose approve or reject'; end if;
  if char_length(coalesce(p_decision_note,'')) > 500 then raise exception 'Review note must be 500 characters or fewer'; end if;
  select * into v_application from public.account_applications where id=p_application_id for update;
  if not found then raise exception 'Application not found'; end if;
  if v_application.status <> 'pending' then raise exception 'This application has already been reviewed'; end if;
  if p_decision='approved' then
    select email into v_email from auth.users where id=v_application.applicant_id;
    insert into public."Profile" as existing_profile(id,full_name,email)
    values(v_application.applicant_id,v_application.full_name,v_email)
    on conflict(id) do update set full_name=excluded.full_name,email=coalesce(excluded.email,existing_profile.email);
    v_reference:=lpad(nextval('private.imperium_account_reference_seq')::text,10,'0');
    insert into public.accounts(profile_id,account_type,currency,balance,status,account_number)
    values(v_application.applicant_id,v_application.account_type,v_application.currency,0,'pending_activation',v_reference)
    returning * into v_account;
    update public.account_applications set status='approved',
      decision_note=nullif(trim(coalesce(p_decision_note,'')),''),
      reviewed_by=auth.uid(),reviewed_at=now(),created_account_id=v_account.id,updated_at=now()
    where id=p_application_id returning * into v_application;
    insert into public.audit_logs(actor_id,action,target_profile_id,target_account_id,details)
    values(auth.uid(),'account_application_approved',v_application.applicant_id,v_account.id,
      jsonb_build_object('application_id',v_application.id,'account_type',v_application.account_type,
        'currency',v_application.currency,'imperium_reference',v_reference,'status','pending_activation',
        'balance',0,'reference_disclosure','Internal Imperium reference; not an externally issued bank account number'));
  else
    update public.account_applications set status='rejected',
      decision_note=nullif(trim(coalesce(p_decision_note,'')),''),
      reviewed_by=auth.uid(),reviewed_at=now(),updated_at=now()
    where id=p_application_id returning * into v_application;
    insert into public.audit_logs(actor_id,action,target_profile_id,details)
    values(auth.uid(),'account_application_rejected',v_application.applicant_id,
      jsonb_build_object('application_id',v_application.id,'decision_note',v_application.decision_note));
  end if;
  return v_application;
end;
$function$;

create or replace function private.admin_create_account(
  p_profile_id uuid,p_account_type text,p_currency text,p_reason text
) returns public.accounts
language plpgsql security definer set search_path=''
as $function$
declare v_account public.accounts; v_reference text;
begin
  if auth.uid() is null or not private.is_admin() then raise exception 'Administrator authorization required'; end if;
  if p_profile_id is null or not exists(select 1 from auth.users u where u.id=p_profile_id) then raise exception 'Choose an existing customer'; end if;
  if p_account_type not in ('current','savings','investment') then raise exception 'Choose a valid account type'; end if;
  if p_currency not in ('GBP','EUR','USD') then raise exception 'Choose a supported currency'; end if;
  if nullif(trim(coalesce(p_reason,'')),'') is null or char_length(p_reason)>500 then raise exception 'A reason of up to 500 characters is required'; end if;
  v_reference:=lpad(nextval('private.imperium_account_reference_seq')::text,10,'0');
  insert into public.accounts(profile_id,account_type,currency,balance,status,account_number)
  values(p_profile_id,p_account_type,p_currency,0,'pending_activation',v_reference) returning * into v_account;
  insert into public.audit_logs(actor_id,action,target_profile_id,target_account_id,details)
  values(auth.uid(),'admin_account_created',p_profile_id,v_account.id,
    jsonb_build_object('account_type',v_account.account_type,'currency',v_account.currency,'balance',0,
      'status','pending_activation','imperium_reference',v_reference,'reason',trim(p_reason),
      'meaning','Internal Imperium reference; no external account was opened'));
  return v_account;
end;
$function$;

create or replace function private.admin_update_account_status(
  p_account_id uuid,p_status text,p_reason text
) returns public.accounts
language plpgsql security definer set search_path=''
as $function$
declare v_account public.accounts; v_old_status text;
begin
  if auth.uid() is null or not private.is_admin() then raise exception 'Administrator authorization required'; end if;
  if p_status not in ('pending_activation','active','deactivated','on_hold','closed') then raise exception 'Choose a valid account status'; end if;
  if nullif(trim(coalesce(p_reason,'')),'') is null or char_length(p_reason)>500 then raise exception 'A reason of up to 500 characters is required'; end if;
  select * into v_account from public.accounts where id=p_account_id for update;
  if not found then raise exception 'Account not found'; end if;
  v_old_status:=v_account.status;
  update public.accounts set status=p_status,updated_at=now() where id=p_account_id returning * into v_account;
  insert into public.audit_logs(actor_id,action,target_profile_id,target_account_id,details)
  values(auth.uid(),'admin_account_status_changed',v_account.profile_id,v_account.id,
    jsonb_build_object('previous_status',v_old_status,'new_status',p_status,'reason',trim(p_reason),
      'meaning','Internal platform record status; not provider activation'));
  return v_account;
end;
$function$;

revoke all on function private.admin_review_account_application(uuid,text,text) from public,anon,authenticated;
grant execute on function private.admin_review_account_application(uuid,text,text) to authenticated;
