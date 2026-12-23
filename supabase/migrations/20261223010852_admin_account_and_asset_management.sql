-- Administrator account controls and internal investment-asset records.
-- Mutations are audited and available only through administrator-authorized RPCs.
create table if not exists public.account_assets (
  id uuid primary key default gen_random_uuid(),
  account_id uuid not null references public.accounts(id) on delete restrict,
  asset_name text not null check (char_length(trim(asset_name)) between 1 and 120),
  asset_type text not null check (asset_type in ('equity','fund','bond','cash_equivalent','other')),
  ticker_symbol text check (ticker_symbol is null or char_length(ticker_symbol)<=24),
  quantity numeric(24,8) not null check (quantity>0),
  purchase_price numeric(20,8) not null check (purchase_price>=0),
  current_unit_value numeric(20,8) not null check (current_unit_value>=0),
  currency text not null check (currency in ('GBP','EUR','USD')),
  valuation_date date not null default current_date,
  status text not null default 'held' check (status in ('held','archived')),
  notes text check (notes is null or char_length(notes)<=500),
  created_by uuid references auth.users(id),
  updated_by uuid references auth.users(id),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists account_assets_account_status_idx on public.account_assets(account_id,status,created_at desc);
alter table public.account_assets enable row level security;
drop policy if exists "Customers and admins can view account asset records" on public.account_assets;
create policy "Customers and admins can view account asset records" on public.account_assets for select to authenticated
using (exists(select 1 from public.accounts a where a.id=account_assets.account_id and (a.profile_id=(select auth.uid()) or (select private.is_admin()))));
revoke all on public.account_assets from public,anon,authenticated;
grant select on public.account_assets to authenticated;

create or replace function private.admin_create_account(p_profile_id uuid,p_account_type text,p_currency text,p_reason text)
returns public.accounts language plpgsql security definer set search_path=''
as $function$
declare v_account public.accounts;
begin
 if auth.uid() is null or not private.is_admin() then raise exception 'Administrator authorization required'; end if;
 if p_profile_id is null or not exists(select 1 from auth.users u where u.id=p_profile_id) then raise exception 'Choose an existing customer'; end if;
 if p_account_type not in ('current','savings','investment') then raise exception 'Choose a valid account type'; end if;
 if p_currency not in ('GBP','EUR','USD') then raise exception 'Choose a supported currency'; end if;
 if nullif(trim(coalesce(p_reason,'')),'') is null or char_length(p_reason)>500 then raise exception 'A reason of up to 500 characters is required'; end if;
 insert into public.accounts(profile_id,account_type,currency,balance,status,account_number)
 values(p_profile_id,p_account_type,p_currency,0,'pending_activation',null) returning * into v_account;
 insert into public.audit_logs(actor_id,action,target_profile_id,target_account_id,details)
 values(auth.uid(),'admin_account_created',p_profile_id,v_account.id,jsonb_build_object('account_type',v_account.account_type,'currency',v_account.currency,'balance',0,'status','pending_activation','reason',trim(p_reason),'meaning','Internal account record only; no external account was opened'));
 return v_account;
end;$function$;
create or replace function public.admin_create_account(p_profile_id uuid,p_account_type text,p_currency text,p_reason text)
returns public.accounts language sql security invoker set search_path=''
as $function$ select private.admin_create_account(p_profile_id,p_account_type,p_currency,p_reason); $function$;

create or replace function private.admin_update_account_status(p_account_id uuid,p_status text,p_reason text)
returns public.accounts language plpgsql security definer set search_path=''
as $function$
declare v_account public.accounts; v_old_status text;
begin
 if auth.uid() is null or not private.is_admin() then raise exception 'Administrator authorization required'; end if;
 if p_status not in ('pending_activation','active','on_hold','closed') then raise exception 'Choose a valid account status'; end if;
 if nullif(trim(coalesce(p_reason,'')),'') is null or char_length(p_reason)>500 then raise exception 'A reason of up to 500 characters is required'; end if;
 select * into v_account from public.accounts where id=p_account_id for update;
 if not found then raise exception 'Account not found'; end if;
 v_old_status:=v_account.status;
 update public.accounts set status=p_status,updated_at=now() where id=p_account_id returning * into v_account;
 insert into public.audit_logs(actor_id,action,target_profile_id,target_account_id,details)
 values(auth.uid(),'admin_account_status_changed',v_account.profile_id,v_account.id,jsonb_build_object('previous_status',v_old_status,'new_status',p_status,'reason',trim(p_reason),'meaning','Internal platform record status; not provider activation'));
 return v_account;
end;$function$;
create or replace function public.admin_update_account_status(p_account_id uuid,p_status text,p_reason text)
returns public.accounts language sql security invoker set search_path=''
as $function$ select private.admin_update_account_status(p_account_id,p_status,p_reason); $function$;

create or replace function private.admin_save_account_asset(
 p_asset_id uuid,p_account_id uuid,p_asset_name text,p_asset_type text,p_ticker_symbol text,
 p_quantity numeric,p_purchase_price numeric,p_current_unit_value numeric,p_currency text,p_valuation_date date,p_notes text
) returns public.account_assets language plpgsql security definer set search_path=''
as $function$
declare v_account public.accounts; v_asset public.account_assets; v_before jsonb;
begin
 if auth.uid() is null or not private.is_admin() then raise exception 'Administrator authorization required'; end if;
 if p_account_id is null then raise exception 'Choose a customer account'; end if;
 if nullif(trim(coalesce(p_asset_name,'')),'') is null or char_length(p_asset_name)>120 then raise exception 'Enter an asset name of up to 120 characters'; end if;
 if p_asset_type not in ('equity','fund','bond','cash_equivalent','other') then raise exception 'Choose a valid asset type'; end if;
 if p_quantity is null or p_quantity<=0 or p_purchase_price is null or p_purchase_price<0 or p_current_unit_value is null or p_current_unit_value<0 then raise exception 'Enter a positive quantity and non-negative unit values'; end if;
 if p_currency not in ('GBP','EUR','USD') or p_valuation_date is null or p_valuation_date>current_date then raise exception 'Choose a supported currency and a valuation date no later than today'; end if;
 if char_length(coalesce(p_ticker_symbol,''))>24 or char_length(coalesce(p_notes,''))>500 then raise exception 'Ticker or notes exceed the allowed length'; end if;
 select * into v_account from public.accounts where id=p_account_id for share;
 if not found then raise exception 'Account not found'; end if;
 if v_account.currency<>p_currency then raise exception 'Asset currency must match the linked account currency'; end if;
 if p_asset_id is null then
  insert into public.account_assets(account_id,asset_name,asset_type,ticker_symbol,quantity,purchase_price,current_unit_value,currency,valuation_date,notes,created_by,updated_by)
  values(p_account_id,trim(p_asset_name),p_asset_type,nullif(trim(coalesce(p_ticker_symbol,'')),''),p_quantity,p_purchase_price,p_current_unit_value,p_currency,p_valuation_date,nullif(trim(coalesce(p_notes,'')),''),auth.uid(),auth.uid()) returning * into v_asset;
  v_before:=null;
 else
  select * into v_asset from public.account_assets where id=p_asset_id for update;
  if not found then raise exception 'Asset record not found'; end if;
  if v_asset.status<>'held' then raise exception 'Archived asset records cannot be edited'; end if;
  v_before:=to_jsonb(v_asset);
  update public.account_assets set account_id=p_account_id,asset_name=trim(p_asset_name),asset_type=p_asset_type,
   ticker_symbol=nullif(trim(coalesce(p_ticker_symbol,'')),''),quantity=p_quantity,purchase_price=p_purchase_price,
   current_unit_value=p_current_unit_value,currency=p_currency,valuation_date=p_valuation_date,
   notes=nullif(trim(coalesce(p_notes,'')),''),updated_by=auth.uid(),updated_at=now()
  where id=p_asset_id returning * into v_asset;
 end if;
 insert into public.audit_logs(actor_id,action,target_profile_id,target_account_id,details)
 values(auth.uid(),case when p_asset_id is null then 'admin_asset_created' else 'admin_asset_updated' end,
  v_account.profile_id,v_account.id,jsonb_build_object('asset_id',v_asset.id,'before',v_before,'after',to_jsonb(v_asset),
  'valuation_disclosure','Administrator-entered internal valuation; not a live market quote or proof of custody'));
 return v_asset;
end;$function$;
create or replace function public.admin_save_account_asset(
 p_asset_id uuid,p_account_id uuid,p_asset_name text,p_asset_type text,p_ticker_symbol text,
 p_quantity numeric,p_purchase_price numeric,p_current_unit_value numeric,p_currency text,p_valuation_date date,p_notes text
) returns public.account_assets language sql security invoker set search_path=''
as $function$ select private.admin_save_account_asset(p_asset_id,p_account_id,p_asset_name,p_asset_type,p_ticker_symbol,p_quantity,p_purchase_price,p_current_unit_value,p_currency,p_valuation_date,p_notes); $function$;

create or replace function private.admin_archive_account_asset(p_asset_id uuid,p_reason text)
returns public.account_assets language plpgsql security definer set search_path=''
as $function$
declare v_asset public.account_assets; v_account public.accounts;
begin
 if auth.uid() is null or not private.is_admin() then raise exception 'Administrator authorization required'; end if;
 if nullif(trim(coalesce(p_reason,'')),'') is null or char_length(p_reason)>500 then raise exception 'A reason of up to 500 characters is required'; end if;
 select * into v_asset from public.account_assets where id=p_asset_id for update;
 if not found then raise exception 'Asset record not found'; end if;
 if v_asset.status='archived' then raise exception 'Asset record is already archived'; end if;
 select * into v_account from public.accounts where id=v_asset.account_id;
 update public.account_assets set status='archived',updated_by=auth.uid(),updated_at=now() where id=p_asset_id returning * into v_asset;
 insert into public.audit_logs(actor_id,action,target_profile_id,target_account_id,details)
 values(auth.uid(),'admin_asset_archived',v_account.profile_id,v_account.id,jsonb_build_object('asset_id',v_asset.id,'asset_name',v_asset.asset_name,'reason',trim(p_reason)));
 return v_asset;
end;$function$;
create or replace function public.admin_archive_account_asset(p_asset_id uuid,p_reason text)
returns public.account_assets language sql security invoker set search_path=''
as $function$ select private.admin_archive_account_asset(p_asset_id,p_reason); $function$;

grant usage on schema private to authenticated;
revoke all on function private.admin_create_account(uuid,text,text,text) from public,anon,authenticated;
revoke all on function private.admin_update_account_status(uuid,text,text) from public,anon,authenticated;
revoke all on function private.admin_save_account_asset(uuid,uuid,text,text,text,numeric,numeric,numeric,text,date,text) from public,anon,authenticated;
revoke all on function private.admin_archive_account_asset(uuid,text) from public,anon,authenticated;
grant execute on function private.admin_create_account(uuid,text,text,text) to authenticated;
grant execute on function private.admin_update_account_status(uuid,text,text) to authenticated;
grant execute on function private.admin_save_account_asset(uuid,uuid,text,text,text,numeric,numeric,numeric,text,date,text) to authenticated;
grant execute on function private.admin_archive_account_asset(uuid,text) to authenticated;
revoke all on function public.admin_create_account(uuid,text,text,text) from public,anon,authenticated;
revoke all on function public.admin_update_account_status(uuid,text,text) from public,anon,authenticated;
revoke all on function public.admin_save_account_asset(uuid,uuid,text,text,text,numeric,numeric,numeric,text,date,text) from public,anon,authenticated;
revoke all on function public.admin_archive_account_asset(uuid,text) from public,anon,authenticated;
grant execute on function public.admin_create_account(uuid,text,text,text) to authenticated;
grant execute on function public.admin_update_account_status(uuid,text,text) to authenticated;
grant execute on function public.admin_save_account_asset(uuid,uuid,text,text,text,numeric,numeric,numeric,text,date,text) to authenticated;
grant execute on function public.admin_archive_account_asset(uuid,text) to authenticated;
