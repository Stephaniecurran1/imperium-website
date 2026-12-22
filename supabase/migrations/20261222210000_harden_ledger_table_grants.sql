-- Keep customer/admin reads under RLS and force all account and ledger writes through audited RPCs.
-- These tables already have authenticated SELECT policies; browser roles do not need direct write grants.
alter table public.accounts enable row level security;
alter table public.transactions enable row level security;

revoke all on table public.accounts, public.transactions from public, anon, authenticated;
grant select on table public.accounts, public.transactions to authenticated;
