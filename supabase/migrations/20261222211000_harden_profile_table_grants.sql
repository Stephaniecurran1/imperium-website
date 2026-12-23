-- Profile rows are private to their owner and administrators through existing RLS policies.
-- Browser clients only need authenticated reads and own-row updates; profile creation is handled by trusted database flows.
alter table public."Profile" enable row level security;

revoke all on table public."Profile" from public, anon, authenticated;
grant select, update on table public."Profile" to authenticated;
