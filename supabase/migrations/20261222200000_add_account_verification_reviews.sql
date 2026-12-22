-- Admin-recorded verification checklist for approved account applications.
-- No identity documents or document numbers are collected or stored here.
-- Completing this internal checklist does not activate payment services or establish regulatory compliance.

create table if not exists public.account_verification_reviews (
  id uuid primary key default gen_random_uuid(),
  application_id uuid not null unique references public.account_applications(id) on delete cascade,
  account_id uuid not null unique references public.accounts(id) on delete cascade,
  applicant_id uuid not null references auth.users(id) on delete cascade,
  status text not null default 'in_review'
    check (status in ('in_review','verified','rejected')),
  identity_confirmed boolean not null default false,
  address_confirmed boolean not null default false,
  contact_confirmed boolean not null default false,
  application_details_confirmed boolean not null default false,
  review_note text check (review_note is null or char_length(review_note) <= 500),
  reviewed_by uuid not null references auth.users(id),
  reviewed_at timestamptz not null default now(),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint account_verification_complete_checks check (
    status <> 'verified'
    or (identity_confirmed and address_confirmed and contact_confirmed and application_details_confirmed)
  )
);

create index if not exists account_verification_reviews_applicant_idx
  on public.account_verification_reviews(applicant_id, updated_at desc);

alter table public.account_verification_reviews enable row level security;
drop policy if exists "Applicants and admins can view verification review status" on public.account_verification_reviews;
create policy "Applicants and admins can view verification review status"
  on public.account_verification_reviews for select to authenticated
  using (applicant_id = (select auth.uid()) or (select private.is_admin()));

revoke all on public.account_verification_reviews from public, anon, authenticated;
grant select on public.account_verification_reviews to authenticated;

create or replace function private.admin_update_account_verification(
  p_application_id uuid,
  p_status text,
  p_identity_confirmed boolean,
  p_address_confirmed boolean,
  p_contact_confirmed boolean,
  p_application_details_confirmed boolean,
  p_review_note text default null
)
returns public.account_verification_reviews
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_application public.account_applications;
  v_review public.account_verification_reviews;
begin
  if auth.uid() is null or not private.is_admin() then
    raise exception 'Administrator authorization required';
  end if;
  if p_status is null or p_status not in ('in_review','verified','rejected') then
    raise exception 'Choose a valid verification review status';
  end if;
  if char_length(coalesce(p_review_note,'')) > 500 then
    raise exception 'Review note must be 500 characters or fewer';
  end if;
  if p_status = 'verified' and not (
    coalesce(p_identity_confirmed,false)
    and coalesce(p_address_confirmed,false)
    and coalesce(p_contact_confirmed,false)
    and coalesce(p_application_details_confirmed,false)
  ) then
    raise exception 'All verification checks must be complete before marking review complete';
  end if;

  select * into v_application
  from public.account_applications
  where id = p_application_id
  for update;

  if not found or v_application.status <> 'approved' or v_application.created_account_id is null then
    raise exception 'An approved application and linked account are required';
  end if;

  insert into public.account_verification_reviews (
    application_id, account_id, applicant_id, status,
    identity_confirmed, address_confirmed, contact_confirmed,
    application_details_confirmed, review_note, reviewed_by, reviewed_at, updated_at
  ) values (
    v_application.id, v_application.created_account_id, v_application.applicant_id, p_status,
    coalesce(p_identity_confirmed,false), coalesce(p_address_confirmed,false),
    coalesce(p_contact_confirmed,false), coalesce(p_application_details_confirmed,false),
    nullif(trim(coalesce(p_review_note,'')),''), auth.uid(), now(), now()
  )
  on conflict (application_id) do update set
    status = excluded.status,
    identity_confirmed = excluded.identity_confirmed,
    address_confirmed = excluded.address_confirmed,
    contact_confirmed = excluded.contact_confirmed,
    application_details_confirmed = excluded.application_details_confirmed,
    review_note = excluded.review_note,
    reviewed_by = auth.uid(),
    reviewed_at = now(),
    updated_at = now()
  returning * into v_review;

  insert into public.audit_logs(actor_id, action, target_profile_id, target_account_id, details)
  values (
    auth.uid(), 'account_verification_review_updated', v_application.applicant_id,
    v_application.created_account_id,
    jsonb_build_object(
      'application_id', v_application.id,
      'review_status', v_review.status,
      'identity_confirmed', v_review.identity_confirmed,
      'address_confirmed', v_review.address_confirmed,
      'contact_confirmed', v_review.contact_confirmed,
      'application_details_confirmed', v_review.application_details_confirmed
    )
  );

  -- Intentionally leave accounts.status = 'pending_activation': a separate
  -- service/provider activation process is required before any account can be active.
  return v_review;
end;
$function$;

create or replace function public.admin_update_account_verification(
  p_application_id uuid,
  p_status text,
  p_identity_confirmed boolean,
  p_address_confirmed boolean,
  p_contact_confirmed boolean,
  p_application_details_confirmed boolean,
  p_review_note text default null
)
returns public.account_verification_reviews
language sql
security invoker
set search_path = ''
as $function$
  select private.admin_update_account_verification(
    p_application_id, p_status, p_identity_confirmed, p_address_confirmed,
    p_contact_confirmed, p_application_details_confirmed, p_review_note
  );
$function$;

revoke all on function private.admin_update_account_verification(uuid,text,boolean,boolean,boolean,boolean,text) from public, anon;
grant execute on function private.admin_update_account_verification(uuid,text,boolean,boolean,boolean,boolean,text) to authenticated;
revoke all on function public.admin_update_account_verification(uuid,text,boolean,boolean,boolean,boolean,text) from public, anon;
grant execute on function public.admin_update_account_verification(uuid,text,boolean,boolean,boolean,boolean,text) to authenticated;
