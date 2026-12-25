create extension if not exists pgcrypto;

create table if not exists public.activation_requests (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  device_id text not null,
  status text not null default 'pending' check (status in ('pending', 'approved', 'rejected')),
  receipt_url text,
  created_at timestamptz not null default now(),
  approved_at timestamptz,
  approved_by uuid references auth.users(id)
);

create table if not exists public.entitlements (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  device_id text not null,
  active boolean not null default true,
  activated_at timestamptz not null default now(),
  unique (user_id, device_id)
);

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  is_admin boolean not null default false,
  created_at timestamptz not null default now()
);

alter table public.activation_requests enable row level security;
alter table public.entitlements enable row level security;
alter table public.profiles enable row level security;

create policy "Users create and view their own activation requests"
on public.activation_requests for all
to authenticated
using (auth.uid() = user_id)
with check (auth.uid() = user_id);

create policy "Users view their own entitlements"
on public.entitlements for select
to authenticated
using (auth.uid() = user_id);

create policy "Users view their own profile"
on public.profiles for select
to authenticated
using (auth.uid() = id);

create or replace function public.request_activation(p_device_id text)
returns uuid
language plpgsql
security definer
set search_path = public
as $$
declare
  v_request uuid;
begin
  if auth.uid() is null then
    raise exception 'Authentication required';
  end if;
  if length(trim(p_device_id)) < 6 then
    raise exception 'Valid device ID required';
  end if;
  insert into public.activation_requests (user_id, device_id)
  values (auth.uid(), upper(trim(p_device_id)))
  returning id into v_request;
  return v_request;
end;
$$;

revoke all on function public.request_activation(text) from public;
grant execute on function public.request_activation(text) to authenticated;

create or replace function public.my_entitlement(p_device_id text)
returns boolean
language sql
security definer
set search_path = public
as $$
  select exists (
    select 1
    from public.entitlements
    where user_id = auth.uid()
      and device_id = upper(trim(p_device_id))
      and active = true
  );
$$;

revoke all on function public.my_entitlement(text) from public;
grant execute on function public.my_entitlement(text) to authenticated;
