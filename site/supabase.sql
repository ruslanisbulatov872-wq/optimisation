-- IDLE: актуальная схема Supabase (уже применена к проекту yxjombcngzaurrihflet).
-- Нужна, чтобы развернуть то же самое в новом проекте. Запускать в SQL Editor целиком.
-- Скрипт ничего не удаляет.

create table if not exists public.profiles (
  id uuid primary key references auth.users on delete cascade,
  display_name text,
  discord text,
  created_at timestamptz not null default now(),
  email text,
  avatar_url text
);
create table if not exists public.plans (
  id text primary key,
  name text not null,
  price_rub integer not null check (price_rub >= 0),
  active boolean not null default true
);
insert into public.plans (id, name, price_rub) values ('premium-optimization', 'Premium Optimization', 250)
  on conflict (id) do nothing;
create table if not exists public.orders (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null default auth.uid() references auth.users on delete cascade,
  service_id text not null references public.plans(id),
  price_rub integer not null,
  pc_specs text not null,
  windows_version text,
  comment text,
  status text not null default 'new' check (status in ('new','accepted','in_progress','done')),
  created_at timestamptz not null default now()
);
create index if not exists orders_user_id_idx on public.orders(user_id);
create table if not exists public.subscriptions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users on delete cascade,
  plan_id text not null references public.plans(id),
  status text not null default 'active',
  started_at timestamptz not null default now(),
  ends_at timestamptz
);
create index if not exists subscriptions_user_id_idx on public.subscriptions(user_id);

-- Row Level Security: пользователь видит и меняет только свои данные.
alter table public.profiles enable row level security;
alter table public.plans enable row level security;
alter table public.orders enable row level security;
alter table public.subscriptions enable row level security;

create policy "profile: read own" on public.profiles for select using (id = (select auth.uid()));
create policy "profile: insert own" on public.profiles for insert with check (id = (select auth.uid()));
create policy "profile: update own" on public.profiles for update using (id = (select auth.uid())) with check (id = (select auth.uid()));
create policy "plans: read all" on public.plans for select using (true);
create policy "orders: read own" on public.orders for select using (user_id = (select auth.uid()));
-- Заказ можно создать только себе, только со статусом new и только по цене из каталога plans.
create policy "orders: insert own" on public.orders for insert with check (
  user_id = (select auth.uid()) and status = 'new'
  and price_rub = (select p.price_rub from public.plans p where p.id = service_id));
create policy "subs: read own" on public.subscriptions for select using (user_id = (select auth.uid()));

-- Дополнительная защита: убираем права, которые сайту не нужны.
revoke all on public.profiles, public.orders, public.subscriptions from anon;
revoke all on public.plans from anon;
revoke insert, update, delete, truncate, references, trigger on public.plans from authenticated;
grant select on public.plans to anon, authenticated;
revoke update, delete, truncate, references, trigger on public.orders from authenticated;
revoke insert, update, delete, truncate, references, trigger on public.subscriptions from authenticated;
revoke delete, truncate, references, trigger on public.profiles from authenticated;
revoke update on public.profiles from authenticated;
grant update (display_name, discord) on public.profiles to authenticated;

-- Синхронизация профиля с auth.users (имя и аватар из Google).
create or replace function public.handle_new_auth_user()
returns trigger language plpgsql security definer set search_path to '' as $function$
begin
  insert into public.profiles (id, display_name, email, avatar_url)
  values (new.id,
    coalesce(new.raw_user_meta_data ->> 'full_name', new.raw_user_meta_data ->> 'name', split_part(coalesce(new.email, ''), '@', 1)),
    new.email,
    coalesce(new.raw_user_meta_data ->> 'avatar_url', new.raw_user_meta_data ->> 'picture'))
  on conflict (id) do update set
    display_name = coalesce(public.profiles.display_name, excluded.display_name),
    email = excluded.email,
    avatar_url = coalesce(excluded.avatar_url, public.profiles.avatar_url);
  return new;
end; $function$;
drop trigger if exists on_auth_user_created_sync_profile on auth.users;
create trigger on_auth_user_created_sync_profile
  after insert or update of email, raw_user_meta_data on auth.users
  for each row execute function public.handle_new_auth_user();
