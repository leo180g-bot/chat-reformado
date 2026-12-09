-- Registro de moderación (ejecutar en Supabase SQL Editor)
create table if not exists public.moderation_logs (
  id bigserial primary key,
  created_at timestamptz not null default now(),
  action text not null,
  actor_username text,
  actor_id uuid,
  target_username text,
  details jsonb
);

alter table public.moderation_logs enable row level security;

drop policy if exists "moderation_logs_select_staff" on public.moderation_logs;
create policy "moderation_logs_select_staff" on public.moderation_logs
for select to authenticated
using (
  exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and lower(coalesce(p.role,'')) in ('admin','moderator')
  )
);

drop policy if exists "moderation_logs_insert_staff" on public.moderation_logs;
create policy "moderation_logs_insert_staff" on public.moderation_logs
for insert to authenticated
with check (
  exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and lower(coalesce(p.role,'')) in ('admin','moderator')
  )
);
