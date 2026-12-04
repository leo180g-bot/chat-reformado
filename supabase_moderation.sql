-- Moderación persistente (kick/ban) para chat-reformado
-- Ejecutar en Supabase SQL Editor.

create table if not exists public.chat_bans (
  username text primary key, -- guardar en minúsculas
  banned_until timestamptz null, -- null = ban permanente
  reason text null,
  banned_by text null,
  created_at timestamptz not null default now()
);

alter table public.chat_bans enable row level security;

-- Lectura: permitir a clientes (para que el propio usuario pueda saber si está baneado)
drop policy if exists "chat_bans_select" on public.chat_bans;
create policy "chat_bans_select" on public.chat_bans
for select to anon, authenticated
using (true);

-- Inserción/actualización/borrado: solo admins/moderadores según profiles.role
drop policy if exists "chat_bans_insert_staff" on public.chat_bans;
create policy "chat_bans_insert_staff" on public.chat_bans
for insert to authenticated
with check (
  exists (
    select 1 from public.profiles p
    where p.id = auth.uid()
      and lower(coalesce(p.role, '')) in ('admin', 'moderator')
  )
);

drop policy if exists "chat_bans_update_staff" on public.chat_bans;
create policy "chat_bans_update_staff" on public.chat_bans
for update to authenticated
using (
  exists (
    select 1 from public.profiles p
    where p.id = auth.uid()
      and lower(coalesce(p.role, '')) in ('admin', 'moderator')
  )
)
with check (
  exists (
    select 1 from public.profiles p
    where p.id = auth.uid()
      and lower(coalesce(p.role, '')) in ('admin', 'moderator')
  )
);

drop policy if exists "chat_bans_delete_staff" on public.chat_bans;
create policy "chat_bans_delete_staff" on public.chat_bans
for delete to authenticated
using (
  exists (
    select 1 from public.profiles p
    where p.id = auth.uid()
      and lower(coalesce(p.role, '')) in ('admin', 'moderator')
  )
);

-- RPC: estado de ban por username
-- Devuelve: { banned: true, permanent: bool, banned_until: timestamptz|null } o null si no está baneado
create or replace function public.ban_status(p_username text)
returns jsonb
language sql
security definer
set search_path = public
as $$
  select jsonb_build_object(
    'banned', true,
    'permanent', b.banned_until is null,
    'banned_until', b.banned_until
  )
  from public.chat_bans b
  where b.username = lower(trim(p_username))
    and (b.banned_until is null or b.banned_until > now())
  limit 1;
$$;

grant execute on function public.ban_status(text) to anon, authenticated;

-- RPC: aplicar ban (permanente si p_minutes es null)
create or replace function public.ban_user(target_nick text, p_minutes integer default null, p_reason text default null)
returns timestamptz
language plpgsql
security definer
set search_path = public
as $$
declare
  v_actor_role text;
  v_until timestamptz;
  v_target text;
begin
  select lower(coalesce(role,'')) into v_actor_role
  from public.profiles
  where id = auth.uid();

  if v_actor_role not in ('admin','moderator') then
    raise exception 'No autorizado';
  end if;

  v_target := lower(trim(target_nick));
  if v_target is null or v_target = '' then
    raise exception 'Usuario inválido';
  end if;

  if p_minutes is null then
    v_until := null; -- permanente
  else
    v_until := now() + make_interval(mins => p_minutes);
  end if;

  insert into public.chat_bans (username, banned_until, reason, banned_by, created_at)
  values (v_target, v_until, p_reason, (select username from public.profiles where id = auth.uid()), now())
  on conflict (username) do update
    set banned_until = excluded.banned_until,
        reason = excluded.reason,
        banned_by = excluded.banned_by,
        created_at = now();

  return v_until;
end;
$$;

grant execute on function public.ban_user(text, integer, text) to authenticated;

-- RPC: quitar ban
create or replace function public.unban_user(target_nick text)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  v_actor_role text;
begin
  select lower(coalesce(role,'')) into v_actor_role
  from public.profiles
  where id = auth.uid();

  if v_actor_role not in ('admin','moderator') then
    raise exception 'No autorizado';
  end if;

  delete from public.chat_bans where username = lower(trim(target_nick));
end;
$$;

grant execute on function public.unban_user(text) to authenticated;
