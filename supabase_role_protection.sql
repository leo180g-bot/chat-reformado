-- Protección de rol + cambio de rol por RPC (ejecutar en Supabase SQL Editor)

-- 1) Trigger: evita que un usuario cambie su propio rol directamente
create or replace function public.prevent_role_escalation()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_actor_role text;
begin
  if new.role is distinct from old.role then
    -- permitir si lo hace un admin/mod vía SQL/RPC con JWT de usuario admin
    select lower(coalesce(role,'')) into v_actor_role
    from public.profiles
    where id = auth.uid();

    if v_actor_role not in ('admin') then
      raise exception 'No autorizado para cambiar roles';
    end if;
  end if;
  return new;
end;
$$;

drop trigger if exists trg_prevent_role_escalation on public.profiles;
create trigger trg_prevent_role_escalation
before update on public.profiles
for each row
execute function public.prevent_role_escalation();

-- 2) RPC segura para cambiar rol (admin only)
create or replace function public.set_user_role(target_nick text, new_role text)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  v_actor_role text;
  v_role text;
begin
  select lower(coalesce(role,'')) into v_actor_role
  from public.profiles where id = auth.uid();

  if v_actor_role <> 'admin' then
    raise exception 'No autorizado';
  end if;

  v_role := lower(trim(new_role));
  if v_role not in ('novice','member','moderator','admin') then
    raise exception 'Rol inválido';
  end if;

  update public.profiles
  set role = v_role
  where lower(username) = lower(trim(target_nick));
end;
$$;

grant execute on function public.set_user_role(text,text) to authenticated;
