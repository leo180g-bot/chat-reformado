-- Mensajes privados (ejecutar en Supabase SQL Editor)
create table if not exists public.private_messages (
  id bigserial primary key,
  created_at timestamptz not null default now(),
  sender_id uuid references auth.users(id),
  sender_username text not null,
  receiver_username text not null,
  content text not null,
  read_at timestamptz null
);

alter table public.private_messages enable row level security;

-- Solo emisor o receptor autenticado (por username en profiles; ajustar si usas otro modelo)
drop policy if exists "private_messages_select_own" on public.private_messages;
create policy "private_messages_select_own" on public.private_messages
for select to authenticated
using (
  exists (
    select 1 from public.profiles p
    where p.id = auth.uid()
      and (
        lower(p.username) = lower(sender_username)
        or lower(p.username) = lower(receiver_username)
      )
  )
);

drop policy if exists "private_messages_insert_sender" on public.private_messages;
create policy "private_messages_insert_sender" on public.private_messages
for insert to authenticated
with check (
  sender_id = auth.uid()
  and exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and lower(p.username) = lower(sender_username)
  )
);

-- Nota: para privacidad completa, elimina el uso del canal broadcast en cliente.
