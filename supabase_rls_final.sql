-- RLS final recomendado (ajustado al esquema observado)
-- REVISAR antes de ejecutar. Haz backup de policies existentes.
-- IMPORTANTE: este chat permite invitados (anon) sin sesión auth, por eso algunas políticas incluyen anon.

-- =====================
-- PROFILES
-- =====================
alter table public.profiles enable row level security;

drop policy if exists "profiles_select_public" on public.profiles;
create policy "profiles_select_public" on public.profiles
for select to anon, authenticated
using (true);

drop policy if exists "profiles_insert_own" on public.profiles;
create policy "profiles_insert_own" on public.profiles
for insert to authenticated
with check (id = auth.uid());

drop policy if exists "profiles_update_own" on public.profiles;
create policy "profiles_update_own" on public.profiles
for update to authenticated
using (id = auth.uid())
with check (id = auth.uid());

-- NOTA: para evitar que un usuario se auto-asigne rol admin/moderator,
-- idealmente usar trigger que ignore cambios de role salvo admins.
-- (requiere función/trigger adicional)

-- =====================
-- MESSAGES
-- =====================
alter table public.messages enable row level security;

drop policy if exists "messages_select_public" on public.messages;
create policy "messages_select_public" on public.messages
for select to anon, authenticated
using (true);

-- Permite insertar a anon/authenticated (compatibilidad con invitados actuales)
drop policy if exists "messages_insert_public" on public.messages;
create policy "messages_insert_public" on public.messages
for insert to anon, authenticated
with check (true);

-- Borrado solo admin/moderador autenticado
drop policy if exists "messages_delete_staff" on public.messages;
create policy "messages_delete_staff" on public.messages
for delete to authenticated
using (
  exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and lower(coalesce(p.role,'')) in ('admin','moderator')
  )
);

-- =====================
-- CHAT_BANS
-- =====================
alter table public.chat_bans enable row level security;
-- (policies ya incluidas en supabase_moderation.sql)

-- =====================
-- MODERATION_LOGS
-- =====================
alter table public.moderation_logs enable row level security;
-- (policies ya incluidas en supabase_moderation_logs.sql)

-- =====================
-- PRIVATE_MESSAGES (si aplicaste supabase_private_messages.sql)
-- =====================
-- (policies ya incluidas en supabase_private_messages.sql)

-- =====================
-- STORAGE: chat-images
-- =====================
-- Lectura pública (bucket ya es público)
drop policy if exists "chat_images_select_public" on storage.objects;
create policy "chat_images_select_public" on storage.objects
for select to anon, authenticated
using (bucket_id = 'chat-images');

-- Subida solo autenticados en su propia carpeta (uid/...)
drop policy if exists "chat_images_insert_own_folder" on storage.objects;
create policy "chat_images_insert_own_folder" on storage.objects
for insert to authenticated
with check (
  bucket_id = 'chat-images'
  and (storage.foldername(name))[1] = auth.uid()::text
);

-- Borrado solo dueño de la carpeta
drop policy if exists "chat_images_delete_own_folder" on storage.objects;
create policy "chat_images_delete_own_folder" on storage.objects
for delete to authenticated
using (
  bucket_id = 'chat-images'
  and (storage.foldername(name))[1] = auth.uid()::text
);
