-- Recomendaciones RLS (REVISAR antes de ejecutar; adapta nombres/policies existentes)
-- Objetivo: no confiar en username/role enviados por el cliente.

-- PROFILES: el usuario solo puede actualizar su propio perfil (no rol)
-- Ejemplo (ajusta a tu esquema real):
-- drop policy if exists "profiles_update_own" on public.profiles;
-- create policy "profiles_update_own" on public.profiles
-- for update to authenticated
-- using (id = auth.uid())
-- with check (id = auth.uid());

-- MESSAGES: insertar solo como usuario autenticado y con username coherente
-- (idealmente usar sender_id y derivar username por trigger)
-- alter table public.messages add column if not exists sender_id uuid references auth.users(id);
-- Luego policy insert:
-- with check (sender_id = auth.uid())

-- STORAGE (chat-images): limitar a usuarios autenticados y carpeta por uid
-- create policy "chat_images_insert_own_folder" on storage.objects
-- for insert to authenticated
-- with check (bucket_id = 'chat-images' and (storage.foldername(name))[1] = auth.uid()::text);
