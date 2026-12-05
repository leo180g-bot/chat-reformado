-- Campos extra de perfil (ejecutar en Supabase SQL Editor)
alter table public.profiles add column if not exists bio text;
alter table public.profiles add column if not exists nationality text;
alter table public.profiles add column if not exists age integer;
