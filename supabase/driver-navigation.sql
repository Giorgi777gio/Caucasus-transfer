-- Caucasus Transfer & Tour: driver's preferred navigation app.
-- Run this once in Supabase SQL Editor.
alter table public.drivers
  add column if not exists navigation_app text
  not null default 'google_maps'
  check (navigation_app in ('google_maps', 'yandex_navigator'));

comment on column public.drivers.navigation_app is
  'Preferred navigation app for opening trip routes: google_maps or yandex_navigator.';
