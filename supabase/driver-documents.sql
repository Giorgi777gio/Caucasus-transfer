-- Caucasus Transfer and Tour: private driver document storage
-- Apply this migration in Supabase SQL Editor before enabling document uploads.

alter table public.drivers
  add column if not exists driver_photo_path text,
  add column if not exists vehicle_photo_path text,
  add column if not exists license_front_path text,
  add column if not exists license_back_path text,
  add column if not exists vehicle_registration_front_path text,
  add column if not exists vehicle_registration_back_path text,
  add column if not exists documents_uploaded_at timestamptz;

-- Private bucket: files are never publicly readable.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values (
  'driver-documents',
  'driver-documents',
  false,
  10485760,
  array['image/jpeg', 'image/png', 'image/webp', 'application/pdf']
)
on conflict (id) do update
set public = false,
    file_size_limit = 10485760,
    allowed_mime_types = excluded.allowed_mime_types;

-- Drivers may upload only into their own user-id folder.
drop policy if exists "Drivers upload own documents" on storage.objects;
create policy "Drivers upload own documents"
on storage.objects
for insert
to authenticated
with check (
  bucket_id = 'driver-documents'
  and (storage.foldername(name))[1] = auth.uid()::text
);

-- A driver may read only their own files; the administrator may read all files.
drop policy if exists "Drivers and admin read driver documents" on storage.objects;
create policy "Drivers and admin read driver documents"
on storage.objects
for select
to authenticated
using (
  bucket_id = 'driver-documents'
  and (
    (storage.foldername(name))[1] = auth.uid()::text
    or auth.uid() = 'f2f0d265-0996-4519-bf96-1a5a32ff4339'::uuid
  )
);

-- Owners and the administrator may remove files if a re-upload or correction is needed.
drop policy if exists "Drivers and admin delete driver documents" on storage.objects;
create policy "Drivers and admin delete driver documents"
on storage.objects
for delete
to authenticated
using (
  bucket_id = 'driver-documents'
  and (
    (storage.foldername(name))[1] = auth.uid()::text
    or auth.uid() = 'f2f0d265-0996-4519-bf96-1a5a32ff4339'::uuid
  )
);
