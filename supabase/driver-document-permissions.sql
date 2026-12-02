-- Driver document metadata permissions and secure administrator approval.
-- Apply after driver-documents.sql. This script may be run again safely.

alter table public.drivers enable row level security;
grant select, insert on public.drivers to authenticated;
revoke update on public.drivers from authenticated;
grant update (
  driver_photo_path,
  vehicle_photo_path,
  license_front_path,
  license_back_path,
  vehicle_registration_front_path,
  vehicle_registration_back_path,
  documents_uploaded_at
) on public.drivers to authenticated;

drop policy if exists "Drivers can read own profile" on public.drivers;
create policy "Drivers can read own profile"
on public.drivers for select to authenticated
using (user_id = auth.uid() or auth.uid() = 'f2f0d265-0996-4519-bf96-1a5a32ff4339'::uuid);

drop policy if exists "Drivers can insert own profile" on public.drivers;
create policy "Drivers can insert own profile"
on public.drivers for insert to authenticated
with check (user_id = auth.uid());

drop policy if exists "Drivers can update own document metadata" on public.drivers;
create policy "Drivers can update own document metadata"
on public.drivers for update to authenticated
using (user_id = auth.uid())
with check (user_id = auth.uid());

drop policy if exists "Admin can read driver profiles" on public.drivers;
create policy "Admin can read driver profiles"
on public.drivers for select to authenticated
using (auth.uid() = 'f2f0d265-0996-4519-bf96-1a5a32ff4339'::uuid);

-- Approval is only possible through the checked SECURITY DEFINER function below.
drop policy if exists "Admin can update driver approvals" on public.drivers;

create or replace function public.admin_set_driver_status(
  p_driver_id bigint,
  p_status text
)
returns void
language plpgsql
security definer
set search_path = public, pg_temp
as $$
begin
  if auth.uid() is distinct from 'f2f0d265-0996-4519-bf96-1a5a32ff4339'::uuid then
    raise exception 'Not authorized';
  end if;

  if p_status not in ('approved', 'rejected', 'pending') then
    raise exception 'Invalid driver status';
  end if;

  update public.drivers
  set status = p_status,
      approved = (p_status = 'approved')
  where id = p_driver_id;

  if not found then
    raise exception 'Driver not found';
  end if;
end;
$$;

revoke all on function public.admin_set_driver_status(bigint, text) from public;
grant execute on function public.admin_set_driver_status(bigint, text) to authenticated;

-- Allow a driver to replace their own uploaded document at the same private path.
drop policy if exists "Drivers and admin update driver documents" on storage.objects;
create policy "Drivers and admin update driver documents"
on storage.objects for update to authenticated
using (
  bucket_id = 'driver-documents'
  and (
    (storage.foldername(name))[1] = auth.uid()::text
    or auth.uid() = 'f2f0d265-0996-4519-bf96-1a5a32ff4339'::uuid
  )
)
with check (
  bucket_id = 'driver-documents'
  and (
    (storage.foldername(name))[1] = auth.uid()::text
    or auth.uid() = 'f2f0d265-0996-4519-bf96-1a5a32ff4339'::uuid
  )
);
