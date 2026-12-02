-- Driver document metadata permissions
-- Run once in Supabase SQL Editor after driver-documents.sql.
alter table public.drivers enable row level security;
grant select, insert, update on public.drivers to authenticated;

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

drop policy if exists "Admin can update driver approvals" on public.drivers;
create policy "Admin can update driver approvals"
on public.drivers for update to authenticated
using (auth.uid() = 'f2f0d265-0996-4519-bf96-1a5a32ff4339'::uuid)
with check (auth.uid() = 'f2f0d265-0996-4519-bf96-1a5a32ff4339'::uuid);
