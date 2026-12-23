-- Caucasus Transfer & Tour: secure customer order links and automatic offer selection.
-- Apply this file in Supabase SQL Editor AFTER supabase/driver-offers.sql.
-- Customer access uses a 256-bit random bearer token. Only its SHA-256 hash is stored.

create extension if not exists pgcrypto with schema extensions;

create table if not exists public.customer_order_access (
  order_id bigint primary key references public.orders(id) on delete cascade,
  token_hash bytea not null unique,
  created_at timestamptz not null default now()
);

alter table public.customer_order_access enable row level security;
revoke all on public.customer_order_access from anon, authenticated, public;

create or replace function public.create_customer_order(
  p_token text,
  p_customer_phone text,
  p_from_location text,
  p_to_location text,
  p_travel_date date,
  p_travel_time time,
  p_passengers integer,
  p_vehicle text,
  p_price numeric default null,
  p_notes text default null
)
returns bigint
language plpgsql
security definer
set search_path = public, extensions, pg_temp
as $$
declare
  v_order_id bigint;
begin
  if p_token is null or p_token !~ '^[0-9a-f]{64}$' then
    raise exception 'Invalid customer access token';
  end if;
  if coalesce(length(trim(p_customer_phone)), 0) < 5
     or coalesce(length(trim(p_from_location)), 0) = 0
     or coalesce(length(trim(p_to_location)), 0) = 0
     or p_passengers < 1 then
    raise exception 'Required order details are missing';
  end if;

  insert into public.orders (
    customer_phone, from_location, to_location, travel_date, travel_time,
    passengers, vehicle, price, notes, status
  ) values (
    trim(p_customer_phone), trim(p_from_location), trim(p_to_location),
    p_travel_date, p_travel_time, p_passengers, trim(p_vehicle),
    p_price, nullif(trim(coalesce(p_notes, '')), ''), 'open'
  )
  returning id into v_order_id;

  insert into public.customer_order_access(order_id, token_hash)
  values (
    v_order_id,
    extensions.digest(convert_to(lower(p_token), 'UTF8'), 'sha256')
  );

  return v_order_id;
end;
$$;

create or replace function public.get_customer_order_by_token(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions, pg_temp
as $$
declare
  v_order public.orders%rowtype;
  v_order_id bigint;
  v_offers jsonb;
  v_selected_driver jsonb := null;
begin
  if p_token is null or p_token !~ '^[0-9a-f]{64}$' then
    raise exception 'Invalid or expired order link';
  end if;

  select a.order_id into v_order_id
  from public.customer_order_access a
  where a.token_hash = extensions.digest(convert_to(lower(p_token), 'UTF8'), 'sha256');

  if v_order_id is null then
    raise exception 'Order link not found';
  end if;

  select * into v_order from public.orders where id = v_order_id;
  if not found then raise exception 'Order not found'; end if;

  select coalesce(jsonb_agg(
    jsonb_build_object(
      'id', f.id,
      'price', f.price,
      'message', f.message,
      'status', f.status,
      'created_at', f.created_at,
      'driver_name', d.name,
      'car', d.car,
      'seats', d.seats
    ) order by f.price asc, f.created_at asc
  ), '[]'::jsonb)
  into v_offers
  from public.offers f
  join public.drivers d on d.id = f.driver_id
  where f.order_id = v_order_id
    and f.status in ('pending', 'accepted');

  if v_order.assigned_driver_id is not null then
    select jsonb_build_object(
      'name', d.name,
      'car', d.car,
      'phone', d.phone
    ) into v_selected_driver
    from public.drivers d
    where d.id = v_order.assigned_driver_id;
  end if;

  return jsonb_build_object(
    'order', jsonb_build_object(
      'id', v_order.id,
      'from_location', v_order.from_location,
      'to_location', v_order.to_location,
      'travel_date', v_order.travel_date,
      'travel_time', v_order.travel_time,
      'passengers', v_order.passengers,
      'vehicle', v_order.vehicle,
      'price', v_order.price,
      'notes', v_order.notes,
      'status', v_order.status
    ),
    'offers', v_offers,
    'selected_driver', v_selected_driver
  );
end;
$$;

create or replace function public.accept_customer_offer(
  p_token text,
  p_offer_id bigint
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions, pg_temp
as $$
declare
  v_order_id bigint;
  v_order public.orders%rowtype;
  v_driver_id bigint;
begin
  if p_token is null or p_token !~ '^[0-9a-f]{64}$' then
    raise exception 'Invalid or expired order link';
  end if;

  select a.order_id into v_order_id
  from public.customer_order_access a
  where a.token_hash = extensions.digest(convert_to(lower(p_token), 'UTF8'), 'sha256');
  if v_order_id is null then raise exception 'Order link not found'; end if;

  select * into v_order
  from public.orders
  where id = v_order_id
  for update;
  if not found then raise exception 'Order not found'; end if;
  if v_order.assigned_driver_id is not null or v_order.status <> 'open' then
    raise exception 'This order has already been assigned or closed';
  end if;

  select f.driver_id into v_driver_id
  from public.offers f
  where f.id = p_offer_id
    and f.order_id = v_order_id
    and f.status = 'pending'
  for update;
  if v_driver_id is null then raise exception 'This offer is no longer available'; end if;

  update public.orders
  set assigned_driver_id = v_driver_id,
      assigned_at = now(),
      status = 'assigned'
  where id = v_order_id;

  update public.offers
  set status = case when id = p_offer_id then 'accepted' else 'rejected' end,
      updated_at = now()
  where order_id = v_order_id and status = 'pending';

  return public.get_customer_order_by_token(p_token);
end;
$$;

create or replace function public.get_driver_customer_contact(p_order_id bigint)
returns text
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_phone text;
begin
  if auth.uid() is null then raise exception 'Authentication required'; end if;

  select o.customer_phone into v_phone
  from public.orders o
  join public.drivers d on d.id = o.assigned_driver_id
  where o.id = p_order_id
    and d.user_id = auth.uid()
    and d.approved = true
    and d.status = 'approved';

  if v_phone is null then
    raise exception 'Contact is available only to the approved driver assigned to this order';
  end if;
  return v_phone;
end;
$$;

revoke all on function public.create_customer_order(text,text,text,text,date,time,integer,text,numeric,text) from public;
revoke all on function public.get_customer_order_by_token(text) from public;
revoke all on function public.accept_customer_offer(text,bigint) from public;
revoke all on function public.get_driver_customer_contact(bigint) from public;

grant execute on function public.create_customer_order(text,text,text,text,date,time,integer,text,numeric,text) to anon, authenticated;
grant execute on function public.get_customer_order_by_token(text) to anon, authenticated;
grant execute on function public.accept_customer_offer(text,bigint) to anon, authenticated;
grant execute on function public.get_driver_customer_contact(bigint) to authenticated;
