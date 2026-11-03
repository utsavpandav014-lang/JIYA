-- Remove an active investor strategy from a chosen business date without
-- touching trades/FIFO or rewriting completed earlier months.
create or replace function private.delete_investor_allocation(
  p_user text,
  p_password text,
  p_allocation_id text,
  p_effective_to timestamptz
) returns jsonb
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
declare
  v_admin_id text;
  v_target public.investor_allocations%rowtype;
  v_investor public.clients%rowtype;
  v_strategy public.clients%rowtype;
  v_closed jsonb := null;
begin
  if not private.is_jiya_admin(p_user,p_password) then raise exception 'Admin verification failed'; end if;
  if p_effective_to is null then raise exception 'Removal date is required'; end if;
  if p_effective_to>now()+interval '5 minutes' then raise exception 'Removal date cannot be in the future'; end if;
  if p_user <> 'JIYA' then
    select id into v_admin_id from public.admins where username=p_user and password=p_password limit 1;
  end if;

  select * into v_target from public.investor_allocations where id=p_allocation_id for update;
  if v_target.id is null then raise exception 'Allocation was not found'; end if;
  if v_target.status='closed' or v_target."effectiveTo" is not null then raise exception 'Only an active strategy can be removed'; end if;

  select * into v_investor from public.clients where id=v_target."investorClientId";
  select * into v_strategy from public.clients where id=v_target."strategyClientId";
  if p_user <> 'JIYA' and (v_investor."adminId" is distinct from v_admin_id or v_strategy."adminId" is distinct from v_admin_id) then
    raise exception 'Allocation is outside your client access';
  end if;

  -- If the cutoff is on/before the allocation's own start, no economic period
  -- remains. Otherwise retain its earlier history and close it at midnight IST.
  if p_effective_to<=v_target."effectiveFrom" then
    delete from public.investor_allocations where id=v_target.id;
    return jsonb_build_object('deletedId',v_target.id,'closed',null,'effectiveTo',p_effective_to);
  end if;

  update public.investor_allocations set "effectiveTo"=p_effective_to,status='closed'
  where id=v_target.id returning to_jsonb(investor_allocations.*) into v_closed;
  return jsonb_build_object('deletedId',null,'closed',v_closed,'effectiveTo',p_effective_to);
end;
$$;

revoke all on function private.delete_investor_allocation(text,text,text,timestamptz) from public,anon;
create or replace function public.delete_investor_allocation(p_user text,p_password text,p_allocation_id text,p_effective_to timestamptz)
returns jsonb language sql security invoker set search_path=pg_catalog,public as $$
  select private.delete_investor_allocation(p_user,p_password,p_allocation_id,p_effective_to)
$$;
revoke all on function public.delete_investor_allocation(text,text,text,timestamptz) from public;
grant usage on schema private to anon;
grant execute on function private.delete_investor_allocation(text,text,text,timestamptz) to anon;
grant execute on function public.delete_investor_allocation(text,text,text,timestamptz) to anon;
