-- Allow an administrator to revise daily-interest capital/rate from a chosen
-- historical date. Automatic AUTOINT rows are recalculated; manual interest
-- rows are intentionally left unchanged.

create or replace function private.save_daily_interest_setting(
  p_user text,
  p_password text,
  p_client_id text,
  p_capital numeric,
  p_annual_rate numeric,
  p_effective_from date
)
returns jsonb
language plpgsql
security definer
set search_path=pg_catalog,public
as $$
declare
  v_admin_id text;
  v_today date:=((now() at time zone 'Asia/Kolkata')::date);
  v_next_from date;
  v_effective_to date;
  v_active boolean;
  v_row jsonb;
  v_revised integer:=0;
begin
  if not private.is_jiya_admin(p_user,p_password) then
    raise exception 'Admin verification failed';
  end if;
  if p_capital<=0 or p_annual_rate<=0 then
    raise exception 'Capital and annual rate must be greater than zero';
  end if;
  if p_effective_from is null then
    raise exception 'Select an effective-from date';
  end if;
  if p_effective_from>v_today then
    raise exception 'Effective-from date cannot be in the future';
  end if;

  if p_user<>'JIYA' then
    select id into v_admin_id
    from public.admins
    where username=p_user and password=p_password
    limit 1;
  end if;
  if not exists(
    select 1 from public.clients
    where id=p_client_id
      and "accountType"='trading'
      and (p_user='JIYA' or "adminId"=v_admin_id)
  ) then
    raise exception 'Select an accessible trading account';
  end if;

  -- Serialize timeline edits for this client.
  perform 1
  from public.daily_interest_settings
  where "clientId"=p_client_id
  for update;

  select min("effectiveFrom") into v_next_from
  from public.daily_interest_settings
  where "clientId"=p_client_id and "effectiveFrom">p_effective_from;

  -- Replacing a setting on the same date must not leave two periods.
  delete from public.daily_interest_settings
  where "clientId"=p_client_id and "effectiveFrom"=p_effective_from;

  -- Close whichever earlier period previously covered the chosen date.
  update public.daily_interest_settings
  set "effectiveTo"=p_effective_from-1,
      active=false
  where "clientId"=p_client_id
    and "effectiveFrom"<p_effective_from
    and ("effectiveTo" is null or "effectiveTo">=p_effective_from);

  v_effective_to:=case when v_next_from is null then null else v_next_from-1 end;
  v_active:=(v_next_from is null);

  insert into public.daily_interest_settings(
    "clientId",capital,"annualRate","effectiveFrom","effectiveTo",active
  ) values(
    p_client_id,p_capital,p_annual_rate,p_effective_from,v_effective_to,v_active
  )
  returning to_jsonb(daily_interest_settings.*) into v_row;

  -- apply_daily_interest only upserts deterministic AUTOINT_* entries, so
  -- manual interest/brokerage entries remain exactly as entered.
  v_revised:=private.apply_daily_interest(v_today);

  return jsonb_build_object(
    'setting',v_row,
    'effectiveFrom',p_effective_from,
    'revisedThrough',v_today,
    'processedAutomaticRows',v_revised
  );
end
$$;

-- Keep the previous RPC signature compatible with older cached frontends.
create or replace function private.save_daily_interest_setting(
  p_user text,p_password text,p_client_id text,p_capital numeric,p_annual_rate numeric
)
returns jsonb
language sql
security definer
set search_path=pg_catalog,public
as $$
  select private.save_daily_interest_setting(
    p_user,p_password,p_client_id,p_capital,p_annual_rate,
    ((now() at time zone 'Asia/Kolkata')::date)
  )
$$;

create or replace function public.save_daily_interest_setting(
  p_user text,
  p_password text,
  p_client_id text,
  p_capital numeric,
  p_annual_rate numeric,
  p_effective_from date
)
returns jsonb
language sql
security invoker
set search_path=pg_catalog,public
as $$
  select private.save_daily_interest_setting(
    p_user,p_password,p_client_id,p_capital,p_annual_rate,p_effective_from
  )
$$;

revoke all on function private.save_daily_interest_setting(text,text,text,numeric,numeric,date) from public,authenticated;
revoke all on function public.save_daily_interest_setting(text,text,text,numeric,numeric,date) from public,authenticated;
grant execute on function private.save_daily_interest_setting(text,text,text,numeric,numeric,date) to anon;
grant execute on function public.save_daily_interest_setting(text,text,text,numeric,numeric,date) to anon;
