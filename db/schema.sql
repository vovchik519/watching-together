-- ФильмСинк. Таблицы лежат в закрытой схеме, наружу торчит только функция public.fs_api,
-- которая работает лишь с секретом бэкенда (его хеш хранится в filmsync.config).
create schema if not exists filmsync;
revoke all on schema filmsync from public;

create table filmsync.config (
  id boolean primary key default true check (id),
  secret_hash text not null
);
create table filmsync.rooms (
  id uuid primary key default gen_random_uuid(),
  code_hash text not null unique,
  code_expires timestamptz not null,
  created_at timestamptz not null default now(),
  last_seen timestamptz not null default now()
);
create table filmsync.members (
  id bigint generated always as identity primary key,
  room_id uuid not null references filmsync.rooms on delete cascade,
  token_hash text not null unique,
  name text not null,
  states jsonb not null default '[]',
  seen_at timestamptz not null default now()
);
create index on filmsync.members (room_id);
create table filmsync.events (
  id bigint generated always as identity primary key,
  room_id uuid not null references filmsync.rooms on delete cascade,
  member_id bigint not null,
  body jsonb not null,
  created_at timestamptz not null default now()
);
create index on filmsync.events (room_id, id);
create table filmsync.limits (
  key text primary key,
  win_start timestamptz not null,
  hits int not null
);

alter table filmsync.config enable row level security;
alter table filmsync.rooms enable row level security;
alter table filmsync.members enable row level security;
alter table filmsync.events enable row level security;
alter table filmsync.limits enable row level security;

-- Счётчик запросов в окне. false = лимит превышен.
create function filmsync.hit(p_key text, p_max int, p_seconds int) returns boolean
language sql set search_path = '' as $$
  insert into filmsync.limits as l (key, win_start, hits) values (p_key, clock_timestamp(), 1)
  on conflict (key) do update set
    hits = case when l.win_start < clock_timestamp() - make_interval(secs => p_seconds) then 1 else l.hits + 1 end,
    win_start = case when l.win_start < clock_timestamp() - make_interval(secs => p_seconds) then clock_timestamp() else l.win_start end
  returning hits <= p_max
$$;

create function public.fs_api(p_secret text, p_action text, p_ip text, p_data jsonb) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare
  m filmsync.members%rowtype;
  v_room uuid;
  v_now_ms bigint := floor(extract(epoch from clock_timestamp()) * 1000);
  v_after bigint;
  v_last bigint;
begin
  if not exists (select 1 from filmsync.config
                 where secret_hash = encode(sha256(convert_to(p_secret, 'UTF8')), 'hex')) then
    return jsonb_build_object('error', 'forbidden');
  end if;
  if octet_length(p_data::text) > 12000 then
    return jsonb_build_object('error', 'bad_request');
  end if;

  if p_action = 'create' then
    if not filmsync.hit('create:' || p_ip, 5, 600) or not filmsync.hit('create:all', 200, 600) then
      return jsonb_build_object('error', 'rate_limited');
    end if;
    delete from filmsync.rooms where last_seen < now() - interval '6 hours';
    delete from filmsync.limits where win_start < now() - interval '1 day';
    insert into filmsync.rooms (code_hash, code_expires)
      values (p_data->>'code_hash', now() + interval '5 minutes') returning id into v_room;
    insert into filmsync.members (room_id, token_hash, name)
      values (v_room, p_data->>'token_hash', left(p_data->>'name', 32));
    return jsonb_build_object('expiresIn', 300);
  end if;

  if p_action = 'join' then
    if not filmsync.hit('join:' || p_ip, 10, 60) then
      return jsonb_build_object('error', 'rate_limited');
    end if;
    select id into v_room from filmsync.rooms
      where code_hash = p_data->>'code_hash' and code_expires > now() for update;
    if v_room is null then
      return jsonb_build_object('error', 'bad_code');
    end if;
    if (select count(*) from filmsync.members where room_id = v_room and seen_at > now() - interval '60 seconds') >= 10
       or (select count(*) from filmsync.members where room_id = v_room) >= 50 then
      return jsonb_build_object('error', 'room_full');
    end if;
    insert into filmsync.members (room_id, token_hash, name)
      values (v_room, p_data->>'token_hash', left(p_data->>'name', 32));
    return '{}'::jsonb;
  end if;

  -- остальное только для участников комнаты
  select * into m from filmsync.members where token_hash = p_data->>'token_hash';
  if not found then
    if not filmsync.hit('bad:' || p_ip, 30, 60) then
      return jsonb_build_object('error', 'rate_limited');
    end if;
    return jsonb_build_object('error', 'unauthorized');
  end if;

  if p_action = 'invite' then
    if not filmsync.hit('invite:' || m.id, 5, 600) then
      return jsonb_build_object('error', 'rate_limited');
    end if;
    update filmsync.rooms set code_hash = p_data->>'code_hash', code_expires = now() + interval '5 minutes'
      where id = m.room_id;
    return jsonb_build_object('expiresIn', 300);
  end if;

  if p_action = 'leave' then
    delete from filmsync.members where id = m.id;
    delete from filmsync.rooms r where r.id = m.room_id
      and not exists (select 1 from filmsync.members where room_id = r.id);
    return '{}'::jsonb;
  end if;

  if p_action = 'sync' then
    if not filmsync.hit('sync:' || m.id, 40, 10) then
      return jsonb_build_object('error', 'rate_limited');
    end if;
    -- блокировка комнаты: номера событий видны строго по порядку
    update filmsync.rooms set last_seen = now() where id = m.room_id;

    update filmsync.members set seen_at = now(), states = coalesce((
      select jsonb_agg((s - 'age') || jsonb_build_object('at', v_now_ms - coalesce((s->>'age')::numeric, 0)::bigint))
      from jsonb_array_elements(p_data->'states') s), '[]'::jsonb)
    where id = m.id;

    delete from filmsync.events where room_id = m.room_id and created_at < now() - interval '15 seconds';
    insert into filmsync.events (room_id, member_id, body)
      select m.room_id, m.id, e from jsonb_array_elements(p_data->'events') with ordinality x(e, n)
      where n <= 5 order by n;

    v_after := (p_data->>'after')::bigint;
    select greatest(coalesce(max(id), 0), coalesce(v_after, 0)) into v_last
      from filmsync.events where room_id = m.room_id;

    return jsonb_build_object(
      'you', m.id,
      'last', v_last,
      'members', (select jsonb_agg(jsonb_build_object('id', id, 'name', name) order by id)
                  from filmsync.members where room_id = m.room_id and seen_at > now() - interval '15 seconds'),
      'states', coalesce((
        select jsonb_agg((s - 'at') || jsonb_build_object('from', o.id, 'age', greatest(0, v_now_ms - (s->>'at')::bigint)))
        from filmsync.members o, jsonb_array_elements(o.states) s
        where o.room_id = m.room_id and o.id <> m.id and o.seen_at > now() - interval '15 seconds'), '[]'::jsonb),
      'events', coalesce((
        select jsonb_agg(body || jsonb_build_object('from', member_id,
                 'age', floor(extract(epoch from clock_timestamp() - created_at) * 1000)) order by id)
        from filmsync.events
        where room_id = m.room_id and member_id <> m.id and id > v_after
          and created_at > now() - interval '10 seconds'), '[]'::jsonb));
  end if;

  return jsonb_build_object('error', 'bad_request');
end
$$;

revoke all on function public.fs_api(text, text, text, jsonb) from public, anon, authenticated;
grant execute on function public.fs_api(text, text, text, jsonb) to anon;
