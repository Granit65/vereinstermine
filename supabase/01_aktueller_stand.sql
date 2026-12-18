-- Vereinstermine: Datenbank-Regeln, wie sie am 14.12.2026 in Supabase eingerichtet waren.
-- Danach wurden 02_verschaerfung.sql und 03_pin_sperre.sql eingespielt; zusammen ergeben alle den aktuellen Stand.
-- Nur zur Dokumentation und als Sicherung. Die Codes (Vereinscode, Vorstands-PIN) stehen
-- NICHT hier, sie liegen nur in der Tabelle vt_settings in Supabase.
--
-- Prinzip: Die Tabellen sind von außen komplett gesperrt (Row Level Security an, keine Policies,
-- keine Rechte für anon/authenticated). Die App kommt nur über vier Funktionen (RPCs) an die
-- Daten. Jede prüft zuerst serverseitig den Vereinscode und ggf. die Vorstands-PIN.

create table if not exists public.vt_docs (
  path       text primary key,              -- z. B. events/abc, tasks/xyz, members/123, config/club
  data       jsonb not null,
  updated_at timestamptz not null default now()
);
create table if not exists public.vt_settings (
  k text primary key,                       -- 'club_code' und 'admin_code'
  v text not null
);
alter table public.vt_docs     enable row level security;
alter table public.vt_settings enable row level security;
-- Absichtlich KEINE Policies: niemand darf direkt lesen oder schreiben.

-- Rolle bestimmen: null = falscher Vereinscode, 'member' oder 'admin'
create or replace function public.vt_role(p_code text, p_admin text)
 returns text language sql stable security definer set search_path to 'public'
as $function$
  select case
    when p_code is null or p_code <> (select v from vt_settings where k = 'club_code') then null
    when coalesce(p_admin, '') <> '' and p_admin = (select v from vt_settings where k = 'admin_code') then 'admin'
    else 'member'
  end
$function$;
revoke all on function public.vt_role(text, text) from public, anon, authenticated;

-- Alles laden
create or replace function public.app_load(p_code text, p_admin text default '')
 returns jsonb language plpgsql security definer set search_path to 'public'
as $function$
declare r text := vt_role(p_code, p_admin);
begin
  if r is null then
    perform pg_sleep(1);
    raise exception 'Falscher Vereinscode' using errcode = '28000';
  end if;
  return jsonb_build_object(
    'role', r,
    'docs', coalesce((select jsonb_agg(jsonb_build_object('path', path, 'data', data)) from vt_docs), '[]'::jsonb)
  );
end $function$;

-- Speichern
create or replace function public.app_put(p_code text, p_admin text, p_path text, p_data jsonb)
 returns void language plpgsql security definer set search_path to 'public'
as $function$
declare r text := vt_role(p_code, p_admin);
begin
  if r is null then perform pg_sleep(1); raise exception 'Falscher Vereinscode' using errcode = '28000'; end if;
  if p_path !~ '^(events|tasks|members|config)/[A-Za-z0-9_-]{1,64}$' then raise exception 'Ungültiger Pfad'; end if;
  if (p_path like 'events/%' or p_path like 'config/%') and r <> 'admin' then
    raise exception 'Nur der Vorstand darf das' using errcode = '42501';
  end if;
  if octet_length(p_data::text) > 50000 then raise exception 'Eintrag zu groß'; end if;
  if (select count(*) from vt_docs) > 20000 then raise exception 'Datenbank voll'; end if;
  insert into vt_docs (path, data, updated_at) values (p_path, p_data, now())
  on conflict (path) do update set data = excluded.data, updated_at = now();
end $function$;

-- Löschen
create or replace function public.app_del(p_code text, p_admin text, p_path text)
 returns void language plpgsql security definer set search_path to 'public'
as $function$
declare r text := vt_role(p_code, p_admin);
begin
  if r is null then perform pg_sleep(1); raise exception 'Falscher Vereinscode' using errcode = '28000'; end if;
  if p_path not like 'tasks/%' and r <> 'admin' then
    raise exception 'Nur der Vorstand darf das' using errcode = '42501';
  end if;
  delete from vt_docs where path = p_path;
end $function$;

-- Für Aufgabe eintragen / austragen (mit Sperre, damit nicht zwei gleichzeitig dieselbe Aufgabe bekommen)
create or replace function public.app_claim(p_code text, p_admin text, p_task text, p_member text, p_take boolean)
 returns jsonb language plpgsql security definer set search_path to 'public'
as $function$
declare
  r    text := vt_role(p_code, p_admin);
  d    jsonb;
  lst  jsonb;
  need int;
begin
  if r is null then perform pg_sleep(1); raise exception 'Falscher Vereinscode' using errcode = '28000'; end if;
  if p_task !~ '^[A-Za-z0-9_-]{1,64}$' or p_member !~ '^[A-Za-z0-9_-]{1,64}$' then raise exception 'Ungültige Anfrage'; end if;

  select data into d from vt_docs where path = 'tasks/' || p_task for update;
  if d is null then raise exception 'Aufgabe nicht gefunden'; end if;

  lst  := coalesce(d->'whos', case when coalesce(d->>'who', '') <> '' then jsonb_build_array(d->>'who') else '[]'::jsonb end);
  need := case when coalesce(d->>'need', '') ~ '^[0-9]{1,3}$' then greatest(1, (d->>'need')::int) else 1 end;

  if p_take then
    if not (lst ? p_member) then
      if jsonb_array_length(lst) >= need then raise exception 'Schon vergeben'; end if;
      lst := lst || to_jsonb(p_member);
    end if;
  else
    lst := coalesce((select jsonb_agg(x) from jsonb_array_elements(lst) x where x <> to_jsonb(p_member)), '[]'::jsonb);
  end if;

  d := (d - 'who') || jsonb_build_object('whos', lst);
  update vt_docs set data = d, updated_at = now() where path = 'tasks/' || p_task;
  return d;
end $function$;

grant execute on function public.app_load(text, text)                        to anon, authenticated;
grant execute on function public.app_put(text, text, text, jsonb)            to anon, authenticated;
grant execute on function public.app_del(text, text, text)                   to anon, authenticated;
grant execute on function public.app_claim(text, text, text, text, boolean)  to anon, authenticated;
