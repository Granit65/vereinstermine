-- Sperre bei falscher Vorstands-PIN (Wunsch von Max, 18.12.2026).
-- Ergänzt 01_aktueller_stand.sql und 02_verschaerfung.sql. Ändert nichts an den Daten, nur an den Regeln.
--
-- Regeln:
--   * Pro Gerät 5 falsche PINs, dann 24 Stunden Pause. Danach gibt es wieder 5 Versuche.
--   * Zusätzlich pro Internetanschluss (IP-Adresse) 20 falsche PINs, dann 24 Stunden Pause.
--     Das fängt Angreifer ab, die sich bei jedem Versuch als "neues Gerät" ausgeben.
--   * Während der Pause wird die PIN gar nicht erst geprüft, auch die richtige nicht.
--   * Fehlversuche, die länger als 24 Stunden zurückliegen, verfallen. Eine richtige PIN setzt das Gerät zurück.
--   * Die Geräte-Kennung schickt die App im Kopf jeder Anfrage mit (x-vt-device).
--
-- Wichtig: Ein falscher PIN-Versuch darf nie mit einem Fehler enden, sonst nimmt die Datenbank
-- auch das Mitzählen wieder zurück. Deshalb antworten app_put/app_del/app_claim bei falscher PIN
-- einfach ohne etwas zu tun.

create table if not exists public.vt_pin_fails (
  k         text primary key,               -- 'dev:<Geräte-Kennung>' oder 'ip:<Adresse>'
  n         int not null default 0,         -- Fehlversuche seit dem letzten Zurücksetzen
  last_fail timestamptz not null default now(),
  locked_until timestamptz
);
alter table public.vt_pin_fails enable row level security;
revoke all on table public.vt_pin_fails from public, anon, authenticated;

-- Wer fragt an? (Geräte-Kennung und IP-Adresse aus den Anfrage-Köpfen)
create or replace function public.vt_pin_keys()
 returns text[] language plpgsql stable security definer set search_path to 'public'
as $function$
declare
  h   jsonb := coalesce(nullif(current_setting('request.headers', true), ''), '{}')::jsonb;
  dev text  := left(regexp_replace(coalesce(h->>'x-vt-device', ''), '[^A-Za-z0-9_-]', '', 'g'), 64);
  ip  text  := left(trim(coalesce(h->>'cf-connecting-ip', split_part(h->>'x-forwarded-for', ',', 1), h->>'x-real-ip', '')), 64);
begin
  return array['dev:' || dev, 'ip:' || ip];
end $function$;
revoke all on function public.vt_pin_keys() from public, anon, authenticated;

-- Bis wann ist die PIN-Eingabe für diese Anfrage gesperrt? (null = nicht gesperrt)
create or replace function public.vt_pin_lock()
 returns timestamptz language sql stable security definer set search_path to 'public'
as $function$
  select max(locked_until) from vt_pin_fails where k = any(vt_pin_keys()) and locked_until > now()
$function$;
revoke all on function public.vt_pin_lock() from public, anon, authenticated;

-- Wie viele Versuche hat dieses Gerät noch?
create or replace function public.vt_pin_left()
 returns int language sql stable security definer set search_path to 'public'
as $function$
  select 5 - coalesce((select n from vt_pin_fails
                       where k = (vt_pin_keys())[1] and last_fail > now() - interval '24 hours'), 0)
$function$;
revoke all on function public.vt_pin_left() from public, anon, authenticated;

-- Rolle bestimmen: null = falscher Vereinscode, 'member', 'admin',
-- 'bad' = falsche PIN (wurde gezählt), 'locked' = PIN-Eingabe gerade gesperrt (wurde nicht geprüft)
create or replace function public.vt_role(p_code text, p_admin text)
 returns text language plpgsql volatile security definer set search_path to 'public'
as $function$
declare
  keys text[];
  lim  int;
  i    int;
begin
  if p_code is null or p_code <> (select v from vt_settings where k = 'club_code') then return null; end if;
  if coalesce(p_admin, '') = '' then return 'member'; end if;
  if vt_pin_lock() is not null then return 'locked'; end if;

  keys := vt_pin_keys();
  if p_admin = (select v from vt_settings where k = 'admin_code') then
    delete from vt_pin_fails where k = keys[1];
    return 'admin';
  end if;

  -- Falsche PIN: für Gerät und Anschluss mitzählen
  for i in 1..2 loop
    continue when keys[i] = 'ip:';  -- ohne erkennbare Adresse nicht für alle gemeinsam zählen
    lim := case when i = 1 then 5 else 20 end;
    insert into vt_pin_fails as f (k, n, last_fail) values (keys[i], 1, now())
    on conflict (k) do update set
      n = case when f.last_fail < now() - interval '24 hours' or f.locked_until is not null then 1 else f.n + 1 end,
      last_fail = now(),
      locked_until = null;
    update vt_pin_fails set locked_until = now() + interval '24 hours', n = 0 where k = keys[i] and n >= lim;
  end loop;
  -- Aufräumen: alte Einträge löschen
  delete from vt_pin_fails where last_fail < now() - interval '2 days' and coalesce(locked_until, now()) <= now();
  perform pg_sleep(1);
  return 'bad';
end $function$;
revoke all on function public.vt_role(text, text) from public, anon, authenticated;

-- Alles laden. Bei PIN-Eingabe meldet die App zurück, ob gesperrt ist und wie viele Versuche bleiben.
create or replace function public.app_load(p_code text, p_admin text default '')
 returns jsonb language plpgsql security definer set search_path to 'public'
as $function$
declare
  r   text := vt_role(p_code, p_admin);
  res jsonb;
begin
  if r is null then
    perform pg_sleep(1);
    raise exception 'Falscher Vereinscode' using errcode = '28000';
  end if;
  res := jsonb_build_object(
    'role', case when r = 'admin' then 'admin' else 'member' end,
    'docs', coalesce((select jsonb_agg(jsonb_build_object('path', path, 'data', data)) from vt_docs), '[]'::jsonb)
  );
  if r in ('bad', 'locked') then
    res := res || jsonb_build_object('pin_left', greatest(vt_pin_left(), 0), 'pin_locked_until', vt_pin_lock());
  end if;
  return res;
end $function$;

create or replace function public.app_put(p_code text, p_admin text, p_path text, p_data jsonb)
 returns void language plpgsql security definer set search_path to 'public'
as $function$
declare r text := vt_role(p_code, p_admin);
begin
  if r is null then perform pg_sleep(1); raise exception 'Falscher Vereinscode' using errcode = '28000'; end if;
  if r = 'bad' then return; end if;  -- falsche PIN: gezählt, nichts tun, aber nicht abbrechen
  if p_path !~ '^(events|tasks|members|config)/[A-Za-z0-9_-]{1,64}$' then raise exception 'Ungültiger Pfad'; end if;
  if (p_path like 'events/%' or p_path like 'config/%') and r <> 'admin' then
    raise exception 'Nur der Vorstand darf das' using errcode = '42501';
  end if;
  if p_path like 'tasks/%' and r <> 'admin' and not exists (select 1 from vt_docs where path = p_path) then
    raise exception 'Nur der Vorstand darf Aufgaben anlegen' using errcode = '42501';
  end if;
  if jsonb_typeof(p_data) <> 'object' then raise exception 'Ungültige Daten'; end if;
  if octet_length(p_data::text) > 50000 then raise exception 'Eintrag zu groß'; end if;
  if (select count(*) from vt_docs) > 20000 then raise exception 'Datenbank voll'; end if;
  insert into vt_docs (path, data, updated_at) values (p_path, p_data, now())
  on conflict (path) do update set data = excluded.data, updated_at = now();
end $function$;

create or replace function public.app_del(p_code text, p_admin text, p_path text)
 returns void language plpgsql security definer set search_path to 'public'
as $function$
declare r text := vt_role(p_code, p_admin);
begin
  if r is null then perform pg_sleep(1); raise exception 'Falscher Vereinscode' using errcode = '28000'; end if;
  if r = 'bad' then return; end if;
  if r <> 'admin' then
    raise exception 'Nur der Vorstand darf das' using errcode = '42501';
  end if;
  delete from vt_docs where path = p_path;
end $function$;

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
  if r = 'bad' then return null; end if;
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
