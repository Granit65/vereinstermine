-- Vereinstermine: Datenbank-Regeln, so wie sie in Supabase eingerichtet sind (Stand 18.12.2026).
-- Eine einzige Datei für alles. Sie lässt sich jederzeit erneut ausführen (create or replace / if not exists),
-- ändert dabei nie die Daten, nur die Regeln. Dient als Dokumentation und als Sicherung.
-- Die Codes (Vereinscode, Vorstands-PIN) stehen NICHT hier, sie liegen nur in der Tabelle vt_settings.
--
-- Prinzip: Die Tabellen sind von außen komplett gesperrt (Row Level Security an, keine Policies,
-- keine Rechte für anon/authenticated). Die App kommt nur über vier Funktionen (RPCs) an die Daten.
-- Jede prüft zuerst serverseitig den Vereinscode und ggf. die Vorstands-PIN.
--
-- Sperre bei falschen Eingaben (gilt gleich für Vereinscode und Vorstands-PIN, je mit eigenem Zähler):
--   * Pro Gerät 5 falsche Eingaben, dann 24 Stunden Pause. Danach gibt es wieder 5 Versuche.
--   * Zusätzlich pro Internetanschluss (IP-Adresse) 20 falsche Eingaben, dann 24 Stunden Pause.
--     Das fängt Angreifer ab, die sich bei jedem Versuch als "neues Gerät" ausgeben.
--   * Während der Pause wird gar nicht erst geprüft, auch der richtige Code nicht.
--   * Fehlversuche, die länger als 24 Stunden zurückliegen, verfallen. Eine richtige Eingabe setzt das Gerät zurück.
--   * Die Geräte-Kennung schickt die App im Kopf jeder Anfrage mit (x-vt-device).
--
-- Wichtig: Eine falsche Eingabe darf nie mit einem Fehler enden, sonst nimmt die Datenbank auch das
-- Mitzählen wieder zurück. Deshalb antworten die Funktionen bei falschem Code oder falscher PIN
-- einfach ohne etwas zu tun (app_load meldet zusätzlich, wie viele Versuche bleiben).

create table if not exists public.vt_docs (
  path       text primary key,              -- z. B. events/abc, tasks/xyz, members/123, config/club
  data       jsonb not null,
  updated_at timestamptz not null default now()
);
create table if not exists public.vt_settings (
  k text primary key,                       -- 'club_code' und 'admin_code'
  v text not null
);
-- Fehlversuche. Schlüssel: 'dev:<Gerät>' / 'ip:<Adresse>' für die PIN, 'cdev:<Gerät>' / 'cip:<Adresse>' für den Vereinscode
create table if not exists public.vt_pin_fails (
  k            text primary key,
  n            int not null default 0,      -- Fehlversuche seit dem letzten Zurücksetzen
  last_fail    timestamptz not null default now(),
  locked_until timestamptz
);
alter table public.vt_docs      enable row level security;
alter table public.vt_settings  enable row level security;
alter table public.vt_pin_fails enable row level security;
-- Absichtlich KEINE Policies: niemand darf direkt lesen oder schreiben.
revoke all on table public.vt_pin_fails from public, anon, authenticated;

-- Alte Hilfsfunktionen aus der ersten Fassung der PIN-Sperre (ersetzt durch vt_fail_keys, vt_lock, vt_left, vt_fail)
drop function if exists public.vt_pin_keys();
drop function if exists public.vt_pin_lock();
drop function if exists public.vt_pin_left();

-- Wer fragt an? kind = 'pin' oder 'code'
create or replace function public.vt_fail_keys(kind text)
 returns text[] language plpgsql stable security definer set search_path to 'public'
as $function$
declare
  h   jsonb := coalesce(nullif(current_setting('request.headers', true), ''), '{}')::jsonb;
  dev text  := left(regexp_replace(coalesce(h->>'x-vt-device', ''), '[^A-Za-z0-9_-]', '', 'g'), 64);
  ip  text  := left(trim(coalesce(h->>'cf-connecting-ip', split_part(h->>'x-forwarded-for', ',', 1), h->>'x-real-ip', '')), 64);
  p   text  := case when kind = 'code' then 'c' else '' end;
begin
  return array[p || 'dev:' || dev, p || 'ip:' || ip];
end $function$;

-- Bis wann ist die Eingabe für diese Anfrage gesperrt? (null = nicht gesperrt)
create or replace function public.vt_lock(kind text)
 returns timestamptz language sql stable security definer set search_path to 'public'
as $function$
  select max(locked_until) from vt_pin_fails where k = any(vt_fail_keys(kind)) and locked_until > now()
$function$;

-- Wie viele Versuche hat dieses Gerät noch?
create or replace function public.vt_left(kind text)
 returns int language sql stable security definer set search_path to 'public'
as $function$
  select 5 - coalesce((select n from vt_pin_fails
                       where k = (vt_fail_keys(kind))[1] and last_fail > now() - interval '24 hours'), 0)
$function$;

-- Falsche Eingabe für Gerät und Anschluss mitzählen, bei Erreichen der Grenze sperren
create or replace function public.vt_fail(kind text)
 returns void language plpgsql volatile security definer set search_path to 'public'
as $function$
declare
  keys text[] := vt_fail_keys(kind);
  lim  int;
  i    int;
begin
  for i in 1..2 loop
    continue when keys[i] in ('ip:', 'cip:');  -- ohne erkennbare Adresse nicht für alle gemeinsam zählen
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
end $function$;

-- Rolle bestimmen:
--   'code_bad'    falscher Vereinscode (wurde gezählt)      'code_locked' Code-Eingabe gerade gesperrt (nicht geprüft)
--   'pin_bad'     falsche PIN (wurde gezählt)               'pin_locked'  PIN-Eingabe gerade gesperrt (nicht geprüft)
--   'member' oder 'admin'
create or replace function public.vt_role(p_code text, p_admin text)
 returns text language plpgsql volatile security definer set search_path to 'public'
as $function$
begin
  if vt_lock('code') is not null then return 'code_locked'; end if;
  if p_code is null or p_code <> (select v from vt_settings where k = 'club_code') then
    perform vt_fail('code');
    return 'code_bad';
  end if;
  delete from vt_pin_fails where k = (vt_fail_keys('code'))[1];
  if coalesce(p_admin, '') = '' then return 'member'; end if;
  if vt_lock('pin') is not null then return 'pin_locked'; end if;
  if p_admin = (select v from vt_settings where k = 'admin_code') then
    delete from vt_pin_fails where k = (vt_fail_keys('pin'))[1];
    return 'admin';
  end if;
  perform vt_fail('pin');
  return 'pin_bad';
end $function$;
revoke all on function public.vt_fail_keys(text), public.vt_lock(text), public.vt_left(text),
  public.vt_fail(text), public.vt_role(text, text) from public, anon, authenticated;

-- Alles laden. Bei falscher Eingabe meldet die App zurück, ob gesperrt ist und wie viele Versuche bleiben.
create or replace function public.app_load(p_code text, p_admin text default '')
 returns jsonb language plpgsql security definer set search_path to 'public'
as $function$
declare
  r   text := vt_role(p_code, p_admin);
  res jsonb;
begin
  if r in ('code_bad', 'code_locked') then
    return jsonb_build_object('role', 'none', 'code_left', greatest(vt_left('code'), 0), 'code_locked_until', vt_lock('code'));
  end if;
  res := jsonb_build_object(
    'role', case when r = 'admin' then 'admin' else 'member' end,
    -- Entwürfe (draft = true) bekommen nur Vorstandsmitglieder zu sehen
    'docs', coalesce((select jsonb_agg(jsonb_build_object('path', path, 'data', data)) from vt_docs
                      where r = 'admin' or not (path like 'tasks/%' and coalesce(data->>'draft', '') = 'true')), '[]'::jsonb)
  );
  if r in ('pin_bad', 'pin_locked') then
    res := res || jsonb_build_object('pin_left', greatest(vt_left('pin'), 0), 'pin_locked_until', vt_lock('pin'));
  end if;
  return res;
end $function$;

-- Speichern: Aufgaben anlegen nur der Vorstand, bestehende Aufgaben bearbeiten darf jedes Mitglied
create or replace function public.app_put(p_code text, p_admin text, p_path text, p_data jsonb)
 returns void language plpgsql security definer set search_path to 'public'
as $function$
declare r text := vt_role(p_code, p_admin);
begin
  if r in ('code_bad', 'code_locked', 'pin_bad', 'pin_locked') then return; end if;  -- gezählt, nichts tun, aber nicht abbrechen
  if p_path !~ '^(events|tasks|members|config)/[A-Za-z0-9_-]{1,64}$' then raise exception 'Ungültiger Pfad'; end if;
  if (p_path like 'events/%' or p_path like 'config/%') and r <> 'admin' then
    raise exception 'Nur der Vorstand darf das' using errcode = '42501';
  end if;
  if p_path like 'tasks/%' and r <> 'admin' then
    if not exists (select 1 from vt_docs where path = p_path) then
      raise exception 'Nur der Vorstand darf Aufgaben anlegen' using errcode = '42501';
    end if;
    -- Entwürfe nicht ändern, und keine Aufgabe zum Entwurf machen
    if exists (select 1 from vt_docs where path = p_path and coalesce(data->>'draft', '') = 'true')
       or coalesce(p_data->>'draft', '') = 'true' then
      raise exception 'Nur der Vorstand darf das' using errcode = '42501';
    end if;
  end if;
  if jsonb_typeof(p_data) <> 'object' then raise exception 'Ungültige Daten'; end if;
  if octet_length(p_data::text) > 50000 then raise exception 'Eintrag zu groß'; end if;
  if (select count(*) from vt_docs) > 20000 then raise exception 'Datenbank voll'; end if;
  insert into vt_docs (path, data, updated_at) values (p_path, p_data, now())
  on conflict (path) do update set data = excluded.data, updated_at = now();
end $function$;

-- Löschen: nur der Vorstand
create or replace function public.app_del(p_code text, p_admin text, p_path text)
 returns void language plpgsql security definer set search_path to 'public'
as $function$
declare r text := vt_role(p_code, p_admin);
begin
  if r in ('code_bad', 'code_locked', 'pin_bad', 'pin_locked') then return; end if;
  if r <> 'admin' then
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
  if r in ('code_bad', 'code_locked', 'pin_bad', 'pin_locked') then return null; end if;
  if p_task !~ '^[A-Za-z0-9_-]{1,64}$' or p_member !~ '^[A-Za-z0-9_-]{1,64}$' then raise exception 'Ungültige Anfrage'; end if;

  select data into d from vt_docs where path = 'tasks/' || p_task for update;
  if d is null or (r <> 'admin' and coalesce(d->>'draft', '') = 'true') then raise exception 'Aufgabe nicht gefunden'; end if;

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

-- Interne Hilfsfunktion von Supabase (schaltet RLS bei neuen Tabellen automatisch an), nicht von außen aufrufbar
do $$ begin
  if to_regprocedure('public.rls_auto_enable()') is not null then
    revoke execute on function public.rls_auto_enable() from public, anon, authenticated;
  end if;
end $$;
