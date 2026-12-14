-- Verschärfung der Regeln, mit Freigabe von Max am 14.12.2026 in Supabase eingespielt
-- (Migration "sicherheit_verschaerfung"). Ersetzt die gleichnamigen Funktionen aus 01_aktueller_stand.sql.
-- Ändert nichts an den Daten, nur an den Regeln.

-- 1) Falsche Vorstands-PIN: 1 Sekunde Wartezeit, damit niemand viele PINs schnell durchprobieren kann.
--    (Beim falschen Vereinscode gibt es diese Bremse schon.)
create or replace function public.app_load(p_code text, p_admin text default '')
 returns jsonb language plpgsql security definer set search_path to 'public'
as $function$
declare r text := vt_role(p_code, p_admin);
begin
  if r is null then
    perform pg_sleep(1);
    raise exception 'Falscher Vereinscode' using errcode = '28000';
  end if;
  if coalesce(p_admin, '') <> '' and r <> 'admin' then perform pg_sleep(1); end if;
  return jsonb_build_object(
    'role', r,
    'docs', coalesce((select jsonb_agg(jsonb_build_object('path', path, 'data', data)) from vt_docs), '[]'::jsonb)
  );
end $function$;

-- 2) Aufgaben anlegen und löschen nur noch für den Vorstand (so zeigt es die App ohnehin an).
--    Mitglieder dürfen bestehende Aufgaben weiter abhaken und bearbeiten.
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
  if r <> 'admin' then
    raise exception 'Nur der Vorstand darf das' using errcode = '42501';
  end if;
  delete from vt_docs where path = p_path;
end $function$;

-- 3) Interne Hilfsfunktion von Supabase (schaltet RLS bei neuen Tabellen automatisch an)
--    soll nicht über die Internet-Schnittstelle aufrufbar sein.
revoke execute on function public.rls_auto_enable() from public, anon, authenticated;
