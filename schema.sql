-- Preventivos IMSS Bienestar: tablas, reglas y bitácora (proyecto Supabase APARTE)
create table if not exists autorizados(email text primary key check (email = lower(email)), nombre text not null);
create table if not exists catalogo(id int primary key, data jsonb not null, actualizado timestamptz not null default now());
create table if not exists hechos(id text primary key, d date not null, by_email text, t timestamptz not null default now());
create table if not exists visitas(sitio int primary key, d date not null);
create table if not exists bitacora(n bigserial primary key, tabla text not null, llave text not null, accion text not null,
  antes jsonb, despues jsonb, quien text, cuando timestamptz not null default now());

create or replace function es_autorizado() returns boolean language sql stable security definer set search_path = public as
$$ select exists(select 1 from autorizados where email = lower(coalesce(auth.jwt()->>'email',''))) $$;

-- quién marcó: lo pone la base, no la página
create or replace function poner_autor() returns trigger language plpgsql set search_path = public as
$$ begin
  if auth.jwt()->>'email' is not null then new.by_email := lower(auth.jwt()->>'email'); new.t := now(); end if;
  return new;
end $$;
drop trigger if exists hechos_autor on hechos;
create trigger hechos_autor before insert or update on hechos for each row execute function poner_autor();

-- bitácora de cada marca, quita y fecha de visita
create or replace function registrar() returns trigger language plpgsql security definer set search_path = public as
$$ begin
  insert into bitacora(tabla, llave, accion, antes, despues, quien)
  values (tg_table_name,
          coalesce(to_jsonb(new), to_jsonb(old)) ->> (case when tg_table_name = 'visitas' then 'sitio' else 'id' end),
          tg_op, case when tg_op <> 'INSERT' then to_jsonb(old) end, case when tg_op <> 'DELETE' then to_jsonb(new) end,
          coalesce(lower(auth.jwt()->>'email'), 'sistema'));
  return coalesce(new, old);
end $$;
drop trigger if exists hechos_log on hechos;
create trigger hechos_log after insert or update or delete on hechos for each row execute function registrar();
drop trigger if exists visitas_log on visitas;
create trigger visitas_log after insert or update or delete on visitas for each row execute function registrar();

alter table autorizados enable row level security;
alter table catalogo enable row level security;
alter table hechos enable row level security;
alter table visitas enable row level security;
alter table bitacora enable row level security;

drop policy if exists leer on autorizados;  create policy leer on autorizados for select to authenticated using (es_autorizado());
drop policy if exists leer on catalogo;     create policy leer on catalogo    for select to authenticated using (es_autorizado());
drop policy if exists leer on bitacora;     create policy leer on bitacora    for select to authenticated using (es_autorizado());
drop policy if exists todo on hechos;       create policy todo on hechos  for all to authenticated using (es_autorizado()) with check (es_autorizado());
drop policy if exists todo on visitas;      create policy todo on visitas for all to authenticated using (es_autorizado()) with check (es_autorizado());

-- tiempo real para que el jefe vea los checks al instante
alter table hechos replica identity full;
alter table visitas replica identity full;
do $$ begin
  begin alter publication supabase_realtime add table hechos; exception when duplicate_object then null; end;
  begin alter publication supabase_realtime add table visitas; exception when duplicate_object then null; end;
end $$;
