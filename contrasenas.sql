-- Entrada con correo y contraseña sin mandar correos: códigos de invitación de un solo uso
create table if not exists invitaciones(
  email text primary key references autorizados(email) on delete cascade,
  codigo_hash text not null, vence timestamptz not null, creada_por text);
alter table invitaciones enable row level security;  -- sin políticas: nadie la lee desde la página

create or replace function generar_invitacion(p_email text) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare c text;
begin
  if not es_autorizado() then raise exception 'No autorizado'; end if;
  if not exists (select 1 from autorizados where email = lower(p_email)) then raise exception 'Ese correo no está en la lista de autorizados'; end if;
  c := upper(substr(translate(encode(gen_random_bytes(12), 'base64'), '+/=0O1lIo', ''), 1, 8));
  insert into invitaciones values (lower(p_email), crypt(c, gen_salt('bf')), now() + interval '48 hours', lower(auth.jwt()->>'email'))
  on conflict (email) do update set codigo_hash = excluded.codigo_hash, vence = excluded.vence, creada_por = excluded.creada_por;
  return c;
end $$;
revoke all on function generar_invitacion(text) from public, anon;
grant execute on function generar_invitacion(text) to authenticated;

create or replace function activar_cuenta(p_email text, p_codigo text, p_pass text) returns boolean
language plpgsql security definer set search_path = public, extensions as $$
declare inv invitaciones; uid uuid;
begin
  if length(coalesce(p_pass, '')) < 8 then raise exception 'La contraseña debe tener al menos 8 caracteres'; end if;
  select * into inv from invitaciones where email = lower(trim(p_email));
  if inv.email is null or inv.vence < now() or inv.codigo_hash <> crypt(upper(trim(p_codigo)), inv.codigo_hash) then
    perform pg_sleep(1); raise exception 'Código inválido o vencido';
  end if;
  select id into uid from auth.users where lower(email) = inv.email;
  if uid is null then raise exception 'Ese correo todavía no tiene cuenta; avisa a Arturo'; end if;
  update auth.users set encrypted_password = crypt(p_pass, gen_salt('bf')),
         email_confirmed_at = coalesce(email_confirmed_at, now()), updated_at = now()
   where id = uid;
  delete from invitaciones where email = inv.email;
  return true;
end $$;
revoke all on function activar_cuenta(text, text, text) from public;
grant execute on function activar_cuenta(text, text, text) to anon, authenticated;
