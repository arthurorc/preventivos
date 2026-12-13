-- activar_cuenta v2: si el correo autorizado aún no tiene usuario en auth.users, lo crea (sin mandar correos)
create or replace function activar_cuenta(p_email text, p_codigo text, p_pass text) returns boolean
language plpgsql security definer set search_path = public, extensions as $$
declare inv invitaciones; uid uuid;
begin
  if length(coalesce(p_pass, '')) < 8 then raise exception 'La contraseña debe tener al menos 8 caracteres'; end if;
  select * into inv from invitaciones where email = lower(trim(p_email));
  if inv.email is null or inv.vence < now() or inv.codigo_hash = 'usado'
     or inv.codigo_hash <> crypt(upper(trim(p_codigo)), inv.codigo_hash) then
    perform pg_sleep(1); raise exception 'Código inválido o vencido';
  end if;
  select id into uid from auth.users where lower(email) = inv.email;
  if uid is null then
    uid := gen_random_uuid();
    insert into auth.users (instance_id, id, aud, role, email, encrypted_password, email_confirmed_at,
                            raw_app_meta_data, raw_user_meta_data, created_at, updated_at,
                            confirmation_token, recovery_token, email_change_token_new, email_change)
    values ('00000000-0000-0000-0000-000000000000', uid, 'authenticated', 'authenticated', inv.email,
            crypt(p_pass, gen_salt('bf')), now(),
            '{"provider":"email","providers":["email"]}'::jsonb, '{}'::jsonb, now(), now(), '', '', '', '');
    insert into auth.identities (id, provider_id, user_id, identity_data, provider, last_sign_in_at, created_at, updated_at)
    values (gen_random_uuid(), uid::text, uid,
            jsonb_build_object('sub', uid::text, 'email', inv.email, 'email_verified', true),
            'email', now(), now(), now());
  else
    update auth.users set encrypted_password = crypt(p_pass, gen_salt('bf')),
           email_confirmed_at = coalesce(email_confirmed_at, now()), updated_at = now()
     where id = uid;
  end if;
  update invitaciones set vence = '2000-01-01', codigo_hash = 'usado' where email = inv.email;
  return true;
end $$;
revoke all on function activar_cuenta(text, text, text) from public;
grant execute on function activar_cuenta(text, text, text) to anon, authenticated;
