-- Amigo Secreto Solvexa · Novena 2026
-- Base de datos en Supabase. Pegar completo en SQL Editor y ejecutar (Run).
-- Las tablas quedan cerradas al público (RLS sin políticas): la página solo
-- puede usar la función amigo_api, que valida PIN y clave de administración.

create extension if not exists pgcrypto with schema extensions;

create table if not exists public.participantes (
  correo       text primary key,
  nombre       text not null,
  area         text not null default '',
  gustos       text not null default '',
  santa_robado boolean not null default false,
  pin_hash     text not null,
  fecha        timestamptz not null default now()
);

create table if not exists public.asignaciones (
  correo  text primary key references public.participantes(correo) on delete cascade,
  destino text not null references public.participantes(correo) on delete cascade
);

create table if not exists public.config (
  id           int primary key default 1 check (id = 1),
  abiertas     boolean not null default true,
  sorteado     boolean not null default false,
  fecha_sorteo timestamptz,
  fecha_novena text not null default '',
  clave_admin  text not null
);

insert into public.config (id, clave_admin) values (1, '__CLAVE__')
on conflict (id) do nothing;

alter table public.participantes enable row level security;
alter table public.asignaciones  enable row level security;
alter table public.config        enable row level security;
revoke all on public.participantes, public.asignaciones, public.config from anon, authenticated;

create or replace function public.amigo_api(fn text, args jsonb default '[]'::jsonb)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  c        public.config;
  p        public.participantes;
  q        public.participantes;
  v_correo text;
  v_nombre text;
  v_pin    text;
  v_hash   text;
  v_dom    text := '';   -- ej. 'solvexa.com.co' para aceptar solo correos corporativos
  n        int;
begin
  select * into c from public.config where id = 1;

  -- ---------- funciones públicas ----------
  if fn = 'estadoPublico' then
    return jsonb_build_object('abiertas', c.abiertas, 'sorteado', c.sorteado, 'fechaNovena', c.fecha_novena);

  elsif fn = 'inscribir' then
    v_correo := lower(trim(coalesce(args->0->>'correo', '')));
    v_nombre := left(regexp_replace(trim(coalesce(args->0->>'nombre', '')), '\s+', ' ', 'g'), 80);
    v_pin    := coalesce(args->0->>'pin', '');
    if v_correo !~ '^[^\s@]+@[^\s@]+\.[^\s@]+$' then raise exception 'Escriba un correo válido.'; end if;
    if v_dom <> '' and v_correo not like '%@' || v_dom then raise exception 'Use su correo corporativo (@%).', v_dom; end if;
    if v_pin !~ '^\d{4}$' then raise exception 'El PIN debe tener 4 números.'; end if;
    if length(v_nombre) < 3 then raise exception 'Escriba su nombre completo.'; end if;
    v_hash := encode(digest('solvexa|' || v_correo || '|' || v_pin, 'sha256'), 'hex');
    select * into p from public.participantes where correo = v_correo;
    if found then
      if p.pin_hash <> v_hash then raise exception 'Este correo ya está inscrito. Para actualizar sus datos use el mismo PIN.'; end if;
      if c.sorteado then
        update public.participantes set
          gustos = left(trim(coalesce(args->0->>'gustos', '')), 300),
          santa_robado = coalesce((args->0->>'santaRobado')::boolean, false)
        where correo = v_correo;
        return jsonb_build_object('ok', true, 'actualizado', true, 'nombre', p.nombre);
      end if;
      update public.participantes set
        nombre = v_nombre,
        area = left(trim(coalesce(args->0->>'area', '')), 60),
        gustos = left(trim(coalesce(args->0->>'gustos', '')), 300),
        santa_robado = coalesce((args->0->>'santaRobado')::boolean, false)
      where correo = v_correo;
      return jsonb_build_object('ok', true, 'actualizado', true, 'nombre', v_nombre);
    end if;
    if not c.abiertas or c.sorteado then raise exception 'Las inscripciones ya están cerradas.'; end if;
    insert into public.participantes (correo, nombre, area, gustos, santa_robado, pin_hash)
    values (v_correo, v_nombre, left(trim(coalesce(args->0->>'area', '')), 60),
            left(trim(coalesce(args->0->>'gustos', '')), 300),
            coalesce((args->0->>'santaRobado')::boolean, false), v_hash);
    return jsonb_build_object('ok', true, 'actualizado', false, 'nombre', v_nombre);

  elsif fn = 'consultar' then
    v_correo := lower(trim(coalesce(args->>0, '')));
    v_pin    := coalesce(args->>1, '');
    select * into p from public.participantes where correo = v_correo;
    if not found then raise exception 'No encontramos una inscripción con ese correo.'; end if;
    if p.pin_hash <> encode(digest('solvexa|' || v_correo || '|' || v_pin, 'sha256'), 'hex') then
      perform pg_sleep(0.6);
      raise exception 'El PIN no coincide. Si lo olvidó, pida a Comunicaciones que lo restablezca.';
    end if;
    if c.sorteado then
      select pp.* into q from public.asignaciones a join public.participantes pp on pp.correo = a.destino where a.correo = v_correo;
    end if;
    return jsonb_build_object('nombre', p.nombre, 'area', p.area, 'gustos', p.gustos, 'santaRobado', p.santa_robado,
      'sorteado', c.sorteado, 'fechaNovena', c.fecha_novena,
      'amigo', case when q.correo is null then null else
        jsonb_build_object('nombre', q.nombre, 'area', q.area, 'gustos', q.gustos, 'santaRobado', q.santa_robado) end);
  end if;

  -- ---------- administración ----------
  if fn not like 'admin%' then raise exception 'Acción desconocida.'; end if;
  if coalesce(args->>0, '') <> c.clave_admin then
    perform pg_sleep(0.6);
    raise exception 'Clave de administración incorrecta.';
  end if;

  if fn = 'adminInscripciones' then
    update public.config set abiertas = coalesce((args->>1)::boolean, false) where id = 1;
  elsif fn = 'adminFechaNovena' then
    update public.config set fecha_novena = left(trim(coalesce(args->>1, '')), 80) where id = 1;
  elsif fn = 'adminSortear' then
    if c.sorteado then raise exception 'El sorteo ya se realizó. Deshágalo primero si necesita repetirlo.'; end if;
    select count(*) into n from public.participantes;
    if n < 3 then raise exception 'Se necesitan al menos 3 inscritos para el sorteo.'; end if;
    delete from public.asignaciones where true;
    -- Orden aleatorio y cadena circular: cada persona le regala a la siguiente,
    -- así nadie se saca a sí mismo y todos dan y reciben un regalo.
    insert into public.asignaciones (correo, destino)
    with s as (select correo, row_number() over (order by gen_random_uuid()) as rn from public.participantes)
    select a.correo, b.correo from s a join s b on b.rn = (a.rn % n) + 1;
    update public.config set sorteado = true, abiertas = false, fecha_sorteo = now() where id = 1;
  elsif fn = 'adminDeshacerSorteo' then
    delete from public.asignaciones where true;
    update public.config set sorteado = false, fecha_sorteo = null where id = 1;
  elsif fn = 'adminEliminar' then
    if c.sorteado then raise exception 'Deshaga el sorteo antes de retirar a alguien.'; end if;
    delete from public.participantes where correo = lower(trim(coalesce(args->>1, '')));
  elsif fn = 'adminRestablecerPin' then
    v_correo := lower(trim(coalesce(args->>1, '')));
    v_pin := coalesce(args->>2, '');
    if v_pin !~ '^\d{4}$' then raise exception 'El PIN debe tener 4 números.'; end if;
    update public.participantes set pin_hash = encode(digest('solvexa|' || v_correo || '|' || v_pin, 'sha256'), 'hex') where correo = v_correo;
    if not found then raise exception 'No existe ese participante.'; end if;
  elsif fn <> 'adminEstado' then
    raise exception 'Acción desconocida.';
  end if;

  select * into c from public.config where id = 1;
  return jsonb_build_object('abiertas', c.abiertas, 'sorteado', c.sorteado, 'fechaSorteo', c.fecha_sorteo,
    'fechaNovena', c.fecha_novena,
    'participantes', coalesce((select jsonb_agg(jsonb_build_object('nombre', nombre, 'correo', correo, 'area', area,
        'santaRobado', santa_robado, 'tieneGustos', gustos <> '') order by fecha) from public.participantes), '[]'::jsonb));
end;
$$;

revoke all on function public.amigo_api(text, jsonb) from public;
grant execute on function public.amigo_api(text, jsonb) to anon, authenticated;
