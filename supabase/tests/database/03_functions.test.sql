-- 03 - Privilegios padrao de funcoes: o default GLOBAL de postgres nao concede EXECUTE a PUBLIC,
-- e funcoes novas em public so ficam executaveis por service_role (e pelo dono).
begin;
create extension if not exists pgtap with schema extensions;

select plan(6);

-- Default global (pg_default_acl com defaclnamespace = 0, objtype 'f') ---------
select ok(
  exists (
    select 1 from pg_default_acl d
    where d.defaclrole = 'postgres'::regrole
      and d.defaclnamespace = 0
      and d.defaclobjtype = 'f'
  ),
  'existe default global de funcoes para o papel postgres (REVOKE ... FROM PUBLIC aplicado)'
);

select ok(
  not exists (
    select 1
    from pg_default_acl d,
         aclexplode(d.defaclacl) a
    where d.defaclrole = 'postgres'::regrole
      and d.defaclnamespace = 0
      and d.defaclobjtype = 'f'
      and a.grantee = 0   -- 0 = PUBLIC
  ),
  'default global de funcoes de postgres nao concede EXECUTE a PUBLIC'
);

-- Comportamento: funcao nova criada por postgres (descartada pelo rollback) ----
create function public.__probe_default_acl() returns int
language sql
as $$ select 1 $$;

select ok(
  not exists (
    select 1
    from pg_proc p,
         aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a
    where p.oid = 'public.__probe_default_acl()'::regprocedure
      and a.grantee = 0
  ),
  'funcao nova nao concede EXECUTE a PUBLIC'
);

select ok(
  not has_function_privilege('anon', 'public.__probe_default_acl()', 'EXECUTE'),
  'funcao nova: anon sem EXECUTE'
);

select ok(
  not has_function_privilege('authenticated', 'public.__probe_default_acl()', 'EXECUTE'),
  'funcao nova: authenticated sem EXECUTE'
);

select ok(
  has_function_privilege('service_role', 'public.__probe_default_acl()', 'EXECUTE'),
  'funcao nova: service_role com EXECUTE'
);

select * from finish();
rollback;
