-- 01 - anon e authenticated NAO acessam nada em public (inclui as tabelas internas/administrativas).
-- O site e backend-only: nenhuma tela consulta o banco direto, entao anon nao recebe nem SELECT
-- nas tabelas de conteudo publico (o servidor le com service_role).
begin;
create extension if not exists pgtap with schema extensions;

select plan(14);

-- Estrutura de privilegios -------------------------------------------------
select ok(
  not exists (
    select 1
    from pg_class c
    cross join unnest(array['anon', 'authenticated']) as r
    cross join unnest(array['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER']) as p
    where c.relnamespace = 'public'::regnamespace
      and c.relkind in ('r', 'p')
      and has_table_privilege(r, c.oid, p)
  ),
  'anon/authenticated sem nenhum privilegio em nenhuma tabela de public'
);

select ok(
  not exists (
    select 1
    from pg_proc p
    cross join unnest(array['anon', 'authenticated']) as r
    where p.pronamespace = 'public'::regnamespace
      and has_function_privilege(r, p.oid, 'EXECUTE')
  ),
  'anon/authenticated sem EXECUTE em nenhuma funcao de public (nao ha RPC publica)'
);

select ok(
  not exists (
    select 1
    from pg_default_acl d
    where d.defaclrole = 'postgres'::regrole
      and d.defaclnamespace = 'public'::regnamespace
      and exists (select 1 from unnest(d.defaclacl) a where a::text ~ '^(anon|authenticated)=')
  ),
  'objetos futuros criados por postgres em public nao herdam acesso de anon/authenticated'
);

-- Comportamento como anon --------------------------------------------------
set local role anon;

select throws_ok('select * from public.clients',                   '42501', null, 'anon nao le clients');
select throws_ok('select * from public.payment_links',             '42501', null, 'anon nao le payment_links');
select throws_ok('select * from public.site_config',               '42501', null, 'anon nao le nem o conteudo publico direto (backend-only)');
select throws_ok($$insert into public.services (title) values ('x')$$, '42501', null, 'anon nao insere');
select throws_ok($$update public.plans set name = 'x'$$,           '42501', null, 'anon nao atualiza');
select throws_ok('delete from public.pets',                        '42501', null, 'anon nao apaga');
select throws_ok('truncate public.clients',                        '42501', null, 'anon nao executa TRUNCATE');

reset role;

-- Comportamento como authenticated (nao ha Supabase Auth; este papel nao deve ter privilegios) ---
set local role authenticated;

select throws_ok('select * from public.clients',                   '42501', null, 'authenticated nao le clients');
select throws_ok('delete from public.payment_links',               '42501', null, 'authenticated nao apaga payment_links');
select throws_ok($$update public.site_config set phone = 'x'$$,    '42501', null, 'authenticated nao altera site_config');
select throws_ok('truncate public.payment_links',                  '42501', null, 'authenticated nao executa TRUNCATE');

reset role;

select * from finish();
rollback;
