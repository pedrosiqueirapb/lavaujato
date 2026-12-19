-- 00 - Inventario e estado estrutural do schema public e do storage.
-- Rodar: supabase test db   (ambiente LOCAL, dados ficticios; tudo roda em transacao com rollback)
begin;
create extension if not exists pgtap with schema extensions;

select plan(5);

-- Inventario: se alguem criar uma tabela nova, este teste falha e obriga a classificar a tabela
-- (publica / administrativa / interna) em docs/security/database-hardening.md.
select tables_are(
  'public',
  array[
    'site_config', 'services', 'plans', 'promotions', 'products', 'portfolio_posts', 'workspace_photos',
    'clients', 'pets', 'payment_links',
    'login_attempts'  -- interna (backend-only): limite de tentativas de login
  ],
  'inventario das tabelas de public confere com o documentado'
);

select ok(
  not exists (
    select 1 from pg_class c
    where c.relnamespace = 'public'::regnamespace
      and c.relkind in ('r', 'p')
      and not c.relrowsecurity
  ),
  'RLS habilitado em todas as tabelas de public'
);

select is(
  (select count(*)::int from pg_policies where schemaname = 'public'),
  0,
  'nenhuma policy em public (acesso somente pelo backend com service_role)'
);

select is(
  (select count(*)::int from pg_class
    where relnamespace = 'public'::regnamespace and relkind in ('v', 'm')),
  0,
  'nenhuma view ou materialized view em public'
);

select ok(
  not exists (
    select 1
      from pg_proc p
     where p.pronamespace = 'public'::regnamespace
       and p.proname not in ('rls_auto_enable', 'register_login_attempt', 'release_login_attempt')
       and not exists (select 1 from pg_depend d where d.objid = p.oid and d.deptype = 'e')
  ),
  'nenhuma funcao propria em public alem de rls_auto_enable, register_login_attempt e release_login_attempt'
);

select * from finish();
rollback;
