-- 05 - Limite de tentativas de login persistente (F-03): tabela interna backend-only, permissoes
-- restritas e funcionamento da reserva atomica, do bloqueio, da devolucao e da expiracao.
-- Rodar: supabase test db  (ambiente LOCAL, dados ficticios; tudo em transacao com rollback)
-- Observacao: now() e constante dentro da transacao do teste; o "passar do tempo" e simulado
-- ajustando as colunas de data como postgres.
begin;
create extension if not exists pgtap with schema extensions;

select plan(53);

-- Estrutura e permissoes da tabela ----------------------------------------------
select has_table('public', 'login_attempts', 'tabela interna login_attempts existe');

select ok(
  (select relrowsecurity from pg_class where oid = 'public.login_attempts'::regclass),
  'RLS ativo em login_attempts'
);

select is(
  (select count(*)::int from pg_policies where schemaname = 'public' and tablename = 'login_attempts'),
  0,
  'nenhuma policy em login_attempts'
);

select ok(
  not exists (
    select 1
    from unnest(array['anon', 'authenticated']) as r
    cross join unnest(array['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER']) as p
    where has_table_privilege(r, 'public.login_attempts', p)
  ),
  'anon/authenticated sem nenhum privilegio em login_attempts'
);

select ok(
  has_table_privilege('service_role', 'public.login_attempts', 'SELECT')
  and has_table_privilege('service_role', 'public.login_attempts', 'INSERT')
  and has_table_privilege('service_role', 'public.login_attempts', 'UPDATE')
  and has_table_privilege('service_role', 'public.login_attempts', 'DELETE'),
  'service_role com SELECT/INSERT/UPDATE/DELETE em login_attempts'
);

-- Estrutura e permissoes das funcoes ----------------------------------------------
select has_function('public', 'register_login_attempt', array['text', 'integer', 'integer', 'integer'], 'funcao register_login_attempt existe');
select has_function('public', 'release_login_attempt', array['text', 'integer'], 'funcao release_login_attempt existe');

select is(
  (select count(*)::int from pg_proc
    where oid in ('public.register_login_attempt(text,integer,integer,integer)'::regprocedure,
                  'public.release_login_attempt(text,integer)'::regprocedure)
      and prosecdef),
  0,
  'ambas as funcoes sao SECURITY INVOKER'
);

select is(
  (select count(*)::int
     from pg_proc p
    where p.oid in ('public.register_login_attempt(text,integer,integer,integer)'::regprocedure,
                    'public.release_login_attempt(text,integer)'::regprocedure)
      and exists (select 1 from unnest(p.proconfig) c where c ~ '^search_path=(\"\")?$')),
  2,
  'search_path das duas funcoes e vazio'
);

select ok(
  not exists (
    select 1
    from unnest(array['anon', 'authenticated']) as r
    cross join unnest(array['public.register_login_attempt(text,integer,integer,integer)',
                            'public.release_login_attempt(text,integer)']) as f
    where has_function_privilege(r, f, 'EXECUTE')
  ),
  'anon/authenticated sem EXECUTE nas duas funcoes'
);

select ok(
  not exists (
    select 1
    from pg_proc p,
         aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a
    where p.oid in ('public.register_login_attempt(text,integer,integer,integer)'::regprocedure,
                    'public.release_login_attempt(text,integer)'::regprocedure)
      and a.grantee = 0   -- 0 = PUBLIC
  ),
  'PUBLIC sem EXECUTE nas duas funcoes'
);

select ok(
  has_function_privilege('service_role', 'public.register_login_attempt(text,integer,integer,integer)', 'EXECUTE')
  and has_function_privilege('service_role', 'public.release_login_attempt(text,integer)', 'EXECUTE'),
  'service_role com EXECUTE nas duas funcoes'
);

-- Reserva atomica e bloqueio (como o backend) ----------------------------------------
set local role service_role;

select is(
  (select out_attempts from public.register_login_attempt(repeat('a', 64), 5, 900, 900)),
  1,
  '1a reserva: contador = 1'
);

select ok(
  (select out_allowed from public.register_login_attempt(repeat('a', 64), 5, 900, 900)),
  '2a reserva: permitida'
);

select lives_ok(
  $$select public.register_login_attempt(repeat('a', 64), 5, 900, 900) from generate_series(1, 2)$$,
  '3a e 4a reservas sao registradas'
);

select ok(
  (select blocked_until is null from public.login_attempts where key_hash = repeat('a', 64)),
  'ate a 4a reserva: sem bloqueio'
);

select ok(
  (select out_allowed and out_blocked_until is not null from public.register_login_attempt(repeat('a', 64), 5, 900, 900)),
  '5a reserva ainda e avaliada, mas inicia o bloqueio'
);

select ok(
  (select blocked_until - now() = interval '900 seconds' from public.login_attempts where key_hash = repeat('a', 64)),
  'bloqueio dura 15 minutos (900 s)'
);

select ok(
  (select not out_allowed from public.register_login_attempt(repeat('a', 64), 5, 900, 900)),
  '6a reserva: negada (limite nunca ultrapassado)'
);

select is(
  (select out_retry_after_seconds from public.register_login_attempt(repeat('a', 64), 5, 900, 900)),
  900,
  'tentativa durante o bloqueio nao estende o bloqueio'
);

select ok(
  (select blocked_until - now() = interval '900 seconds' from public.login_attempts where key_hash = repeat('a', 64)),
  'blocked_until permanece inalterado apos tentativas bloqueadas'
);

select is(
  (select out_attempts from public.register_login_attempt(repeat('b', 64), 5, 900, 900)),
  1,
  'outra chave (outro IP) tem contador independente'
);

-- Bloqueio vigente: requisicoes negadas NAO alteram a linha -------------------------------
reset role;
update public.login_attempts set updated_at = now() - interval '1 hour' where key_hash = repeat('a', 64);
set local role service_role;

select lives_ok(
  $$select public.register_login_attempt(repeat('a', 64), 5, 900, 900) from generate_series(1, 3)$$,
  'requisicoes durante o bloqueio sao negadas sem erro'
);

select ok(
  (select attempts = 5
      and updated_at = now() - interval '1 hour'
      and blocked_until - now() = interval '900 seconds'
     from public.login_attempts where key_hash = repeat('a', 64)),
  'bloqueio vigente: attempts, updated_at e blocked_until permanecem intactos'
);

-- 5a reserva que apenas pede o TOTP: a devolucao remove o bloqueio -------------------------
select lives_ok(
  $$select public.register_login_attempt(repeat('e', 64), 5, 900, 900) from generate_series(1, 7)$$,
  'sete requisicoes: 5 reservas e 2 negadas'
);

select ok(
  (select attempts = 5 and blocked_until is not null from public.login_attempts where key_hash = repeat('e', 64)),
  'as 2 negadas nao incrementaram o contador; bloqueio iniciado pela 5a reserva'
);

select lives_ok(
  $$select public.release_login_attempt(repeat('e', 64), 5)$$,
  'a 5a reserva (senha correta pedindo TOTP) e devolvida'
);

select ok(
  (select attempts = 4 and blocked_until is null from public.login_attempts where key_hash = repeat('e', 64)),
  'devolucao remove o bloqueio: nao ha 5 falhas reais'
);

select ok(
  (select out_allowed and out_attempts = 5 and out_blocked_until is not null
     from public.register_login_attempt(repeat('e', 64), 5, 900, 900)),
  'apos a devolucao a proxima reserva e a 5a, autorizada, e reinicia o bloqueio'
);

-- Devolucao de reserva (senha correta pedindo TOTP) -------------------------------------
select lives_ok(
  $$select public.release_login_attempt(repeat('b', 64), 5)$$,
  'release_login_attempt executa'
);

select is(
  (select attempts from public.login_attempts where key_hash = repeat('b', 64)),
  0,
  'release devolve a reserva (contador = 0)'
);

select lives_ok(
  $$select public.release_login_attempt(repeat('b', 64), 5)$$,
  'release repetido nao falha'
);

select is(
  (select attempts from public.login_attempts where key_hash = repeat('b', 64)),
  0,
  'contador nunca fica negativo'
);

select lives_ok(
  $$select public.release_login_attempt(repeat('9', 64), 5)$$,
  'release de chave inexistente nao falha'
);

-- Expiracao do bloqueio ---------------------------------------------------------------
reset role;
update public.login_attempts set blocked_until = now() - interval '1 second' where key_hash = repeat('a', 64);
set local role service_role;

select is(
  (select out_attempts from public.register_login_attempt(repeat('a', 64), 5, 900, 900)),
  1,
  'bloqueio expirado: o contador recomeca em 1'
);

select ok(
  (select blocked_until is null from public.login_attempts where key_hash = repeat('a', 64)),
  'bloqueio expirado: chave liberada (nunca permanente)'
);

-- Expiracao da janela de contagem ------------------------------------------------------
reset role;
update public.login_attempts
   set attempts = 3, window_started_at = now() - interval '16 minutes', blocked_until = null
 where key_hash = repeat('a', 64);
set local role service_role;

select is(
  (select out_attempts from public.register_login_attempt(repeat('a', 64), 5, 900, 900)),
  1,
  'janela de 15 min encerrada: o contador recomeca em 1'
);

-- Limpeza de registros antigos ---------------------------------------------------------
reset role;
insert into public.login_attempts (key_hash, attempts, window_started_at, updated_at)
values (repeat('c', 64), 2, now() - interval '2 days', now() - interval '2 days');
insert into public.login_attempts (key_hash, attempts, window_started_at, blocked_until, updated_at)
values (repeat('f', 64), 5, now() - interval '2 days', now() + interval '10 minutes', now() - interval '2 days');
set local role service_role;

select lives_ok(
  $$select public.register_login_attempt(repeat('b', 64), 5, 900, 900)$$,
  'reservar dispara a limpeza'
);

select is(
  (select count(*)::int from public.login_attempts where key_hash = repeat('c', 64)),
  0,
  'registro sem atividade ha mais de 1 dia foi removido'
);

select is(
  (select count(*)::int from public.login_attempts where key_hash = repeat('f', 64)),
  1,
  'a limpeza nunca apaga um bloqueio ainda vigente'
);

-- Login bem-sucedido limpa o contador -------------------------------------------------------
select lives_ok(
  $$delete from public.login_attempts where key_hash = repeat('a', 64)$$,
  'backend limpa o contador apos login bem-sucedido'
);

select is(
  (select count(*)::int from public.login_attempts where key_hash = repeat('a', 64)),
  0,
  'contador da chave foi limpo'
);

-- Validacoes ------------------------------------------------------------------------------
select throws_ok(
  $$select public.register_login_attempt('', 5, 900, 900)$$,
  '22023', null,
  'chave invalida e rejeitada por register_login_attempt'
);

select throws_ok(
  $$select public.register_login_attempt(repeat('a', 64), 0, 900, 900)$$,
  '22023', null,
  'limite invalido e rejeitado'
);

select throws_ok(
  $$select public.register_login_attempt(repeat('a', 64), 5, 0, 900)$$,
  '22023', null,
  'janela invalida e rejeitada'
);

select throws_ok(
  $$select public.register_login_attempt(repeat('a', 64), 5, 900, 0)$$,
  '22023', null,
  'duracao de bloqueio invalida e rejeitada'
);

select throws_ok(
  $$select public.release_login_attempt('192.168.0.1', 5)$$,
  '22023', null,
  'chave invalida e rejeitada por release_login_attempt'
);

select throws_ok(
  $$insert into public.login_attempts (key_hash) values ('192.168.0.1')$$,
  '23514', null,
  'a tabela rejeita chave que nao seja um HMAC hexadecimal (nao aceita IP em texto puro)'
);

reset role;

-- anon e authenticated sem acesso -----------------------------------------------------------
set local role anon;

select throws_ok('select * from public.login_attempts', '42501', null, 'anon nao le login_attempts');
select throws_ok(
  $$select public.register_login_attempt(repeat('d', 64), 5, 900, 900)$$,
  '42501', null,
  'anon nao executa register_login_attempt'
);

reset role;
set local role authenticated;

select throws_ok('select * from public.login_attempts', '42501', null, 'authenticated nao le login_attempts');
select throws_ok(
  $$select public.register_login_attempt(repeat('d', 64), 5, 900, 900)$$,
  '42501', null,
  'authenticated nao executa register_login_attempt'
);
select throws_ok(
  $$select public.release_login_attempt(repeat('d', 64), 5)$$,
  '42501', null,
  'authenticated nao executa release_login_attempt'
);

reset role;

select * from finish();
rollback;
