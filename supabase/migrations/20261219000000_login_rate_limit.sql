-- =====================================================================
-- LAV AU JATO - LIMITE DE TENTATIVAS DE LOGIN PERSISTENTE (achado F-03)
-- Base: docs/security/audit.md  |  Decisoes: docs/security/database-hardening.md
--
-- Substitui o contador em memoria (por instancia serverless) por um contador
-- no banco, compartilhado entre todas as instancias e que sobrevive a cold starts.
--
-- MODELO DE "SENHA DE ATENDIMENTO" (ticket): a aplicacao reserva uma tentativa ANTES de
-- avaliar as credenciais. Cada reserva recebe um numero unico e atomico; so as reservas
-- 1..p_max_attempts podem avaliar credenciais. Assim, mesmo requisicoes simultaneas nao
-- conseguem ultrapassar o limite (nao existe intervalo entre "checar" e "contar").
--   * Senha ou TOTP incorretos: a reserva fica consumida.
--   * Senha correta apenas pedindo o codigo TOTP (sem informa-lo): a reserva e devolvida
--     (release_login_attempt).
--   * A reserva de numero p_max_attempts ainda e avaliada, mas inicia o bloqueio. Com bloqueio
--     vigente, novas requisicoes sao NEGADAS sem alterar a linha (attempts, blocked_until e
--     updated_at ficam intactos); assim o contador reflete so as reservas 1..p_max_attempts e a
--     devolucao da 5a reserva consegue remover o bloqueio quando nao ha 5 falhas reais.
--   * Login completo: a aplicacao apaga o contador da chave.
--
-- TABELA INTERNA (backend-only): public.login_attempts
--   * key_hash: HMAC-SHA256 (hex) do IP, calculado pela aplicacao com PII_HMAC_SECRET.
--     O IP nunca e armazenado em texto puro.
--   * RLS ligado, SEM policies; sem privilegios para anon/authenticated;
--     acesso somente pelo backend (service_role).
--
-- FUNCOES: register_login_attempt e release_login_attempt
--   * SECURITY INVOKER, search_path vazio, EXECUTE somente para service_role.
--   * O bloqueio dura p_block_seconds e NUNCA e estendido por novas tentativas; sempre expira.
--
-- Idempotente. NAO apaga dados existentes, NAO altera outras tabelas, funcoes ou privilegios.
-- =====================================================================

-- ---------------------------------------------------------------------
-- 1. Tabela
-- ---------------------------------------------------------------------
create table if not exists public.login_attempts (
  key_hash          text        primary key check (key_hash ~ '^[0-9a-f]{64}$'),
  attempts          integer     not null default 0 check (attempts >= 0),
  window_started_at timestamptz not null default now(),
  blocked_until     timestamptz,
  updated_at        timestamptz not null default now()
);

-- Apoia a limpeza de registros antigos.
create index if not exists login_attempts_updated_at_idx
  on public.login_attempts (updated_at);

alter table public.login_attempts enable row level security;

-- Sem policies. Privilegios explicitos (somente nesta tabela):
revoke all on table public.login_attempts from public, anon, authenticated;
grant  all on table public.login_attempts to service_role;

-- ---------------------------------------------------------------------
-- 2. Reserva atomica de tentativa
-- ---------------------------------------------------------------------
create or replace function public.register_login_attempt(
  p_key            text,
  p_max_attempts   integer,
  p_window_seconds integer,
  p_block_seconds  integer
)
returns table (
  out_attempts            integer,
  out_allowed             boolean,
  out_blocked_until       timestamptz,
  out_retry_after_seconds integer
)
language plpgsql
security invoker
set search_path = ''
as $$
declare
  v_now timestamptz := now();
  v_row public.login_attempts%rowtype;
begin
  if p_key is null or p_key !~ '^[0-9a-f]{64}$'
     or p_max_attempts   is null or p_max_attempts   < 1
     or p_window_seconds is null or p_window_seconds < 1
     or p_block_seconds  is null or p_block_seconds  < 1 then
    raise exception 'parametros invalidos' using errcode = '22023';
  end if;

  -- Limpeza: registros sem atividade ha mais de 1 dia nao tem mais efeito
  -- (nunca apaga um bloqueio ainda vigente).
  delete from public.login_attempts
   where updated_at < v_now - interval '1 day'
     and (blocked_until is null or blocked_until <= v_now);

  loop
    -- Reserva atomica (o ON CONFLICT trava a linha ate o fim da transacao da funcao).
    -- O UPDATE so acontece SEM bloqueio vigente (clausula WHERE). O contador recomeca quando
    --   * havia bloqueio e ele ja expirou; ou
    --   * nao havia bloqueio e a janela de contagem ja terminou.
    -- Com bloqueio vigente nada e alterado: nem attempts, nem blocked_until, nem updated_at.
    insert into public.login_attempts as t (key_hash, attempts, window_started_at, blocked_until, updated_at)
    values (p_key, 1, v_now, null, v_now)
    on conflict (key_hash) do update set
      attempts = case
        when t.blocked_until is not null
          or t.window_started_at <= v_now - make_interval(secs => p_window_seconds)
        then 1 else t.attempts + 1 end,
      window_started_at = case
        when t.blocked_until is not null
          or t.window_started_at <= v_now - make_interval(secs => p_window_seconds)
        then v_now else t.window_started_at end,
      blocked_until = null,
      updated_at = v_now
    where t.blocked_until is null or t.blocked_until <= v_now
    returning t.* into v_row;

    if found then
      -- A reserva de numero p_max_attempts ainda e avaliada, mas inicia o bloqueio.
      if v_row.attempts >= p_max_attempts then
        update public.login_attempts
           set blocked_until = v_now + make_interval(secs => p_block_seconds)
         where key_hash = p_key
        returning blocked_until into v_row.blocked_until;
      end if;
      exit;
    end if;

    -- Bloqueio vigente: apenas le a linha (sem altera-la) e nega a requisicao.
    select * into v_row from public.login_attempts where key_hash = p_key;
    if found then
      return query
        select v_row.attempts,
               false,
               v_row.blocked_until,
               ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer;
      return;
    end if;
    -- A linha foi apagada (login bem-sucedido) entre os dois comandos: tenta de novo.
  end loop;

  return query
    select v_row.attempts,
           v_row.attempts <= p_max_attempts,
           v_row.blocked_until,
           case when v_row.blocked_until is not null and v_row.blocked_until > v_now
                then ceil(extract(epoch from (v_row.blocked_until - v_now)))::integer
           end;
end
$$;

-- ---------------------------------------------------------------------
-- 3. Devolucao de tentativa (senha correta que apenas pede o codigo TOTP)
-- ---------------------------------------------------------------------
create or replace function public.release_login_attempt(
  p_key          text,
  p_max_attempts integer
)
returns void
language plpgsql
security invoker
set search_path = ''
as $$
begin
  if p_key is null or p_key !~ '^[0-9a-f]{64}$'
     or p_max_attempts is null or p_max_attempts < 1 then
    raise exception 'parametros invalidos' using errcode = '22023';
  end if;

  -- Devolve uma reserva. Se o contador cair abaixo do limite, o bloqueio que essa
  -- mesma reserva iniciou deixa de valer; com o contador ainda acima do limite, o
  -- bloqueio permanece. O contador nunca fica negativo.
  update public.login_attempts t
     set attempts      = greatest(t.attempts - 1, 0),
         blocked_until = case when greatest(t.attempts - 1, 0) < p_max_attempts
                              then null else t.blocked_until end,
         updated_at    = now()
   where t.key_hash = p_key;
end
$$;

-- ---------------------------------------------------------------------
-- 4. Permissoes das funcoes: somente service_role
-- ---------------------------------------------------------------------
revoke all     on function public.register_login_attempt(text, integer, integer, integer)
  from public, anon, authenticated;
grant  execute on function public.register_login_attempt(text, integer, integer, integer)
  to service_role;

revoke all     on function public.release_login_attempt(text, integer)
  from public, anon, authenticated;
grant  execute on function public.release_login_attempt(text, integer)
  to service_role;
