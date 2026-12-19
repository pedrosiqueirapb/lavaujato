-- =====================================================================
-- LAV AU JATO - ENDURECIMENTO DE ACESSO AO BANCO
-- Base: docs/security/audit.md  |  Decisoes: docs/security/database-hardening.md
--
-- ARQUITETURA: backend-only. O navegador NUNCA fala com o Supabase.
-- Todo acesso passa pelo servidor Next.js com a chave service_role, depois de
-- validar a sessao propria do administrador (cookie HMAC). Nao ha Supabase Auth,
-- portanto auth.uid()/auth.jwt() nao identificam o administrador e NAO sao usados.
--
-- Esta migration:
--   * mantem RLS ligado em todas as tabelas de `public` (sem policies);
--   * retira de anon/authenticated qualquer privilegio de tabela, sequence e funcao;
--   * garante os privilegios de service_role (o unico papel usado pela aplicacao);
--   * impede que objetos futuros herdem acesso de anon/authenticated;
--   * fixa as configuracoes do bucket publico de imagens;
--   * adiciona restricoes de integridade em payment_links (NOT VALID: nao
--     reescaneia nem rejeita linhas ja existentes).
--
-- A funcao replace_client_pets (achado F-10) NAO faz parte desta migration:
-- fica para uma etapa posterior, junto com a integracao no codigo.
-- A funcao rls_auto_enable() e o event trigger ensure_rls nao sao criados,
-- alterados nem removidos aqui (um event trigger dispara independentemente
-- do EXECUTE do papel que executa o DDL).
--
-- Idempotente. NAO apaga dados, NAO desliga RLS, NAO cria policies.
-- =====================================================================

-- ---------------------------------------------------------------------
-- 1. RLS: mantido ligado (reafirmado, sem criar policies)
--    Sem policy + sem GRANT = nenhum acesso por anon/authenticated.
-- ---------------------------------------------------------------------
alter table public.site_config      enable row level security;
alter table public.clients          enable row level security;
alter table public.pets             enable row level security;
alter table public.services         enable row level security;
alter table public.plans            enable row level security;
alter table public.promotions       enable row level security;
alter table public.products         enable row level security;
alter table public.portfolio_posts  enable row level security;
alter table public.workspace_photos enable row level security;
alter table public.payment_links    enable row level security;

-- ---------------------------------------------------------------------
-- 2. Privilegios: defesa em profundidade alem do RLS
-- ---------------------------------------------------------------------
revoke all on all tables    in schema public from anon, authenticated;
revoke all on all sequences in schema public from anon, authenticated;
revoke all on all functions in schema public from public, anon, authenticated;

-- service_role e o papel do backend: precisa de acesso explicito.
grant all on all tables    in schema public to service_role;
grant all on all sequences in schema public to service_role;
grant all on all functions in schema public to service_role;

-- Objetos criados no futuro (pelo papel postgres, que roda as migrations)
-- nao herdam acesso de anon/authenticated.
alter default privileges for role postgres in schema public
  revoke all on tables    from anon, authenticated;
alter default privileges for role postgres in schema public
  revoke all on sequences from anon, authenticated;
alter default privileges for role postgres in schema public
  revoke all on functions from public, anon, authenticated;

-- Default GLOBAL (sem IN SCHEMA): o Postgres concede EXECUTE a PUBLIC em toda
-- funcao nova. Revogar apenas no schema nao remove esse default global.
alter default privileges for role postgres
  revoke execute on functions from public;

alter default privileges for role postgres in schema public
  grant all on tables    to service_role;
alter default privileges for role postgres in schema public
  grant all on sequences to service_role;
alter default privileges for role postgres in schema public
  grant all on functions to service_role;

-- ---------------------------------------------------------------------
-- 3. Storage: bucket publico de imagens com limites garantidos
--    (o `on conflict do nothing` do baseline NAO altera um bucket que ja
--    existia; aqui os limites passam a valer de fato).
--    Leitura por URL publica nao depende de policy. Nao ha policies em
--    storage.objects: upload/listagem/remocao so pelo backend (service_role).
-- ---------------------------------------------------------------------
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('site-images', 'site-images', true, 5242880, array['image/jpeg','image/png','image/webp'])
on conflict (id) do update
  set public             = excluded.public,
      file_size_limit    = excluded.file_size_limit,
      allowed_mime_types = excluded.allowed_mime_types;

-- ---------------------------------------------------------------------
-- 4. Integridade de payment_links (NOT VALID = vale para novas linhas;
--    linhas antigas nao sao verificadas nem rejeitadas)
-- ---------------------------------------------------------------------
do $$
begin
  if not exists (select 1 from pg_constraint where conname = 'payment_links_value_positive'
                   and conrelid = 'public.payment_links'::regclass) then
    alter table public.payment_links
      add constraint payment_links_value_positive check (value > 0) not valid;
  end if;

  if not exists (select 1 from pg_constraint where conname = 'payment_links_installments_range'
                   and conrelid = 'public.payment_links'::regclass) then
    alter table public.payment_links
      add constraint payment_links_installments_range check (installment_count between 1 and 6) not valid;
  end if;
end
$$;
