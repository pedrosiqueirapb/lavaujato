# Endurecimento do banco de dados: decisões, permissões e procedimentos

Base: [audit.md](./audit.md). Esta etapa trata o que a auditoria apontou no **banco** (Supabase/PostgreSQL). O restante dos achados (2FA, limite de login, dependências etc.) é de aplicação e está fora desta migration.

> **Nada disto foi aplicado em produção nem em nenhum banco remoto.** Os arquivos só foram criados e tiveram a **sintaxe validada** com o parser real do PostgreSQL (`libpg-query`). **Os testes pgTAP não foram executados**: o computador não tem Docker, `supabase` CLI nem PostgreSQL. Rode-os no ambiente local antes de aplicar em qualquer lugar (procedimento no §6).

---

## 1. Decisão de arquitetura (definida, não pendente)

A autenticação é **própria** (senha + TOTP, cookie HMAC). **Não há Supabase Auth.** Portanto:

- `auth.uid()` e `auth.jwt()` **não reconhecem o administrador** e **não são usados** em nenhuma policy.
- O navegador **nunca** consulta o banco. Toda leitura (inclusive as páginas públicas) e toda escrita passam pelo servidor Next.js com `service_role`, depois de validar a sessão do admin (`isAuthenticated()` nas rotas `/api/admin/*`).
- Consequência: **não existem policies**. RLS ligado + nenhum GRANT para `anon`/`authenticated` = acesso negado fora do backend. Isso é intencional e não é tratado como falha.
- **Não foi criada policy de `SELECT` para `anon`** nas tabelas de conteúdo público, porque o frontend não consulta o banco diretamente (confirmado: nenhum uso de `NEXT_PUBLIC_*`, nenhum cliente Supabase no navegador; `src/lib/db/supabase.ts` é `server-only`).

> Se um dia o site passar a consultar o banco direto do navegador (por exemplo com `anon key` e Realtime), será preciso **decidir** quais tabelas e colunas são publicáveis e criar policies `SELECT ... TO anon` específicas (por exemplo `is_active = true`), além de GRANT de `SELECT` por coluna. Isso não deve ser feito sem essa decisão.

Se algum dia quiser migrar a autenticação para o Supabase Auth, as operações administrativas passarão a exigir uma única conta, MFA no nível AAL2 e policies baseadas em `auth.uid()`. É uma mudança de arquitetura, não incluída aqui.

---

## 2. Inventário e classificação

| Tabela | Classificação | Acesso previsto | Observação |
|---|---|---|---|
| `site_config` | Conteúdo público | Leitura pelo servidor (páginas públicas); escrita pelo admin | Telefone, Instagram, endereço, horário, imagem do cartão |
| `services` | Conteúdo público | idem | Só `is_active = true` vai ao site (filtro na aplicação) |
| `plans` | Conteúdo público | idem | |
| `promotions` | Conteúdo público | idem | Só `is_active = true` vai ao site |
| `products` | Conteúdo público | idem | Só `is_available = true` vai ao site |
| `portfolio_posts` | Conteúdo público | idem | |
| `workspace_photos` | Conteúdo público | idem | |
| `clients` | **Administrativa** | Somente rotas admin | Dados pessoais criptografados na aplicação |
| `pets` | **Administrativa** | Somente rotas admin | |
| `payment_links` | **Administrativa** (com leitura pública por `slug` pelo servidor em `/pagamento/[slug]`) | Rotas admin + `getPaymentLinkBySlug` | O `slug` tem 96 bits de entropia |
| Tabelas internas (automations, logs, tarefas) | **Não existem** | n/a | Se forem criadas, não podem receber policy pública (ver §5) |

Outros objetos no repositório: **views, RPCs, triggers, Edge Functions, Realtime: nenhum**. Nenhuma função própria é criada por esta migration. No banco remoto existem a função `public.rls_auto_enable()` e o event trigger `ensure_rls` (ver §4.1), que **não** vêm do repositório e são **preservados**. O bucket `site-images` é público.

---

## 3. Arquivos criados ou alterados

| Arquivo | Tipo | O que faz |
|---|---|---|
| `supabase/migrations/20261204000000_baseline_schema.sql` | novo | Cópia idempotente do `schema.sql` já executado no banco. Reproduz o estado inicial em ambiente novo e local. |
| `supabase/migrations/20261204000100_harden_database_access.sql` | novo | Endurecimento descrito no §4. |
| `supabase/tests/database/00_inventory.test.sql` | novo | 5 testes: inventário, RLS, ausência de policies/views; nenhuma função própria em `public` além de `rls_auto_enable`. |
| `supabase/tests/database/01_anon_authenticated_denied.test.sql` | novo | 14 testes: `anon` e `authenticated` sem acesso (inclui tabelas administrativas). |
| `supabase/tests/database/02_backend_service_role.test.sql` | novo | 8 testes: `service_role` continua operando; constraints valem. |
| `supabase/tests/database/03_functions.test.sql` | novo | 6 testes: privilégios padrão de funções (global e do schema `public`) e função de prova criada e descartada na transação. |
| `supabase/tests/database/04_storage.test.sql` | novo | 8 testes: bucket e `storage.objects`. |
| `supabase/schema.sql` | alterado | Só um comentário no topo informando que a fonte de verdade agora são as migrations. |
| `docs/security/database-hardening.md` | novo | Este documento. |

---

## 4. O que a migration faz e por quê

| # | Mudança | Justificativa |
|---|---|---|
| 1 | `enable row level security` reafirmado nas 10 tabelas | Mantém a barreira de RLS. É idempotente (já estava ligado). **Não** usa `FORCE RLS`: o único papel que escreve é `service_role`, que ignora RLS por definição; `FORCE` só afetaria o dono da tabela e não acrescenta proteção neste desenho. |
| 2 | `revoke all` em tabelas, sequences e funções de `public` para `anon`/`authenticated` (e `PUBLIC` nas funções) | Defesa em profundidade. Hoje, só o RLS sem policy impede `anon`/`authenticated`; se alguém criar uma policy permissiva por engano (por exemplo `using (true)` pelo Dashboard) ou desligar o RLS de uma tabela, o GRANT ausente ainda bloqueia. Também fecha o `EXECUTE` por `PUBLIC` em funções de `public`, que o PostgREST expõe como RPC. |
| 3 | `grant all ... to service_role` explícito | Garante que o backend não perca acesso depois do `revoke`. É o único papel que a aplicação usa. |
| 4 | `alter default privileges for role postgres in schema public` | Tabelas e funções criadas no futuro por `postgres` (o papel das migrations) não herdam acesso de `anon`/`authenticated`. Evita reabrir o problema ao criar objetos novos. |
| 4b | `alter default privileges for role postgres revoke execute on functions from public` (**global**, sem `in schema`) | O PostgreSQL concede `EXECUTE` a `PUBLIC` em toda função nova por um default **global**; revogar só no schema não remove isso. Com esta linha, funções novas criadas por `postgres` não ficam executáveis por `PUBLIC` (e, portanto, nem por `anon` via RPC). |
| 5 | `site-images`: atualiza `public`, `file_size_limit` e `allowed_mime_types` | O baseline usava `on conflict do nothing`, que **não altera** um bucket que já existia (por exemplo criado pelo Dashboard). Esta migration faz os limites de 5 MB e `jpeg/png/webp` valerem de fato. O bucket continua **público**, necessário para as URLs públicas usadas pelo site. |
| 6 | Constraints `payment_links_value_positive` (`value > 0`) e `payment_links_installments_range` (1 a 6), ambas `NOT VALID` | A aplicação já impõe essas regras; o banco passa a impor também. `NOT VALID` aplica só a novas linhas e **não** reescaneia nem rejeita registros existentes (sem risco de a migration falhar com dados antigos). |

### 4.1 `rls_auto_enable()` e `ensure_rls`: preservados

A função `public.rls_auto_enable()` e o event trigger `ensure_rls` (que liga RLS automaticamente em tabelas novas) existem no banco remoto e **são mantidos**. A migration **não** os cria, altera nem remove. O único efeito é o `revoke`/`grant` em massa sobre as funções de `public` (itens 2 e 3), que **restringe as permissões SQL** da função (`PUBLIC`, `anon` e `authenticated` perdem `EXECUTE`; `service_role` recebe). Um event trigger dispara independentemente do `EXECUTE` de quem executa o DDL, então o comportamento do `ensure_rls` não muda.

### 4.2 `replace_client_pets()`: adiada (fora desta migration)

A função `public.replace_client_pets(uuid, jsonb)`, que resolveria a base do achado **F-10** (trocar os pets de um cliente de forma atômica, em vez de `delete` + `insert` em duas chamadas), **foi retirada desta migration de segurança**. A aplicação ainda não a usa. Ela ficará para uma **etapa posterior de integração com o código**, em migration própria, publicada **antes** do código que chamar `db().rpc('replace_client_pets', { p_client_id, p_pets })` em `upsertClient` (`src/lib/services/storage.service.ts`). Ao criá-la: `SECURITY INVOKER`, `search_path = ''`, `EXECUTE` só para `service_role`. Até lá, o F-10 continua em aberto.

**O que não foi feito, de propósito**
- Não criei policies (nem "permissivas" nem "genéricas").
- Não desabilitei RLS.
- Não mexi em `storage.objects`: não há policies lá e o RLS já nega o acesso de `anon`/`authenticated`. Os testes pgTAP **verificam** isso, em vez de alterar o schema `storage`, que é gerenciado pela plataforma.
- Não revoguei `USAGE` do schema `public` para `anon`: o `revoke` de tabelas e funções já basta, e retirar o `USAGE` poderia afetar recursos da plataforma.
- Não apaguei nem alterei dados.

---

## 5. Tabelas internas futuras

Hoje **não existem** tabelas de automação, logs ou tarefas. Para quando surgirem (por exemplo a tabela de tentativas de login sugerida em F-03):
- Criar **sem policies**, com RLS ligado.
- Os `default privileges` da migration já impedem que `anon`/`authenticated` recebam acesso automaticamente.
- Se o projeto expuser outros schemas na Data API, prefira um schema que **não** esteja exposto (por exemplo `private`) e acesse só pelo backend.
- O teste `00_inventory` falha se uma tabela nova aparecer em `public`, forçando a classificação.

---

## 6. Como validar (ambiente local, dados fictícios)

Pré-requisitos: Docker e a Supabase CLI instalados.

```bash
cd ~/Desktop/"Projetos Antigravity"/"Lava Au Jato"
supabase init          # só uma vez; cria supabase/config.toml (não sobrescreve migrations nem tests)
supabase start         # sobe um Postgres/Supabase LOCAL
supabase db reset      # aplica as migrations na base local
supabase test db       # roda os testes pgTAP (41 testes, todos em transação com rollback)
```

Resultado esperado: os 5 arquivos passam (`Result: PASS`).

> `supabase init` usa um assistente que pode pedir confirmações. Se a versão da CLI exigir ajustar `major_version` do Postgres, use a mesma do projeto remoto (Dashboard em Settings, Infrastructure).

---

## 7. Procedimentos manuais pendentes

Nenhum destes itens foi executado.

1. **Rodar os testes pgTAP localmente** (§6) e corrigir qualquer diferença antes de seguir. Os testes foram escritos sem execução; ajustes de detalhe da plataforma local (por exemplo permissões do schema `storage`) podem ser necessários.
2. **Conferir o estado atual do banco remoto** (Dashboard, SQL Editor, somente leitura) antes de aplicar:
   ```sql
   select tablename, rowsecurity from pg_tables where schemaname = 'public' order by 1;
   select schemaname, tablename, policyname, cmd, roles from pg_policies where schemaname in ('public','storage');
   select table_name, grantee, privilege_type from information_schema.role_table_grants
     where table_schema = 'public' and grantee in ('anon','authenticated') order by 1,2;
   select id, public, file_size_limit, allowed_mime_types from storage.buckets;
   ```
   Nota: se houver **policies** em `public` ou `storage.objects` criadas pelo Dashboard, **não** as apague às cegas; revise cada uma e decida.
3. **Aplicar primeiro em um projeto Supabase de desenvolvimento** (cópia, com dados fictícios), nunca direto em produção. Quando decidir aplicar em produção, faça backup antes e use `supabase db push` com revisão. A migration é idempotente e não destrutiva.
4. **Depois de aplicar**, testar o site e o painel: página inicial, `/produtos`, `/pagamento/[slug]`, login do admin, salvar cliente, salvar serviço, upload de imagem. O backend usa `service_role`, que mantém acesso.
5. **Rollback** (se necessário), apenas em caso de problema com algum privilégio:
   ```sql
   grant all on all tables in schema public to service_role;  -- já concedido; nada a desfazer para o backend
   alter table public.payment_links drop constraint if exists payment_links_value_positive;
   alter table public.payment_links drop constraint if exists payment_links_installments_range;
   ```
   Não é recomendado devolver privilégios a `anon`/`authenticated`.
6. **`replace_client_pets` (adiada)**: ver §4.2. Não faz parte desta migration; criar em migration própria junto da integração no código (mudança de aplicação, não feita).
7. **Extensão `pgcrypto` em `public`** (criada pelo baseline): o `revoke` já impede `anon` de chamar suas funções, mas o Advisor do Supabase pode avisar "extension in public". `gen_random_uuid()` é do núcleo do PostgreSQL (13+) e não depende dela. Mover ou remover a extensão é opcional e deve ser feito manualmente, depois de verificar que nada a usa.
8. **Supabase Advisors (Dashboard):** rodar *Security Advisor*. Os avisos INFO "RLS enabled, no policy" são **esperados** neste desenho e não devem ser silenciados criando policies.
9. **Pendência residual: privilégios padrão de `supabase_admin`.** O diagnóstico remoto apontou privilégios padrão (`pg_default_acl`) do papel `supabase_admin` (gerenciado pela plataforma). A migration só ajusta os defaults do papel `postgres`; **não** modifica os de `supabase_admin`, e eles **não foram alterados**. Objetos futuros criados por `supabase_admin` (não pelas migrations) podem herdar acesso para `anon`/`authenticated`. Mitigação atual: as migrations rodam como `postgres`, e o RLS segue ligado. Revisar depois, com decisão explícita, se e como tratar (exige papel com permissão sobre `supabase_admin`, que o Dashboard normalmente não oferece) e conferir com `select defaclrole::regrole, defaclnamespace::regnamespace, defaclobjtype, defaclacl from pg_default_acl;`.

---

## 8. Decisões que ainda dependem de você

| Decisão | Por quê |
|---|---|
| **Retenção de dados de clientes excluídos** (achado F-09) | Hoje a exclusão é lógica (`is_deleted = true`) e os dados pessoais permanecem. É preciso definir por quanto tempo guardar e quando apagar de verdade (LGPD). Não foi implementada para não apagar dados sem uma regra definida. |
| **Tabela de tentativas de login** (achado F-03) | O limite de tentativas precisa de armazenamento persistente. Exige uma tabela interna nova e mudança de código; não foi criada aqui para não ficar sem uso. Quando criada, seguir o §5. |
| **Moderação de arquivos órfãos no Storage** (F-09) | Remover fotos de clientes e pets excluídos do bucket exige mudança na aplicação. |
| **Reautenticação em operações destrutivas** (F-12) | Mudança de aplicação (exigir 2FA ao excluir cliente), fora do banco. |

---

## 9. Verificação cruzada: nada depende de permissão excessiva

- A aplicação só usa `getSupabase()` (`service_role`) em `src/lib/services/storage.service.ts`. Não há cliente Supabase com `anon key` em nenhum arquivo.
- Nenhum trecho do código chama `rpc(`, `auth.` nem `realtime`; por isso o `revoke` não quebra nenhum fluxo.
- `service_role` mantém todos os privilégios e continua ignorando o RLS (comportamento padrão da plataforma, não alterado).
- O teste `02_backend_service_role` demonstra que as operações do painel (inserir, ler, apagar em tabelas de conteúdo e administrativas) continuam funcionando.
