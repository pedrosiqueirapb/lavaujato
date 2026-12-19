# Auditoria de Segurança: Lav Au Jato

- **Data:** 2026-12-04
- **Modo:** somente leitura. Nenhum arquivo de código, banco, policy, configuração ou deploy foi alterado. O único arquivo criado é este relatório.
- **Commit auditado:** `276961b` (branch `main`).
- **Metodologia:** skill `auditoria-seguranca` (categorias A a I) adaptada ao contexto: um único proprietário, senha mais 2FA, sem cadastro público.
- **Legenda de status:** `CONFIRMADO` (evidência direta no código ou no ambiente local), `SUSPEITO` (indício que depende de uma condição não comprovada), `NÃO VERIFICÁVEL` (depende do Dashboard Supabase/Vercel/Asaas ou do banco remoto).
- **Regra de segredos:** nenhum valor de credencial foi exibido. As variáveis de ambiente foram inspecionadas apenas por nome e comprimento.

---

## 1. Stack e arquitetura detectadas

| Item | Evidência |
|---|---|
| Aplicação | Next.js 14.2.35 (App Router), React 18, TypeScript, Tailwind. SSR e route handlers. |
| Banco | Supabase (PostgreSQL) via `@supabase/supabase-js` 2.49.4. |
| Acesso a dados | Somente servidor, com a chave `service_role` (`src/lib/db/supabase.ts`, com `import 'server-only'`). O navegador nunca fala com o Supabase. |
| Autenticação | Senha única (`ADMIN_PASSWORD`) mais TOTP opcional (`ADMIN_2FA_SECRET`). Sessão própria: cookie assinado com HMAC-SHA256 (`src/lib/security/session.ts`). Não usa Supabase Auth, JWT nem NextAuth. |
| Isolamento | Não há multiusuário. O mecanismo de isolamento é o **RLS ativado sem policies** (backend-only) mais o **guard `isAuthenticated()` em cada route handler**. Não há `middleware.ts`. |
| Integrações | Asaas (REST, chave no servidor) e PIX estático (BR Code gerado localmente). |
| Deploy | Vercel (não há Dockerfile, CI, Helm nem Terraform). Não há `vercel.json`. |
| Edge Functions / RPC / Realtime / Webhooks | **Não existem no repositório** (ver §6). |

---

## 2. Resumo executivo

| Gravidade | Qtde | IDs |
|---|---|---|
| Crítica | 0 | n/a |
| Alta | 0 | n/a |
| Média | 4 | F-01, F-02, F-03, F-04 |
| Baixa | 8 | F-05 a F-12 |
| Informativa | 7 | I-01 a I-07 |

**Riscos centrais**

1. **Criptografia de dados pessoais falha aberta (F-01).** Se `PII_ENCRYPTION_KEY` faltar ou for curta em produção, `encryptPII` captura a exceção e grava o dado em texto puro, sem aviso ao usuário. A correção de segredos feita anteriormente causou esse efeito colateral.
2. **O 2FA é opcional por omissão (F-02).** Se `ADMIN_2FA_SECRET` estiver vazio ou ausente na Vercel, o login funciona só com a senha e nenhum aviso é exibido.
3. **O limite de tentativas de login não é persistente (F-03).** O `Map` em memória é por instância serverless e zera a cada cold start. Combinado com a janela de 6 dígitos do TOTP, o limite protege menos do que parece.
4. **Dependências (F-04).** O `npm audit` aponta o pacote `next` 14.2.35 com advisories de DoS, classificados como críticos pelo scanner. O impacto é de disponibilidade e a correção exige atualização de versão maior.

**Não foi encontrado:** SQL injection, XSS, SSRF, IDOR, mass assignment explorável, segredo em código, no histórico git ou no bundle, endpoint administrativo sem autenticação, nem exposição de `service_role` ao navegador.

> O estado do **Supabase remoto** (RLS efetivamente ativo, grants, configuração do bucket) e da **Vercel** (variáveis de ambiente) **não foi verificado**. Veja §8.

---

## 3. Pontos já protegidos (com evidência)

| # | Controle | Evidência |
|---|---|---|
| P-01 | Todas as rotas administrativas exigem sessão válida antes de qualquer lógica | `src/app/api/admin/data/route.ts:12-15` (`isAuthenticated`), `:42` (GET) e `:83` (POST); `src/app/api/admin/upload/route.ts:14-17` |
| P-02 | Cookie de sessão `HttpOnly`, `Secure` em produção, `SameSite=Strict`, `Path=/`, `maxAge` de 24 h | `src/app/api/auth/login/route.ts:73-81` |
| P-03 | CSRF mitigado: as rotas aceitam POST com cookie `SameSite=Strict`; não há GET com efeito colateral | `login/route.ts:78`, `data/route.ts` (mutação só em POST) |
| P-04 | Sem segredo padrão no código: sessão, PII e senha exigem variável de ambiente | `session.ts:5-12`, `pii-crypto.ts:4-15`, `login/route.ts:24-29` |
| P-05 | Sessão expira no servidor (24 h) e a assinatura é verificada antes de ler o payload | `session.ts:36-56` |
| P-06 | `service_role` só no servidor: `import 'server-only'` e nenhum `NEXT_PUBLIC_*` em `src` | `src/lib/db/supabase.ts:1`; busca por `NEXT_PUBLIC` sem resultados |
| P-07 | Nenhum valor de segredo do `.env` aparece em `.next/static` (o bundle do navegador) | Verificação feita por comparação de valores; só dado público do PIX aparece em `.next/server` |
| P-08 | `.env` ignorado pelo git e nunca commitado; só `.env.example` (valores vazios) é versionado | `.gitignore:24`; `git ls-files`; `git log --all -- .env` sem resultados |
| P-09 | Histórico git sem chaves reais: os padrões `sbp_`, `eyJhbGciOi`, `sb_secret_` não aparecem; `$aact_` aparece só como fragmento truncado de placeholder (ver I-05) | Varredura de `git log --all -p` com saída redigida |
| P-10 | Queries parametrizadas pelo query builder do Supabase; sem SQL concatenado | `storage.service.ts` (todas as consultas usam `.eq()`/`.insert()`/`.update()`); `grep` por `rpc(` e `.sql` sem resultados |
| P-11 | Sem mass assignment explorável: cada `upsert*` monta o registro com campos explícitos | `storage.service.ts:242-...` (`upsertClient`), `:300-...` (serviços, planos etc.) |
| P-12 | Slug do link de pagamento com 96 bits de entropia, não enumerável; links cancelados dão 404 | `storage.service.ts:427` (`randomBytes(12)`); `src/app/pagamento/[slug]/page.tsx:17` |
| P-13 | Sem XSS: único `dangerouslySetInnerHTML` é o JSON-LD, que escapa `<` (`\u003c`) e é montado a partir de campos do próprio cadastro | `src/app/page.tsx` (bloco `application/ld+json`); nenhum `innerHTML`, `eval` ou `new Function` em `src` |
| P-14 | Link do Instagram validado (`http`/`https`) ao salvar e ao ler | `storage.service.ts:20-30`, `:51`, `:222` |
| P-15 | Dados pessoais de clientes (nome, telefone, e-mail, CPF/CNPJ, endereço) criptografados com AES-256-GCM e IV aleatório | `storage.service.ts:242-250`; `pii-crypto.ts:20-35` |
| P-16 | Erros 5xx não expõem detalhes técnicos | `data/route.ts:17-24`; `src/lib/utils/errors.ts` |
| P-17 | Sem SSRF: o servidor só faz requisições a `api.asaas.com` ou `api-sandbox.asaas.com`, nunca a URL fornecida pelo usuário | `asaas.service.ts:12-13` |
| P-18 | Sem open redirect: o redirecionamento do login é fixo (`/admin`) | `login/route.ts:71`; `admin/login/page.tsx:43` |
| P-19 | Cabeçalhos de segurança: HSTS, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, `Permissions-Policy` | `next.config.mjs:13-45` |
| P-20 | Upload com autenticação, limite de 5 MB, lista de MIME e pasta de destino em allowlist; o nome do arquivo é gerado no servidor (sem path traversal) | `upload/route.ts:9-33`; `storage.service.ts:471-475` |

---

## 4. Achados confirmados

### Média

#### F-01: Criptografia de dados pessoais falha aberta
- **Status:** CONFIRMADO (comportamento do código). A exploração depende de uma condição de configuração (**NÃO VERIFICÁVEL** na Vercel).
- **Arquivo:** `src/lib/security/pii-crypto.ts:20-35` (`encryptPII`), `:40-61` (`decryptPII`)
- **Evidência:**
  ```ts
  try {
    const iv = crypto.randomBytes(16);
    const cipher = crypto.createCipheriv(ALGORITHM, getSecretKey(), iv); // lança se a chave faltar
    ...
  } catch (error) {
    console.error('Erro na criptografia PII:', error);
    return text; // devolve o texto puro
  }
  ```
- **Exploração / impacto:** `getSecretKey()` (linha 14) lança exceção quando `PII_ENCRYPTION_KEY` está ausente ou tem menos de 16 caracteres. A chamada está **dentro do `try`**, então a exceção é engolida e `encryptPII` devolve o dado em texto puro, que `upsertClient` grava no banco. O erro só aparece no log do servidor. O efeito é gravar CPF/CNPJ, telefone e endereço em claro. Em `decryptPII` (linhas 42, 46 e 59), um valor que falha na descriptografia também é devolvido como veio, o que esconde erros de chave.
- **Observação:** no `.env` local a variável tem 64 caracteres, então localmente funciona. O valor na Vercel não foi verificado.
- **Correção:** não capturar a exceção de configuração em `encryptPII` (deixar propagar, e a rota devolve erro genérico). Tratar apenas erros de formato em `decryptPII`, sem devolver texto cifrado como se fosse o dado.

#### F-02: 2FA é opcional por omissão
- **Status:** CONFIRMADO (código). A condição de exploração é **NÃO VERIFICÁVEL** (valor na Vercel).
- **Arquivo:** `src/app/api/auth/login/route.ts:23, 43-60`
- **Evidência:**
  ```ts
  const is2FAEnabled = Boolean(process.env.ADMIN_2FA_SECRET);
  ...
  if (is2FAEnabled) { ... }   // sem 2FA configurado, o bloco inteiro é ignorado
  ```
- **Exploração / impacto:** se `ADMIN_2FA_SECRET` não existir ou estiver vazio no ambiente de produção, a senha sozinha concede acesso total ao painel, sem nenhum aviso. Isso inclui criação de links de pagamento em produção e a exclusão de clientes no Asaas.
- **Condição:** no `.env` local a variável tem 16 caracteres, o que é compatível com um segredo TOTP em base32.
- **Correção:** tornar o 2FA obrigatório (falhar o login se faltar) ou, no mínimo, registrar no log de forma visível que o painel está sem 2FA.

#### F-03: Limite de tentativas de login não persistente e dependente do IP
- **Status:** CORRIGIDO NO CÓDIGO, NÃO PUBLICADO (aguardando aplicação da migration `20261219000000_login_rate_limit.sql` e deploy). Situação original: CONFIRMADO (armazenamento em memória); o IP forjável era **SUSPEITO**.
- **Correção implementada:** contador persistente na tabela interna `public.login_attempts` (RLS sem policies, só `service_role`), reservado de forma atômica (antes de avaliar credenciais) por `public.register_login_attempt` e `public.release_login_attempt` (`SECURITY INVOKER`, `search_path` vazio, `EXECUTE` só para `service_role`). Regra: 5 tentativas (senha ou TOTP) por IP em 15 min; a 5ª inicia o bloqueio de 15 min; durante o bloqueio as requisições são negadas sem alterar o registro (sem extensão) e a devolução da 5ª reserva (senha correta pedindo TOTP) remove o bloqueio; o bloqueio sempre expira; login completo limpa o contador. O IP é guardado só como HMAC-SHA256 com `PII_HMAC_SECRET`. O login falha fechado se o Supabase estiver indisponível ou, em produção, se não houver IP válido (IPv4/IPv6). IP lido de `x-vercel-forwarded-for`, `x-real-ip` e `x-forwarded-for`, nessa ordem. Detalhes em `database-hardening.md` §5.1. Não há limite global (decisão registrada) nem limite por conta.
- **Arquivos (estado original, antes da correção):** `src/lib/security/rate-limiter.ts:6`; `src/app/api/auth/login/route.ts:7-8, 11, 32, 54`
- **Evidência:**
  ```ts
  const attemptStore = new Map<string, RateLimitRecord>();          // rate-limiter.ts:6
  const rawIp = request.headers.get('x-forwarded-for') || ...;      // login/route.ts:7
  ```
- **Exploração / impacto:**
  - O `Map` vive na memória de cada instância. Em ambiente serverless cada instância tem o seu contador e ele zera a cada cold start. O limite de 5 tentativas por 15 minutos vale, na prática, por instância.
  - A chave do limite é o IP vindo de `x-forwarded-for`. Na Vercel esse cabeçalho é definido pela plataforma, então o risco de forjar é baixo. Fora da Vercel (proxy próprio) ele seria controlado pelo cliente.
  - Com a senha correta, a etapa de 2FA aceita códigos de 6 dígitos numa janela de ±1 passo (`session.ts:94`), ou seja 3 códigos válidos em 1.000.000. Sem um limite persistente, um atacante que já tenha a senha pode tentar muitos códigos.
- **Correção:** guardar tentativas e bloqueios em armazenamento persistente (por exemplo uma tabela no Supabase, ou Upstash/Redis) e limitar também por conta, não só por IP.

#### F-04: Dependências com advisories (resultado do `npm audit --omit=dev`)
- **Status:** CONFIRMADO (relatado pelo scanner). A explorabilidade é **SUSPEITA** para cada item.
- **Correção aplicada (pendente de build/validação):** `next` 14.2.35 → 16.5.3, `react`/`react-dom` 18.3.1 → 19.3.1, `@types/react` 19.3.4, `@types/react-dom` 19.3.0; `cookies()` e `params` assíncronos; Turbopack (padrão) com `turbopack.resolveAlias` no lugar do `webpack` customizado; `swcMinify` removido; script `next lint` removido (removido no Next 16 e o projeto não tinha ESLint configurado). Exige Node.js ≥ 20.9. Rode `npm ci`, `npm run build` e `npm audit --omit=dev` antes de publicar. `zod` (sem uso) segue pendente de remoção.
- **Arquivo:** `package.json`; `next.config.mjs:5-7`
- **Saída resumida:** 6 vulnerabilidades (1 crítica, 3 altas, 2 baixas).

| Severidade (scanner) | Pacote | Origem | Observação |
|---|---|---|---|
| Crítica | `next` (instalado 14.2.35) | direta | DoS pelo Image Optimizer com `remotePatterns` e DoS na deserialização de requisição com React Server Components. O projeto usa `images.remotePatterns` (`next.config.mjs:6`). Impacto de disponibilidade, não de confidencialidade. A correção do scanner é uma atualização de versão maior (breaking). |
| Alta | `zod` (direta) | direta | **O pacote não é importado em nenhum arquivo de `src`** (`grep "from 'zod'"` sem resultados), então é dependência sem uso. |
| Alta | `ws` | transitiva | Vem do `@supabase/realtime-js`. O projeto não usa Realtime. |
| Alta | `postcss` | transitiva | Roda só no build (não em produção). |
| Baixa | `@supabase/auth-js`, `@supabase/supabase-js` | direta/transitiva | O projeto não usa Supabase Auth. |

- **Correção:** remover `zod` (sem uso); planejar a atualização do `next` e testar o build; avaliar atualização do `@supabase/supabase-js`.

### Baixa

#### F-05: Sessão sem revogação, comparações sem tempo constante e TOTP reaproveitável
- **Status:** CONFIRMADO
- **Arquivos:** `session.ts:44` (`signature !== expectedSig`); `login/route.ts:31` (`password !== correctPassword`); `session.ts:107` (`sanitized === otp`); `src/app/api/auth/logout/route.ts:4-8`
- **Impacto:** o logout só apaga o cookie no navegador. Um cookie roubado vale por até 24 h, porque a sessão é sem estado e não há lista de revogação. Um código TOTP interceptado pode ser reutilizado na janela de validade (~90 s), porque não há registro de códigos usados. As comparações com `===` e `!==` não são de tempo constante. A exploração prática exige acesso à rede, então o risco é baixo.
- **Correção:** `crypto.timingSafeEqual` nas três comparações; guardar o último passo TOTP aceito; incluir um identificador de sessão revogável (ou rotacionar `ADMIN_SESSION_SECRET` no logout global).

#### F-06: Tamanho e imagens do upload dependem só do tipo declarado pelo cliente
- **Status:** CONFIRMADO
- **Arquivo:** `src/app/api/admin/upload/route.ts:25`; `src/lib/services/storage.service.ts:471-475`
- **Evidência:** `if (!ALLOWED.includes(file.type))` usa o `Content-Type` informado na requisição; não há checagem dos primeiros bytes (magic bytes). A compressão e a conversão para WebP/JPEG acontecem no navegador (`src/lib/utils/image-upload.ts`, marcado `'use client'`), então uma requisição feita direto à API as ignora. A extensão do arquivo é derivada do tipo declarado (`storage.service.ts:472`).
- **Impacto:** limitado, porque só o admin autenticado envia arquivos e o bucket restringe MIME e tamanho (se a configuração do bucket estiver como no `schema.sql`; ver §8). O risco é um arquivo que não é imagem ficar no bucket público.
- **Correção:** validar magic bytes no servidor e, se desejado, reprocessar a imagem.

#### F-07: `remotePatterns` com curinga `**.supabase.co`
- **Status:** CONFIRMADO
- **Arquivo:** `next.config.mjs:6`
- **Impacto:** o Image Optimizer do site aceita imagens de **qualquer** projeto Supabase, não só do seu. Alguém pode usar a otimização de imagens do site como proxy (consumo de banda e CPU). Isso se relaciona com o advisory de DoS do Image Optimizer em F-04.
- **Correção:** restringir `hostname` ao domínio exato do seu projeto (`<ref>.supabase.co`) e ao caminho do bucket (`pathname`).

#### F-08: Falta de Content-Security-Policy
- **Status:** CONFIRMADO
- **Arquivo:** `next.config.mjs:13-45`
- **Impacto:** há HSTS e outros cabeçalhos, mas não CSP. Hoje não foi encontrada falha de XSS, então o CSP seria defesa em profundidade.
- **Correção:** adicionar CSP (com `script-src` compatível com o JSON-LD inline e com o Next).

#### F-09: Cliente "excluído" continua no banco e ficheiros públicos não são apagados
- **Status:** CONFIRMADO
- **Arquivos:** `storage.service.ts:287-290` (`deleteClient` faz `update ... is_deleted: true`); `storage.service.ts:471-480` (só há `upload` e `getPublicUrl`, sem `remove`)
- **Impacto:** ao excluir um cliente, os dados pessoais criptografados permanecem na tabela `clients` e os pets permanecem na `pets`. Fotos de pets enviadas (pasta `pets`) e imagens trocadas ficam no bucket público e continuam acessíveis por quem tiver a URL. Isso é relevante para pedidos de exclusão de dados (LGPD). O nome do arquivo tem timestamp mais 48 bits aleatórios, então não é enumerável.
- **Correção:** definir política de retenção (exclusão definitiva após um prazo) e remover do Storage os arquivos órfãos.

#### F-10: Operações sem transação e sem idempotência
- **Status:** CONFIRMADO
- **Arquivos:** `storage.service.ts:258-...` (`upsertClient`: apaga os pets e depois insere); `data/route.ts:131-189` (criação de link de pagamento); `storage.service.ts:455-...` (`reorderItems` ignora erros por item)
- **Impacto:** se a inserção dos pets falhar depois do `delete`, os pets do cliente são perdidos. Dois cliques em "Gerar link" criam dois links no Asaas. Falhas individuais na reordenação passam sem erro. É risco de integridade, não de segurança direta, e só o admin dispara essas operações.
- **Correção:** função SQL transacional (RPC) para a troca de pets; chave de idempotência na criação do link; checar erros na reordenação.

#### F-11: Valores fornecidos pelo admin vão a caminhos de API e a campos de imagem sem validação
- **Status:** CONFIRMADO (código); exploração exige sessão de admin comprometida.
- **Arquivos:** `asaas.service.ts:70` (`/customers/${c.asaasCustomerId}`), `:92`, `:120-123`; `data/route.ts:111, 132`; `storage.service.ts:271, 304, 358, 369-372, 388, 408` (campos `photo_url`, `image`, `url` gravados como vieram)
- **Impacto:** o `asaasCustomerId` vem do corpo da requisição e é concatenado no caminho da API do Asaas, sem validar o formato. Os campos de URL de imagem não são validados, enquanto `next/image` só aceita hosts autorizados (F-07), então uma URL fora da lista quebraria a página pública. Ambos exigem sessão de admin.
- **Correção:** validar `asaasCustomerId` com `/^cus_[A-Za-z0-9]+$/` e URLs de imagem como `https` do seu bucket.

#### F-12: Operações irreversíveis no Asaas disparadas só pela sessão
- **Status:** CONFIRMADO
- **Arquivo:** `data/route.ts:96-101` (exclusão de cliente no Asaas); `asaas.service.ts:91-97`
- **Impacto:** o sistema roda com a chave de produção (`ASAAS_IS_SANDBOX` configurado como `false` no `.env` local). Uma sessão de admin sequestrada pode apagar clientes no Asaas e criar links de pagamento reais. Não há reautenticação nem confirmação no servidor para essas ações; a única confirmação é a do navegador. Combina com F-02 e F-03.
- **Correção:** reautenticação (por exemplo exigir o código 2FA) para ações destrutivas.

---

## 5. Informativos

| ID | Arquivo:linha | Observação |
|---|---|---|
| I-01 | `login/route.ts:68` | `is2FAVerified: true` é gravado sempre, mesmo sem 2FA configurado, e nenhuma rota lê esse campo (`data/route.ts:12-15`). |
| I-02 | `login/route.ts:35, 56` | A mensagem de erro informa as tentativas restantes. Útil para quem tenta adivinhar a senha, sem vazamento de dado. |
| I-03 | `.env` | `ADMIN_SESSION_SECRET` e `PII_HMAC_SECRET` aparecem duas vezes. Se os valores forem diferentes, o resultado depende de qual linha o carregador usa. `PII_HMAC_SECRET` só é usado por `hashPII`, que não é chamada em nenhum lugar de `src`. |
| I-04 | `.env` | `ADMIN_PASSWORD` tem 13 caracteres. A senha fica em texto no ambiente e é comparada diretamente (sem hash). Para um único proprietário isso é aceitável, mas a força da senha não foi avaliada. |
| I-05 | histórico git: commits `80d2598` e `12c2833`, `src/app/admin/page.tsx` | Aparece um fragmento `$aact_…` dentro de um `placeholder`. Ele é truncado (12 caracteres seguidos de reticências, contra 166 da chave real em uso) e foi classificado como texto de exemplo, não como chave. O placeholder já foi removido do código atual. |
| I-06 | `asaas.service.ts:37`, `data/route.ts:220`, `data/route.ts:78` | Os logs de erro gravam o corpo da resposta do Asaas e objetos de erro. Nenhum `console.*` imprime senha, token ou chave (varredura por `console.` em `src`). Mesmo assim vale cuidado com o que o Asaas e o Supabase devolvem em mensagens de erro. |
| I-07 | `src/app/pagamento/[slug]/page.tsx:17-` | A página pública do link mostra o primeiro nome do cliente, o item, o valor e a descrição a quem tiver o slug. É o comportamento esperado de um link de pagamento. |

---

## 6. Categorias que não se aplicam ou não existem no projeto

| Categoria | Resultado |
|---|---|
| Edge Functions Supabase | Não existem. Não há pasta `supabase/functions` (só `supabase/schema.sql`). |
| Webhooks | Não existem. Não há rota de webhook do Asaas, então não há assinatura a verificar. |
| Realtime | Não é usado. Buscas por `realtime`, `channel(` e `functions.invoke` em `src` sem resultados. |
| RPCs, views, funções, triggers | Não existem. `schema.sql` não tem `create function`, `create view`, `create trigger`, `security definer`, `grant` nem `revoke` (busca confirmada). |
| Supabase Auth (MFA, AAL, e-mail, OAuth, redirect URLs) | Não é usado. A autenticação é própria. |
| Multiusuário, tenant, IDOR entre contas | Não se aplica: há um único proprietário. As ações por `id` são todas protegidas pela sessão do admin (P-01). |
| Command injection, path traversal | Não há `exec`/`spawn` nem caminhos de arquivo vindos do usuário. O nome do arquivo no Storage é gerado no servidor (`storage.service.ts:471-475`). |
| CI/CD, Docker, Helm, Terraform | Não existem no repositório. |

---

## 7. Inventário

### 7.1 Tabelas (arquivo `supabase/schema.sql`)

| Tabela | Linha | RLS no schema | Policies no schema | Classificação | Quem acessa (no código) |
|---|---|---|---|---|---|
| `site_config` | 9 / RLS 157 | Ativado | Nenhuma | **Pública (leitura pelo servidor)**: telefone, Instagram, endereço, horário, imagem do cartão fidelidade | O servidor lê para as páginas públicas e grava pelo admin |
| `services` | 54 / 160 | Ativado | Nenhuma | **Pública (leitura pelo servidor)** | Idem |
| `plans` | 69 / 161 | Ativado | Nenhuma | **Pública (leitura pelo servidor)** | Idem |
| `promotions` | 85 / 162 | Ativado | Nenhuma | **Pública (leitura pelo servidor)** | Idem |
| `products` | 99 / 163 | Ativado | Nenhuma | **Pública (leitura pelo servidor)** | Idem |
| `portfolio_posts` | 112 / 164 | Ativado | Nenhuma | **Pública (leitura pelo servidor)** | Idem |
| `workspace_photos` | 125 / 165 | Ativado | Nenhuma | **Pública (leitura pelo servidor)** | Idem |
| `clients` | 23 / 158 | Ativado | Nenhuma | **Administrativa / backend-only** (dados pessoais, criptografados na aplicação) | Só rotas `/api/admin/*` |
| `pets` | 38 / 159 | Ativado | Nenhuma | **Administrativa / backend-only** | Só rotas `/api/admin/*` |
| `payment_links` | 133 / 166 | Ativado | Nenhuma | **Administrativa**; a leitura por `slug` alimenta a página pública `/pagamento/[slug]` | Admin e `getPaymentLinkBySlug` |

> Observação de classificação: as tabelas "públicas" **não têm policy de leitura**. As páginas públicas as lêem pelo servidor, com `service_role`, que ignora o RLS. Isso é consistente com o desenho backend-only: a chave `anon` não consegue ler nada direto. Ausência de policies não foi tratada como vulnerabilidade.

### 7.2 Policies, grants e roles
- **Policies:** nenhuma no repositório (`grep -i policy` sem resultados).
- **GRANT/REVOKE:** nenhum no repositório. As permissões efetivas para `anon` e `authenticated` dependem dos *default privileges* do projeto Supabase e **não foram verificadas** (§8).
- **BYPASSRLS:** o papel `service_role` tem BYPASSRLS por padrão no Supabase (comportamento padrão da plataforma, não verificado no projeto). `FORCE ROW LEVEL SECURITY` não é usado e não é necessário neste desenho.

### 7.3 Buckets (Storage)

| Bucket | Definição | Visibilidade | Limites no schema | Policies em `storage.objects` |
|---|---|---|---|---|
| `site-images` | `schema.sql:169-171` e `storage.service.ts` (constante `IMAGE_BUCKET`) | **Público** | 5 MB; MIME `image/jpeg`, `image/png`, `image/webp` | Nenhuma no repositório |

- Download por URL pública não depende de policy de leitura. A **listagem** e a escrita exigiriam policies, que não existem, então o acesso anônimo de escrita e listagem deve estar negado. **Isso deve ser confirmado no Dashboard.**
- O `insert ... on conflict (id) do nothing` não altera um bucket que já exista. Se o bucket foi criado antes pelo Dashboard, **os limites do schema podem não estar valendo** (§8).
- Pastas usadas no upload (`upload/route.ts:10`): `services`, `plans`, `portfolio`, `workspace`, `promotions`, `products`, `pets`, `config` e `misc`.

### 7.4 Rotas

| Rota | Método | Exposição | Autenticação | Arquivo |
|---|---|---|---|---|
| `/api/auth/login` | POST | Pública | Senha mais 2FA (opcional, F-02), com limite de tentativas (F-03) | `src/app/api/auth/login/route.ts` |
| `/api/auth/logout` | POST | Pública | Nenhuma (só apaga o cookie) | `src/app/api/auth/logout/route.ts` |
| `/api/admin/data` | GET | Admin | `isAuthenticated()` (`:42`) | `src/app/api/admin/data/route.ts` |
| `/api/admin/data` | POST | Admin | `isAuthenticated()` (`:83`) | idem |
| `/api/admin/upload` | POST | Admin | sessão (`:14-17`) | `src/app/api/admin/upload/route.ts` |
| `/admin`, `/admin/login` | página | Pública (só entrega a casca da página; dados vêm da API protegida) | n/a | `src/app/admin/` |
| `/`, `/produtos` | página | Pública | n/a | `src/app/page.tsx`, `produtos/page.tsx` |
| `/pagamento/[slug]` | página | Pública, protegida pelo `slug` não enumerável | n/a | `src/app/pagamento/[slug]/page.tsx` |

**Recursos de `POST /api/admin/data` (`data/route.ts`):** `client` (salvar e excluir, sincronizado com o Asaas, `:95-120`), `paymentLink` (criar e excluir, `:123-193`), `service`, `plan`, `portfolio`, `workspace`, `promotion`, `product` (`:196-211`), `config` (`:213-216`), `reorder` (`:89-92`). Todas passam pelo mesmo guard (P-01).

### 7.5 Cobertura da leitura
- **Lidos linha a linha:** `session.ts`, `rate-limiter.ts`, `pii-crypto.ts`, `login/route.ts`, `logout/route.ts`, `upload/route.ts`, `data/route.ts` (todas as ações), `supabase.ts`, `asaas.service.ts`, `errors.ts`, `next.config.mjs`, `schema.sql`, trechos de `storage.service.ts` (config, clientes, links de pagamento, upload, reordenação), `pix.ts` (cabeçalho e leitura de variáveis), `image-upload.ts` (cabeçalho).
- **Varreduras por padrão em todo `src`:** `dangerouslySetInnerHTML`, `innerHTML`, `eval`, `new Function`, `localStorage`, `NEXT_PUBLIC`, `console.*`, `rpc(`, `realtime`, `webhook`, `href`/`src` com valores dinâmicos.
- **Excluídos:** `node_modules`, `.next` (usado só para a verificação de bundle), `package-lock.json` (usado só pelo `npm audit`).

---

## 8. O que depende do Dashboard ou do acesso remoto (NÃO VERIFICÁVEL)

Nenhuma consulta foi feita ao Supabase remoto, à Vercel ou ao Asaas. Verifique:

1. **RLS efetivo:** em *Database → Tables*, confirme que as 10 tabelas mostram "RLS enabled", ou rode:
   ```sql
   select schemaname, tablename, rowsecurity from pg_tables where schemaname = 'public' order by tablename;
   ```
2. **Policies existentes** (não deveria haver nenhuma, ou só as que você criou):
   ```sql
   select schemaname, tablename, policyname, cmd, roles, qual, with_check from pg_policies where schemaname in ('public','storage');
   ```
3. **Grants para `anon` e `authenticated`:**
   ```sql
   select table_name, grantee, privilege_type from information_schema.role_table_grants
   where table_schema = 'public' and grantee in ('anon','authenticated') order by table_name, grantee;
   ```
   Como defesa em profundidade, considere revogar tudo de `anon` e `authenticated` nas tabelas do `public`.
4. **Bucket `site-images`:** confira em *Storage → Buckets* se é público, o limite de tamanho e os MIME permitidos realmente aplicados (podem diferir do `schema.sql` se o bucket já existia).
5. **Schemas expostos na Data API:** em *Settings → API → Exposed schemas*, confirme que só o necessário está exposto.
6. **Variáveis de ambiente na Vercel:** confirme `ADMIN_PASSWORD`, `ADMIN_2FA_SECRET` (não vazia), `ADMIN_SESSION_SECRET` (mínimo 32 caracteres), `PII_ENCRYPTION_KEY` e `PII_HMAC_SECRET` (mínimo 16 caracteres), `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `ASAAS_API_KEY` e `ASAAS_IS_SANDBOX`. Confirme também que não há duplicatas (I-03).
7. **Rotação de credenciais compartilhadas no chat:** o token pessoal `sbp_…` do Supabase e a chave do Asaas foram colados em conversas anteriores. Não aparecem no repositório, mas confirme que foram revogados e substituídos.
8. **Supabase Auth, Edge Functions e Realtime:** não são usados; confirme no Dashboard que não há funções nem canais criados por outro caminho.
9. **Dados já gravados em texto puro:** se `PII_ENCRYPTION_KEY` já faltou em algum momento (F-01), alguns registros de `clients` podem estar sem criptografia. Um valor cifrado tem o formato `iv:tag:dados` (três partes separadas por `:`).

---

## 9. Plano de correção

### P1 (fazer primeiro)
1. **F-01:** fazer `encryptPII` falhar de forma explícita quando faltar chave. Conferir no banco se existem registros de clientes em texto puro.
2. **F-02:** tornar o 2FA obrigatório e confirmar o valor de `ADMIN_2FA_SECRET` na Vercel.
3. **F-03:** *(código e migration prontos, aguardando aplicação e publicação)* limite de tentativas de login persistente por IP no Supabase. Um limite adicional por conta ou global não foi implementado de propósito.
4. §8, itens 1 a 7: validar RLS, grants, bucket e variáveis da Vercel no Dashboard. Rotacionar as chaves compartilhadas no chat.

### P2
5. **F-04:** remover `zod` (sem uso); planejar a atualização do `next` (versão maior, com teste do build) e avaliar atualizar `@supabase/supabase-js`.
6. **F-07:** restringir `remotePatterns` ao domínio exato do projeto.
7. **F-12:** exigir reautenticação (2FA) para excluir clientes e gerar links de pagamento.
8. **F-05:** `timingSafeEqual`, registro do último código TOTP usado e sessão revogável.
9. **F-09:** política de retenção para clientes excluídos e limpeza de arquivos órfãos no Storage.

### P3
10. **F-06:** validar magic bytes no upload.
11. **F-08:** adicionar CSP.
12. **F-10:** transação para a troca de pets, idempotência na criação de links e checagem de erros na reordenação.
13. **F-11:** validar `asaasCustomerId` e URLs de imagem.
14. Remover duplicatas do `.env` (I-03) e retirar o código sem uso (`hashPII`).
15. Lacuna de cobertura: criar testes automatizados de autorização das rotas administrativas (§10).

---

## 10. Testes e validação em ambiente local ou de desenvolvimento

**Lacuna de cobertura (não é vulnerabilidade):** o projeto **não tem testes automatizados** (nenhum arquivo `*.test.*` ou `*.spec.*`, sem script `test` no `package.json`) e não tem CI. Não há pgTAP. Como o acesso ao banco é só pelo servidor com `service_role`, testes de RLS por usuário não se aplicam do jeito multiusuário, mas valem testes de que `anon` não lê nem grava.

Procedimentos sugeridos (use um projeto Supabase de desenvolvimento com dados fictícios; nunca produção):

1. **Rotas protegidas sem sessão** (esperado `401`):
   ```bash
   curl -i http://localhost:3000/api/admin/data
   curl -i -X POST http://localhost:3000/api/admin/data -H 'content-type: application/json' -d '{"action":"delete","resource":"client","id":"x"}'
   curl -i -X POST http://localhost:3000/api/admin/upload
   ```
2. **Cookie forjado** (esperado `401`): enviar `Cookie: lava_admin_session=abc.def`.
3. **Acesso anônimo ao banco** (usar a chave `anon` do projeto de desenvolvimento; esperado lista vazia ou erro 401/403):
   ```bash
   curl "$SUPABASE_URL/rest/v1/clients?select=*" -H "apikey: $ANON_KEY" -H "Authorization: Bearer $ANON_KEY"
   curl "$SUPABASE_URL/storage/v1/object/list/site-images" -X POST -H "apikey: $ANON_KEY" -H "Authorization: Bearer $ANON_KEY" -H 'content-type: application/json' -d '{"prefix":""}'
   ```
4. **Login sem 2FA configurado:** subir o app localmente sem `ADMIN_2FA_SECRET` e verificar que entra só com a senha (confirma F-02).
5. **Criptografia sem chave:** subir localmente sem `PII_ENCRYPTION_KEY`, salvar um cliente fictício e conferir na tabela se o telefone ficou em texto puro (confirma F-01).
6. **Scanners complementares:**
   ```bash
   npm audit --omit=dev
   npx gitleaks detect --source . --redact
   npx semgrep --config p/typescript --config p/nextjs src
   ```
