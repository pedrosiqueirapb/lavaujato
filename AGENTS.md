# Orientações para agentes

## Grafo de conhecimento (Graphify)

Este projeto tem um mapa local do código em `graphify-out/` (não versionado, listado no `.gitignore`).
Ele é um **mapa auxiliar**: não substitui a leitura e a verificação do código original.

1. Consulte `graphify-out/GRAPH_REPORT.md` e `graphify-out/graph.json` **antes** de pesquisar arquivos em grande escala.
2. Para achar componentes, funções e dependências, use consultas específicas: `graphify query "<pergunta>"`, `graphify explain "<nome>"`.
3. Quando uma alteração envolver vários módulos, consulte os caminhos entre eles: `graphify path "A" "B"`.
4. Use o grafo para estimar o impacto provável de uma alteração (quem chama e quem importa o símbolo).
5. **Confirme no código original antes de modificá-lo.**
6. Não trate relações `INFERRED` como fatos confirmados; só `EXTRACTED` vem direto do código.
7. Quando o código mudar, atualize com a atualização incremental oficial: `/graphify . --update`.

Limites: o grafo não extrai tabelas nem relações de SQL. Para o banco, use `supabase/migrations/`,
`supabase/schema.sql` e `docs/security/database-hardening.md`. Para tarefas em um ou dois arquivos já
conhecidos, ler o arquivo direto é mais barato do que consultar o grafo.

## Segurança

- Nunca abra, exiba ou versione arquivos `.env` reais; use `.env.example` como referência.
- Não grave dados pessoais sem criptografia nem registre IP, senhas, TOTP ou segredos em logs.
- Contexto de segurança: `docs/security/audit.md` e `docs/security/database-hardening.md`.
