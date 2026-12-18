# Security Review — manausdev/respawn-diário

**Data:** 2026-12-18 · **Branch analisada:** main (c09ca374) · **Auditoria:** AppSec manual + GitHub API (Code Scanning/Dependabot indisponíveis por escopo do token)

## Achados

| # | Severidade | Arquivo | Linhas | Vulnerabilidade | Confiança |
| --- | --- | --- | --- | --- | --- |
| 1 | 🟠 ALTO | server.js | 11-12 | Fallbacks hardcoded de JWT_SECRET/JWT_REFRESH_SECRET permitem forjar tokens de acesso/refresh se env ausente | Alta |
| 2 | ⚪ BAIXO | .env.example | 6 | Placeholder de JWT com valor realista pode ser copiado para produção | Alta |
| 3 | ⚪ BAIXO | server.js | 23 | express.static(__dirname) expõe o diretório da aplicação | Média (issue #4 existente) |
| 4 | ⚪ BAIXO | server.js | ~350 | POST /api/users sem autenticação grava senha antes de hash | Média (issue #5 existente) |

## Correções (branch security/harden-jwt-secrets)

- **server.js**: removidos fallbacks `'respawn_secret'`/`'respawn_refresh_secret'`; servidor agora falha rápido com mensagem clara se as env não estiverem definidas (Refs #3).
- **.env.example**: placeholders trocados por valores claramente não-utilizáveis + instruções de geração de chave forte.

## Testes

- `node --check server.js` — OK.
- Verificação manual: nenhum uso adicional de segredo default no código.

## Pendências

- Issues #4 e #5 (pré-existentes) requerem correção funcional separada.
- Se tokens foram emitidos em produção com `respawn_secret`, considerar rotação de segredo e invalidação de sessões.