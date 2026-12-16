# MSS Security API Firewall — Fase 4

## Escopo executado

- O interceptor REST resolve a rota nativa e lê `UserContextInterface` apenas nas rotas declaradas `anonymous` quando a política guest está ativa. Tipos autenticados exigem ID positivo; tipo guest ou identidade ausente permanecem guest. A validação e ACL nativas acontecem antes do veto MSS.
- `mss_api_firewall/guest/deny_guest` tem padrão `0` e depende do switch mestre. O motor aplica `guest_denied` depois dos vetos de endpoint e método.
- Exceções explícitas por template ou por template e método ficam em `mss_api_firewall_guest_exception`, com snapshot, invalidação, validação contra catálogo `anonymous` presente e evento de auditoria. A UI Admin oferece os dois controles e avisa sobre impacto em login e checkout.
- Nenhuma política guest é ativada automaticamente.

## Inventário e impacto

O catálogo local contém rotas anônimas para `/V1/integration/admin/token`, `/V1/integration/customer/token`, criação/recuperação de cliente, `/V1/guest-carts`, itens, billing, shipping, payment, totais e pedido. Ativar a negativa global sem exceções interrompe login por API e checkout guest. Antes de ativar em qualquer loja, revisar todas as rotas anônimas usadas por storefront, integrações e extensões, incluindo `/V1/pagarme/tdstoken` presente neste catálogo.

## Verificação no Docker isolado

- Unitários: 30 testes, 71 asserções. Integração: 9 testes, 79 asserções. Módulo pai: 62 testes, 174 asserções. PHP lint e `git diff --check` passaram.
- `setup:di:compile` passou; XMLs alterados foram validados contra os XSDs do Magento, incluindo o resolvedor URN para o schema declarativo. A tabela da Fase 4 foi criada no banco isolado com a estrutura declarada; `setup:db:status` já apontava pendências antes dessa criação e a implantação por `setup:upgrade` continua pendente.
- HTTP: com ambos switches desligados, directory 200 e carrinho inexistente 404. Com ambos ligados, directory 403, token inválido 403, carrinho guest inexistente 403; `self` retornou 401 nativo. Com exceções GET, directory 200 e carrinho inexistente 404 nativo. Endpoint desabilitado prevaleceu sobre exceção com 403. Desligar o switch mestre devolveu directory 200.
- Token temporário de um cliente existente recebeu 200 na rota anônima com a negativa guest ativa e foi removido no `finally`. Regras de teste e valores originais dos switches também foram restaurados.

## Limites

- Não houve login Admin interativo. A listagem de endpoints agora é um UI Component nativo; suas ações de política usam a coluna de ações do Magento com POST, form key e confirmação. XML, DI, coleção, montagem e renderização foram validados via CLI, mas ainda falta inspeção visual em sessão Admin autenticada.
- O teste de checkout usou ID de carrinho inexistente para evitar criação de pedido; comprova passagem pelo firewall e retorno nativo 404, não uma compra concluída.
- Async/bulk e GraphQL não foram ampliados nesta fase.

Parar após Fase 4. A Fase 5 exige autorização separada.
