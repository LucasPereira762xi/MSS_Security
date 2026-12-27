# Fase 3 — plano local

Escopo autorizado: política REST por template e método declarado, com estados `inherit`, `allow` e `deny`. O veto de endpoint da Fase 2 continua prioritário; `allow` apenas remove veto MSS por método e nunca altera ACL nativa. Não ativar enforcement na loja local.

## Decisões

- Estender `Engine::evaluate()` com leitura de política por método somente após a política de endpoint. Motivo novo: `method_disabled`; HTTP 403.
- Persistir regras em tabela própria `mss_api_firewall_method_policy`, chave SHA-256 de `template|MÉTODO`. `inherit` remove a regra explícita; regra removida do catálogo permanece armazenada, mas aparece obsoleta e não pode ser editada enquanto ausente.
- `Repository` valida template e método exatos no catálogo com status `present`, mantém snapshot cacheado e invalida-o após alteração. Evento administrativo `api.method.policy_changed` inclui template e método, sem dados de request.
- `Guard` continua usando `Request::getHttpMethod()`, que o `Router` usa para selecionar rotas. A versão instalada aceita GET, POST, PUT e DELETE e não implementa override por header neste objeto. Método inválido permanece erro nativo.
- Na listagem, cada linha mostra política explícita e estado efetivo, com POST, form key, ACL e confirmação existentes. Rotas obsoletas exibem o estado salvo sem permitir alteração.

## Casos de teste

1. GET permitido e POST negado no mesmo template; `allow` não supera veto de endpoint.
2. Método não registrado mantém falha nativa; header de override não troca a identidade da rota.
3. Alterar regra invalida snapshot; `inherit` remove regra; refresh preserva regra existente e marca método removido como obsoleto.
4. O veto ocorre antes da chamada ao serviço; GET, POST, PUT e DELETE declarados seguem o método efetivo do Magento.

## Limite de homologação

O banco local ainda não possui a tabela da Fase 2 e `setup:db:status` aponta migrações pendentes. Até haver instalação isolada, testes HTTP reais de bloqueio, tela e reversão permanecem pendentes.
