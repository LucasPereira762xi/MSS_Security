# MSS Security API Firewall — progresso

## Fase 8 — monitoramento REST (26/12/2026)

- Implementação local autorizada: coleta horária agregada, modo observe sem veto MSS, retenção configurável, tela Admin feita como listing UI component Magento e indicadores do pai. Nenhuma linha individual de request é armazenada.
- O teste HTTP inicial usou tabela temporária. Após correção da tela, a tabela persistente existente no Magento local recebeu cinco chamadas REST reais, totalizando cinco registros agregados; coleta local ligada, observe e enforcement desligados. Veja `docs/superpowers/evidence/mss-api-firewall-phase-8.txt`.
- Gate aberto: `setup:db:status` ainda indica schema declarativo desatualizado; não houve sessão Admin autenticada nem matriz HTTP de observe e carga representativa. Fase 9 não iniciada.

## Fase 7 — rate limiting REST (26/12/2026)

- Autorizada após o usuário informar que testou as fases anteriores. Implementação local em validação; plano em `docs/superpowers/plans/2026-12-26-api-firewall-phase-7.md` e resultados em `docs/superpowers/evidence/mss-api-firewall-phase-7.txt`.
- Regras global, endpoint e método, janela fixa UTC, contador transacional InnoDB compartilhado, identidade nativa ou IP canônico de guest, 429 vazio com `Retry-After`, cron de limpeza e editor Admin. O switch permanece `0` e não há regra de taxa persistida após o teste HTTP.
- Teste real no Nginx Docker: duas chamadas 200 e a terceira 429 para limite temporário 2/60. Dezesseis processos concorrentes no mesmo banco obtiveram contagens 1–16. As tabelas criadas para o teste foram removidas; `setup:upgrade` normal não foi executado porque o dry-run também incluiu alteração do schema Swissup.
- Gate aberto: instalar schema via upgrade controlado, navegar e salvar no Admin autenticado, validar ACL/CSRF reais e a carga/transportes necessários para a loja. Fases 8–11 não iniciadas.

## Resumo em 22/12/2026

- Fases 1–4: implementação presente; ver as lacunas de homologação nas seções abaixo. Fases 9–11: não iniciadas. As Fases 7 e 8 estão registradas acima.
- Fase 5: código de allowlist de IP, testes e matriz HTTP técnica documentados em `docs/superpowers/evidence/mss-api-firewall-phase-5.txt`. Ainda sem `setup:upgrade` completo e sem verificação da UI em sessão Admin autenticada. O gate continua aberto. As mudanças da Fase 5 permanecem locais e sem commit.
- Rechecagem posterior do banco em 22/12: `mss_api_firewall_ip_policy` está presente com sete colunas previstas e zero linhas. O registro de 16/12 dizia que a tabela temporária daquele teste havia sido removida; não há evidência aqui de quando ou como a tabela atual foi criada. `mss_api_firewall_integration_policy` ainda está ausente e `setup:db:status` continua pendente.
- Fase 6: início autorizado pelo pedido de 22/12/2026; restrições por integração autenticada serão implementadas sem ativar o firewall. O plano de execução local da fase será registrado separadamente.
- Rechecagem em 22/12: `module:status` mostrou pai e filho habilitados; `config:show mss_api_firewall/general/enabled` retornou `0`; `setup:db:status` indicou schema desatualizado; PHPUnit Unit do filho passou com 55 testes e 154 assertions. Nenhuma regra foi alterada nessa rechecagem.

## Fase 6 — restrições por integração autenticada (22/12/2026)

- Estado: implementação local em validação, sobre as alterações ainda sem commit da Fase 5. Plano local em `docs/superpowers/plans/2026-12-22-api-firewall-phase-6.md`. Gate de homologação aberto.
- Arquitetura: `UserContextInterface` fornece tipo/ID autenticados após `RequestValidator`; o motor aplica regras cumulativas por endpoint e método depois de endpoint, método, guest e IP. `allowlist` filtra integrações e `integration_only` é separado e opt-in. `Directory` lê somente ID/nome/status da tabela nativa `integration`; o serviço Magento `IntegrationServiceInterface::get()` não foi usado porque carrega credenciais OAuth. O status é consultado no momento da decisão, evitando aceitar ID que ficou inativo após salvar a regra.
- Persistência: tabela própria `mss_api_firewall_integration_policy`, snapshot cacheado por 60 segundos e invalidado após POST Admin. Alterações publicam `api.integration.policy_changed` pelo contrato do pai, sem token/segredo. A tabela ainda não foi instalada via `setup:upgrade` completo.
- TDD: `IntegrationPolicyEngineTest` falhou antes da implementação para integração fora da lista, `integration_only`, integração inativa e ID ausente; depois passou. `IntegrationPolicyRepositoryTest` começou com classe ausente e passou com tabela temporária. Testes de POST, formulário e ações Admin começaram RED e terminaram GREEN. Um teste novo do guard teve falha confirmada com identidade deliberadamente removida e passou após restauração. A consulta de estado repetida nas duas regras foi identificada por RED e reduzida a uma consulta por request.
- Verificação técnica: Unit filho 69 testes/182 assertions, Integration filho 11/109, Unit pai 63/177; ver `docs/superpowers/evidence/mss-api-firewall-phase-6.txt`. XMLs validados pelos XSDs Magento; `setup:di:compile` concluiu; formulário UI Component instanciado na área adminhtml por CLI; seletor consultou sete integrações ativas sem imprimir nomes. Switch global `0`.
- Pendente: `setup:upgrade` normal devido a migrações alheias já pendentes, sessão Admin autenticada e teste HTTP com duas integrações reais, integração revogada e usuário comum. ERP/checkout e async/bulk continuam não homologados. Não ativar enforcement por causa desta implementação.

## Fase 1 — descoberta REST

- Estado: implementação local em validação; instalação e UI ainda não homologadas.
- Ambiente inspecionado: Magento Open Source 2.4.6-p5, PHP 8.1 no projeto; pai `MSS_Security` na branch `feat/security-record-publisher` e contrato `RecordPublisherInterface` compatível.
- Decisão: módulo irmão, configuração Webapi mesclada via `ConfigInterface`, catálogo persistido com chave `template|método`, atualização manual e cron diário. Nenhum hook REST/GraphQL nesta fase.
- Cobertura verificada: 5 testes unitários do filho (14 assertions), 1 teste de integração DB com tabelas temporárias (10 assertions), 62 testes unitários do pai (174 assertions), PHP lint e validação dos 8 XMLs pelos XSDs do Magento. Consulta real de configuração Webapi em ambiente local: 308 templates, 391 combinações método/rota; `/V1/guest-carts|POST` anonymous e `/V1/carts/mine|GET` self.
- Estado observado posteriormente: o módulo filho apareceu habilitado no Magento local, as duas tabelas da Fase 1 existem e o catálogo possui 391 linhas. A habilitação/instalação não foi feita nesta execução. ACL/CSRF, launcher e screenshot ainda não foram observados. Com o switch desligado, GET REST anônimo `/V1/directory/countries` respondeu 200 e GraphQL `{__typename}` respondeu 200.

## Fase 2 — política por endpoint

- Estado: implementação local em validação; o módulo apareceu habilitado no Magento local, mas a nova tabela de política ainda não existe e o enforcement efetivo segue desligado (`0`).
- Arquitetura: `RequestValidator::validate()` nativo primeiro, depois resolução por `Router::match()` e veto pelo template. Tabela própria, snapshot de 60 segundos com invalidação, kill switch nativo de configuração, auditoria e evento de bloqueio limitado. UI POST com confirmação, form key e ACL `manage`.
- Cobertura comprovada até agora: 14 testes unitários do filho (36 assertions), 3 testes de integração com DB temporário/roteador real (24 assertions), 62 testes unitários do pai (174 assertions), PHP lint, sintaxe JavaScript e 11 XMLs válidos nos XSDs Magento. A integração com `PathProcessor` e `Router` reais cobre store code e rota parametrizada. `setup:di:compile` passou e a cadeia REST compilada inclui `mss_api_firewall_rest_guard` após o plugin reCAPTCHA. Com o switch desligado, GET REST anônimo respondeu 200, rota REST desconhecida respondeu 404 e GraphQL mínimo respondeu 200.
- Não homologado: 403 HTTP real, zero chamada de serviço observada em ambiente instalado, token de integração, checkout, async/bulk, UI e `setup:upgrade` para a tabela nova. `Magento_WebapiAsync` chama o mesmo `RequestValidator` em seu código, mas falta confirmação HTTP. `setup:db:status` continua apontando migrações pendentes. Após `cache:clean config`, `config:show mss_api_firewall/general/enabled` passou a reconhecer o path e retornou vazio (sem valor salvo); `ScopeConfigInterface::isSetFlag()` retorna `0`. Nenhuma regra foi ativada nesta execução.

## Fase 3 — política por método REST

- Estado em 12/12: implementação local, então ainda sem homologação HTTP/Admin. O plano local está em `docs/superpowers/plans/mss-security-api-firewall-phase-3.md`.
- Decisão: tabela própria por `template|MÉTODO`, estados `inherit`/`allow`/`deny`, mesma engine e mesmo interceptor REST. Veto do endpoint tem precedência; `allow` não supera ACL Magento. Regra de método retirado do catálogo permanece armazenada como obsoleta.
- Cobertura verificada: testes RED→GREEN do motor, da persistência e da resposta de veto; testes com `Router` real para header de override, método PATCH inválido e rotas PUT/DELETE. Suítes finais: 17 unitários (45 assertions) e 7 de integração (45 assertions) no filho; 62 unitários (174 assertions) no pai. PHP lint passou em todos os arquivos do filho e `db_schema.xml` validou com o resolvedor URN nativo do Magento.
- Limite: no fim desta execução, `mss_api_firewall_endpoint_policy` passou a existir no banco local, mas `mss_api_firewall_method_policy` não existe; a mudança da tabela anterior não foi feita por esta execução. `setup:db:status` ainda aponta pendências e o switch global permanece em `0`. Não foi feito `setup:upgrade`, ativação do switch, criação de regra no banco real ou teste HTTP 403. Cobertura async/bulk/SOAP/GraphQL segue não homologada.

### Fechamento técnico em 15/12/2026

- O usuário confirmou que o Docker é isolado e autorizou ligar o firewall brevemente para teste HTTP. As tabelas de endpoint e método já existiam quando a verificação começou; não foi executado `setup:upgrade`.
- Um teste com `Router` e `RequestValidator` reais e tabelas temporárias confirmou GET permitido, POST 403 antes da chamada simulada ao serviço, `inherit` restaurando o fluxo, veto do endpoint prevalecendo sobre `allow`, switch desligado e ACL nativa preservada. Testes adicionais do controller verificaram POST, recurso ACL `manage`, encaminhamento da regra por método e rejeição de form key inválida; a integração de repositório verificou os eventos `api.method.policy_changed`.
- No HTTP real, com regras e switch temporários: GET no mesmo template retornou 404 nativo; POST `deny` retornou 403; POST com `X-HTTP-Method-Override: GET` permaneceu 403; POST `allow` retornou 400 nativo; PUT e DELETE `deny` retornaram 403; veto de endpoint prevaleceu com 403; switch desligado restaurou o POST nativo 400. O teste usou um ID de carrinho inexistente. O bloco Admin renderizou a coluna de métodos e, com ACL simulada no processo CLI, o formulário com form key. Captura dessa prévia: `docs/superpowers/evidence/mss-api-firewall-f3-admin-template-preview.png` (não representa login Admin real).
- O script removeu as regras temporárias e restaurou a configuração original. Leitura posterior confirmou switch `0`, zero regras de teste e zero linhas de configuração global; REST público e GraphQL mínimo responderam 200. `setup:db:status` ainda informa schema declarativo desatualizado, sem identificação da causa nesta verificação.
- Verificação final após os novos testes: 19 unitários (49 assertions) e 8 de integração (68 assertions) no filho; 62 unitários (174 assertions) no pai. PHP lint passou em todos os arquivos do filho; `git diff --check` não apontou espaços inválidos. A tabela de métodos instalada possui as colunas e a chave única previstas no schema.
- Limites: não houve login Admin interativo nem captura de tela, teste HTTP com token de integração ou instrumentação direta do serviço no processo HTTP. O teste de integração observou zero chamada simulada ao serviço no veto. Async/bulk, SOAP e GraphQL continuam fora da cobertura de enforcement da Fase 3.

## Fase 4 — controle guest

- Implementação e evidências em `docs/superpowers/plans/mss-security-api-firewall-phase-4.md`. Política `deny_guest` permanece desligada, assim como o switch mestre. Exceções de teste foram removidas, token de cliente temporário foi excluído e o teste HTTP confirmou bloqueio, exceção, precedência e reversão.
- A tabela de exceções foi criada no banco isolado conforme schema declarativo. `setup:upgrade` não foi executado; `setup:db:status` já apontava pendências anteriores. Fase 5 ainda não iniciada.
- Após a Fase 4, as tabelas manuais de Endpoints, Eventos e Notificações foram substituídas por listings de UI Components do Magento. Filtros, ordenação, paginação, colunas e ações são nativos; as ações de mudança de política e de leitura usam POST. Os três componentes renderizaram via CLI após compilação DI. Ainda não houve inspeção visual com login Admin.
- Após o teste HTTP de `/V1/customers`, o veto REST passou a responder 403 com corpo vazio para qualquer motivo MSS; o motivo continua nos eventos internos. O curl real confirmou o corpo vazio com o switch mestre temporariamente ligado, e a configuração foi restaurada para `0`. A evidência está em `docs/superpowers/evidence/mss-api-firewall-customers-curl.txt`.
