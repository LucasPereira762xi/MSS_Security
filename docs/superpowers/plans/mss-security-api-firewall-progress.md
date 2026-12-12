# MSS Security API Firewall — progresso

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

- Estado: implementação local; homologação HTTP/Admin pendente pelas migrações do schema das Fases 2 e 3 no banco local. O plano local está em `docs/superpowers/plans/mss-security-api-firewall-phase-3.md`.
- Decisão: tabela própria por `template|MÉTODO`, estados `inherit`/`allow`/`deny`, mesma engine e mesmo interceptor REST. Veto do endpoint tem precedência; `allow` não supera ACL Magento. Regra de método retirado do catálogo permanece armazenada como obsoleta.
- Cobertura verificada: testes RED→GREEN do motor, da persistência e da resposta de veto; testes com `Router` real para header de override, método PATCH inválido e rotas PUT/DELETE. Suítes finais: 17 unitários (45 assertions) e 7 de integração (45 assertions) no filho; 62 unitários (174 assertions) no pai. PHP lint passou em todos os arquivos do filho e `db_schema.xml` validou com o resolvedor URN nativo do Magento.
- Limite: no fim desta execução, `mss_api_firewall_endpoint_policy` passou a existir no banco local, mas `mss_api_firewall_method_policy` não existe; a mudança da tabela anterior não foi feita por esta execução. `setup:db:status` ainda aponta pendências e o switch global permanece em `0`. Não foi feito `setup:upgrade`, ativação do switch, criação de regra no banco real ou teste HTTP 403. Cobertura async/bulk/SOAP/GraphQL segue não homologada.
