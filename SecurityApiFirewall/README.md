# MSS_SecurityApiFirewall

Módulo filho do `MSS_Security` para inventário REST e políticas de habilitação por endpoint e método. O veto REST ocorre antes do serviço, sem alterar autenticação e ACL nativas nem GraphQL. A instalação inicia com enforcement desligado.

## Instalação

Mantenha `Security/` e `SecurityApiFirewall/` como irmãos em `app/code/MSS/`. O pai deve estar instalado e habilitado antes do filho. No ambiente Magento isolado, habilite `MSS_SecurityApiFirewall`, execute `setup:upgrade` e valide DI, ACL e a página `Magento Security Suite > API Firewall / Endpoints`. O pai continua utilizável sem o filho. Não há dependência Composer adicional nesta versão do repositório.

## Catálogo

O botão **Refresh endpoints** faz leitura de `Magento\Webapi\Model\ConfigInterface::getServices()`, que recebe a configuração Webapi mesclada e cacheada da instalação. Uma tarefa cron diária às 03:00 no grupo `default` repete a atualização; não há varredura por requisição. A chave do inventário é SHA-256 de `template|MÉTODO`. O catálogo registra interface/classe de serviço, método PHP, recursos ACL, classificação `anonymous`/`self`/`restricted`, exigência HTTPS, estado `present`/`stale` e data da última atualização. A origem do módulo não é exibida porque a configuração mesclada não a preserva com prova confiável.

Uma atualização sem mudança mantém IDs e não publica evento. Rotas retiradas ficam `stale`, sem exclusão. Mudanças publicam `api.catalog.refreshed` pelo contrato do pai. Falhas de atualização preservam o catálogo, mostram erro no Admin, ficam no log com classe da exceção e publicam evento operacional limitado a uma vez por hora via cache. Nenhuma URL concreta, token ou payload é persistido.

Somente `MSS_SecurityApiFirewall::view` pode ver a tela; `MSS_SecurityApiFirewall::refresh` autoriza o POST de atualização, que também exige form key. Os filtros são path, método, acesso e status, com paginação de 25 itens. O inventário cobre apenas rotas declaradas REST da configuração Webapi. Não demonstra cobertura de execução async/bulk, SOAP ou GraphQL.

## Política de endpoints REST (Fase 2)

O Admin mostra o estado efetivo de cada template e um controle para habilitar ou desabilitar **todos os métodos** declarados nesse template. A opção global de enforcement fica na mesma tela e em `Stores > Configuration > MSS > API Firewall`. Mutações são POST com form key, ACL `MSS_SecurityApiFirewall::manage` e confirmação visual. Alterações publicam `api.endpoint.policy_changed` pelo contrato do pai, com ID do administrador quando disponível. A tabela de política possui chave única SHA-256 do template; ausência de linha significa permitido pelo MSS. A configuração `mss_api_firewall/general/enabled` começa em `0` e pode ser forçada para `0` via CLI com `bin/magento config:set mss_api_firewall/general/enabled 0` em uma instalação habilitada. Não ative enforcement em loja real sem homologação.

No REST síncrono, o plugin de `Magento\Webapi\Controller\Rest\RequestValidator::validate()` executa a validação nativa antes de consultar a política. A rota é resolvida pelo roteador Magento e identificada pelo template, sem usar ID concreto ou query string. O veto retorna 403 com corpo vazio antes da leitura de parâmetros e da chamada ao serviço; o motivo fica apenas nos eventos internos. Uma política permitida não autoriza acesso: ACL, autenticação e HTTPS continuam nativos. Rotas desconhecidas e métodos inválidos mantêm as respostas do Magento. O master switch desligado não consulta a tabela de políticas nem publica eventos por requisição.

O snapshot de políticas é cacheado por 60 segundos e invalidado após alteração no Admin. Se a leitura da política falhar, o firewall usa o último snapshot válido do processo; sem snapshot válido, não acrescenta veto e deixa o Magento decidir. Falhas são registradas sem dados de request e geram evento operacional limitado quando o cache permite. Negativas publicam `api.request.blocked` com motivo `endpoint_disabled`, template e método, no máximo uma vez por minuto por template/método em condições normais de cache. Falha na publicação nunca libera uma negativa já decidida. Se a invalidação de cache falhar depois de uma gravação, a política em cache pode permanecer antiga por até 60 segundos; trate o erro administrativo como sinal para verificar o estado antes de ativar enforcement.

**Cobertura:** o hook verificado no código instalado alcança o `SynchronousRequestProcessor` por `InputParamsResolver::resolve()`. O código instalado de `Magento_WebapiAsync` também chama o mesmo `RequestValidator` nas variantes async e bulk, após normalizar o path; essa passagem ainda precisa de teste HTTP real antes de ser homologada. `/schema`, SOAP e GraphQL não são protegidos por esta fase. Cache/CDN que responde antes do Magento também fica fora desta camada.

## Política por método REST (Fase 3)

Cada método declarado no catálogo possui `inherit` (padrão), `allow` ou `deny`. `inherit` remove a regra explícita; `allow` remove apenas o veto MSS desse método. Um endpoint desabilitado continua bloqueado independentemente da regra por método, e a ACL Magento permanece obrigatória. Uma negativa por método responde 403 com motivo interno `method_disabled` e publica o evento agregado `api.request.blocked` sem payload. Alterações administrativas publicam `api.method.policy_changed` com template, método e estado.

A tabela `mss_api_firewall_method_policy` usa chave SHA-256 de `template|MÉTODO`; o snapshot fica em cache por 60 segundos e é invalidado após alteração. Regras de métodos removidos permanecem armazenadas, aparecem como obsoletas na listagem e não podem ser editadas enquanto não voltarem ao catálogo. A tela mostra o estado explícito e o estado efetivo para cada linha; alterações usam POST, form key, ACL de gestão e confirmação. Nenhuma regra é ativada automaticamente.

O adaptador usa `Request::getHttpMethod()`, também usado pelo roteador Magento instalado. Nesta versão, esse método aceita GET, POST, PUT e DELETE; PATCH produz erro nativo e um header `X-HTTP-Method-Override` não altera o método retornado. Testes com o roteador real verificam o header, o erro nativo e rotas PUT/DELETE declaradas. Não se afirma cobertura de métodos ou transportes não aceitos por esse roteador.

## Controle guest REST (Fase 4)

`mss_api_firewall/guest/deny_guest` inicia em `0` e só tem efeito com o switch mestre ligado. Em rotas declaradas `anonymous`, o firewall distingue cliente, administrador e integração autenticados de chamadas sem identidade válida. Exceções por template ou por template e método permitem chamadas guest específicas; elas não superam um veto de endpoint ou método. Alterações são auditadas e o motivo técnico de bloqueio é `guest_denied`.

Ativar a negativa guest sem exceções pode interromper login e checkout por API. Revise primeiro as rotas anônimas usadas pela loja e extensões. O inventário e o teste técnico estão em `docs/superpowers/plans/mss-security-api-firewall-phase-4.md`. Os testes HTTP no Docker isolado cobriram bloqueio, exceção, cliente autenticado, rota `self` e reversão. Não houve compra concluída nem inspeção da tela em sessão Admin autenticada. Os listings de Endpoints, Eventos e Notificações usam UI Components do Magento; ações de alteração usam POST, form key e ACL.

## Verificação

```bash
php -d auto_prepend_file=app/bootstrap.php vendor/bin/phpunit --no-configuration --bootstrap vendor/autoload.php app/code/MSS/SecurityApiFirewall/Test/Unit
php -d auto_prepend_file=app/bootstrap.php vendor/bin/phpunit --no-configuration --bootstrap vendor/autoload.php app/code/MSS/SecurityApiFirewall/Test/Integration
php -d auto_prepend_file=app/bootstrap.php vendor/bin/phpunit --no-configuration --bootstrap vendor/autoload.php app/code/MSS/Security/Test/Unit
bin/magento module:status MSS_Security MSS_SecurityApiFirewall
bin/magento config:show mss_api_firewall/general/enabled
```

Antes de rodar `setup:upgrade`, confira `bin/magento setup:db:status` e pendências de outros módulos. Em uma instalação limpa de homologação, confirme a tabela, atualize duas vezes e verifique que os IDs não mudam; remova uma rota de fixture e confirme `stale`. Use um administrador com ACL de leitura sem ACL de atualização para validar a separação de permissões e um POST sem form key para validar CSRF. Compare endpoints conhecidos de carrinho guest e `self` com a configuração Webapi. Confira que checkout REST e GraphQL preservam as respostas nativas.

Para homologar a Fase 2, com loja isolada e módulo habilitado: confirme `config:show` igual a `0`; desabilite um template de carrinho guest na tela e confirme que todos os seus métodos retornam 403 somente após ligar o switch; verifique que nenhum serviço é chamado no veto; teste uma rota permitida com token válido e inválido, uma rota inexistente e a mesma rota com prefixo de loja. Desligue o switch e confirme a resposta nativa. Reabilite o template e confirme o evento no pai. Teste separadamente async/bulk antes de considerar cobertura desses transportes.

Para homologar a Fase 3, em banco isolado com as tabelas das Fases 2 e 3 instaladas, escolha um template que declare GET e POST. Mantenha o endpoint habilitado; configure POST como `deny` e confirme GET nativo e POST 403 antes do serviço. Configure POST como `inherit` e confirme a resposta nativa. Configure o endpoint inteiro como desabilitado e POST como `allow` para confirmar que o endpoint ainda veta. Repita em rotas PUT e DELETE declaradas; teste header de override, método inválido, refresh do catálogo e método obsoleto. O switch global deve permanecer desligado na loja real.

Na homologação técnica local de 15/12/2026, o Docker isolado retornou 403 para POST, PUT e DELETE com regras temporárias `deny`; GET no mesmo template e POST com regra `allow` preservaram as respostas nativas. O header de override não contornou o veto, o endpoint desabilitado prevaleceu e o switch desligado restaurou o comportamento nativo. As regras e a configuração foram restauradas e conferidas por leitura do banco. O template Admin renderizou a coluna de métodos e um formulário com form key sob ACL simulada no processo CLI; a [prévia visual](../docs/superpowers/evidence/mss-api-firewall-f3-admin-template-preview.png) documenta esse render, sem representar login Admin real. Falta conferir a interação em uma sessão Admin no navegador. `setup:db:status` continua indicando pendências de schema não identificadas nesta verificação.
