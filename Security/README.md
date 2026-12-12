# MSS Security

Módulo pai do Magento Security Suite para Magento 2.4.6-p5 e PHP 8.1.

## Identidade visual

O wordmark MSS atual é o asset transparente `view/adminhtml/web/images/mss-wordmark.png`, derivado da logo anexada pelo responsável. O menu usa um ícone compacto em SVG, e o launcher usa um escudo local para General. A paleta oficial é Electric Blue `#002CC0`, Cyber Blue `#004CBA`, Deep Cyan `#016AB1`, Cyber Teal `#028BA7`, Digital Emerald `#02B0A0` e Neon Mint `#02DC9B`. O gradiente segue esses tons em 0%, 20%, 40%, 60%, 80% e 100%.

Os painéis MSS usam Obsidian `#090D14`, Dark Surface `#111923`, Steel `#253342`, Muted Silver `#8B9BAD` e Ice White `#F2F6FA`. O gradiente aparece na marca e nas ações principais; Threat Red `#EF4444` fica reservado a ameaças e alertas críticos. O CSS permanece restrito às classes MSS, sem recolorir o Admin inteiro.

## Fundação (Fase 1)

- Nome Magento: `MSS_Security`; namespace PHP: `MSS\Security`.
- Não depende de módulos filhos ou extensões de terceiros.
- ACL: `MSS_Security::admin`, `MSS_Security::config`, `MSS_Security::overview`, `MSS_Security::notifications` e `MSS_Security::events`.
- Configuração global: `mss_security/general/overview_enabled` (padrão `1`) e `mss_security/general/score_enabled` (padrão `0`). `MSS\Security\Model\Settings` lê ambas no escopo padrão da instalação.
- Versão do módulo: `MSS\Security\Model\Version::NUMBER`. Este número identifica a entrega do pacote e não é uma versão de schema. Atualize-o apenas quando a versão do módulo mudar.

Esta fundação não executa validação de licença nem altera fluxos comerciais.

## Configuração administrativa (Fase 2)

Em **Stores > Configuration > MSS**, a seção **Magento Security Suite** apresenta o launcher. **General** é o primeiro e, por enquanto, único aplicativo registrado. A seção **General** contém Module Information, License e Security Settings.

O launcher recebe aplicativos pelo argumento `apps` de `MSS\Security\Model\AppRegistry` em `etc/adminhtml/di.xml`. Cada entrada precisa de um identificador único e dos valores `title`, `icon` (asset local no formato `Vendor_Module::images/icon.svg`), `route` (caminho administrativo interno) e `resource` (ACL); `sortOrder` é opcional. O registro ignora entradas incompletas ou externas, filtra pelo ACL e mantém `general` em primeiro lugar. Módulos futuros poderão acrescentar entradas por mesclagem de configuração DI, sem alterar o pai.

As duas flags de Security Settings são salvas no escopo global nos caminhos documentados acima. A chave de licença utiliza o elemento nativo `obscure` e `Magento\Config\Model\Config\Backend\Encrypted`; a interface nunca mostra a chave completa. A validação de licença, última verificação e status remoto de versão permanecem indisponíveis até a Fase 3. O CSS e os SVGs são locais e carregados somente pelos campos MSS.

Evidências visuais desta fase: `planos/evidencias/mss-phase2-mss.png`, `mss-phase2-mss_general.png`, `mss-phase2-settings.png` e `mss-phase2-mss-mobile.png` no diretório pai do Magento.

## Base de licenciamento e versão (Fase 3)

`MSS\Security\Api\LicenseStatusInterface::status()` e `VersionStatusInterface::versionStatus()` são os contratos de leitura para módulos futuros. Eles retornam somente estado público: nunca a chave ou o comprovante. Nenhum recurso da loja é bloqueado pelo estado da licença nesta fase.

A chave continua no campo criptografado nativo `mss_general/license/key`. O identificador aleatório da instalação e o estado criptografado ficam em `mss_security/license/installation_id` e `mss_security/license/state`, no escopo global. O estado é vinculado à chave atual; trocá-la ou removê-la impede o reaproveitamento do comprovante anterior. O serviço verifica um comprovante compacto assinado com RS256, emissor, público, instalação e validade. A versão mais recente e o direito a atualizações são dados assinados do mesmo comprovante; a tela distingue versão atual, atualização disponível, atualização sem direito e estado desconhecido. Nenhum pacote é baixado ou instalado.

O botão **Validate license** em General usa um script local que lê o form key do formulário nativo e envia somente esse token em um POST separado à ação `mss_security/license/validate`, protegida por `MSS_Security::config`. O cron `mss_security_license_revalidate` executa diariamente às 03:00 no grupo padrão. Ambos usam `LicenseManager`, que usa lock não bloqueante para evitar validações simultâneas. Falhas remotas não apagam o último comprovante válido e nunca exibem detalhes da exceção, chave ou comprovante. Nenhuma chamada remota ocorre em checkout, login, storefront ou leitura comum do Admin.

**Consulta provisória:** com uma chave salva, a validação manual e o cron consultam `https://tezus.com.br/` por HTTPS, com TLS verificado, timeout total de 5 segundos e sem seguir redirecionamentos. A chave, o identificador da instalação e a versão não são enviados ao site institucional. Qualquer resposta ou falha de rede resulta em licença inválida (`is_valid = 0`), pois o site ainda não fornece um comprovante de licença. A tela informa esse estado e o MSS continua funcionando. Sem chave, o estado é `not_configured` e `is_valid = 0`. O cliente continua substituível; a API real, seu contrato HTTP, chave pública, emissor, público e política comercial ainda precisam ser definidos e homologados. RS256 permanece como formato provisório da base testável.

## Menu e centrais (Fase 4)

O menu **Magento Security Suite** apresenta **Security Overview**, **Notifications** e **Security Events**. A entrada Overview usa `dependsOnConfig="mss_security/general/overview_enabled"` e sua rota também retorna `noroute` quando a flag está desligada. Cada página tem ACL própria; a ação de marcar uma notificação como lida exige POST e form key. As páginas usam CSS local do MSS. O ícone compacto é um SVG local.

O Overview reúne indicadores reais de implementações de `MSS\Security\Api\IndicatorProviderInterface`. Um módulo filho registra seu provedor no argumento `providers` de `MSS\Security\Model\OverviewData` via DI adminhtml, usando o nome do módulo como chave. Cada indicador contém `label` e `value` em texto simples. Sem provedores, aparece o estado vazio. O Score permanece oculto até existir fonte de dados e metodologia aprovadas, mesmo que a flag esteja ligada; não há nota fictícia.

## Publicação de registros

Módulos filhos injetam apenas `MSS\Security\Api\RecordPublisherInterface`. Não é preciso registrar um provider, obter sessão Admin, validar a licença ou chamar serviço remoto. A preferência DI existente aponta para `RecordRepository`. A API funciona em frontend, adminhtml, REST, CLI e cron:

```php
public function __construct(\MSS\Security\Api\RecordPublisherInterface $records)
{
    $this->records = $records;
}

$eventId = $this->records->publishEvent(
    'MSS_XssProtection', 'xss.attempt_detected',
    'Malicious request detected and blocked.', 'critical',
    ['actor_type' => 'guest', 'request_path' => '/rest/V1/guest-carts',
     'request_method' => 'POST', 'action' => 'blocked',
     'metadata' => ['attack_type' => 'xss', 'rule_id' => 'XSS_001']]
);

$notificationId = $this->records->publishNotification(
    'MSS_XssProtection', 'Possible XSS attack',
    'A malicious request was detected and blocked.', 'critical',
    ['code' => 'xss.attack_alert', 'event_id' => $eventId,
     'action_required' => true, 'action_label' => 'Investigate events',
     'action_route' => 'mss_security/events/index',
     'action_resource' => 'MSS_Security::events',
     'deduplication_key' => 'xss_attack_alert']
);
```

`event_id` deve ser omitido quando `$eventId` for `null`. Os quatro argumentos posicionais antigos continuam válidos; o quinto, `$context = []`, é opcional. Ambos os métodos retornam o ID positivo do registro. Em falha operacional de escrita, retornam `null` e registram apenas diagnóstico técnico no logger. Dados inválidos geram `InvalidArgumentException` antes de gravar. A interface mudou de `void` para `?int`: implementações e mocks antigos precisam ser atualizados.

Eventos e notificações ficam em `mss_security_event` e `mss_security_notification`, sem criação automática cruzada. Eventos registram fatos técnicos e são imutáveis no Admin. Notificações comunicam algo ao administrador e podem existir sem evento. Severidades aceitas: `info`, `warning`, `critical`; nenhuma é inferida. `source` identifica o módulo produtor, preferencialmente no formato Magento (`MSS_XssProtection`), mantendo origens legadas válidas. `type` e `code` devem ser identificadores técnicos estáveis, preferencialmente `domain.action`.

### Contexto de evento

| Chave | Tipo e limite | Padrão |
| --- | --- | --- |
| `ip_address` | IPv4/IPv6 válido, até 45 bytes | `null` |
| `actor_type` | `admin`, `customer`, `guest`, `system` ou `integration` | `null` |
| `actor_id` | inteiro positivo | `null` |
| `target_type`, `target_id` | texto até 100 e 128 bytes | `null` |
| `store_id` | inteiro ≥ 0; `0` difere de `null` | `null` |
| `request_path` | path HTTP sem query ou fragmento, até 1024 bytes | `null` |
| `request_method` | método HTTP em maiúsculas, até 16 letras | `null` |
| `action` | texto até 100 bytes | `null` |
| `correlation_id` | texto até 128 bytes | `null` |
| `metadata` | mapa JSON até 16 KiB e profundidade 8 | `null` |
| `occurred_at` | UTC `Y-m-d H:i:s` | mesmo valor de `created_at` na publicação |

Obrigatórios: `source` e `type` até 100 bytes, `description` até 2000 bytes e `severity`. `entity_id` e `created_at` são gerados pelo núcleo; o produtor não os envia.

### Contexto de notificação

| Chave | Tipo e limite | Padrão |
| --- | --- | --- |
| `code` | texto até 100 bytes | `null` |
| `event_id` | ID positivo de evento existente | `null` |
| `action_required` | booleano | `false` |
| `action_label`, `action_route`, `action_resource` | texto até 100, 255 e 255 bytes | todos `null` |
| `action_params` | mapa de escalares, JSON até 2 KiB | `{}` |
| `deduplication_key` | texto até 128 bytes | `null` |
| `store_id` | inteiro ≥ 0 | `null` |
| `expires_at` | UTC `Y-m-d H:i:s`, futuro | `null` |
| `metadata` | mapa JSON até 16 KiB e profundidade 8 | `null` |

Obrigatórios: `source` até 100 bytes, `title` até 255 bytes, `message` até 2000 bytes e `severity`. `action_label`, `action_route` e `action_resource` devem ser fornecidos juntos. `action_params` exige rota. A rota é interna (`frontName/controller/action`) e o link é construído no Admin somente para quem possui a ACL; o controller de destino mantém sua própria autorização. Ações de mutação continuam exigindo POST e form key. `is_read` inicia falso, `occurrences` inicia em 1, e os horários de criação/atualização são UTC.

Com `deduplication_key`, a identidade combina `source`, `store_id` (inclusive distinção entre `null` e `0`) e chave. Uma nova ocorrência ativa preserva ID e criação, aumenta `occurrences`, atualiza os demais campos e mantém a maior severidade. Após leitura ou expiração, uma nova publicação cria outro registro e preserva o histórico. Sem chave, cada chamada cria uma linha. O índice único nullable e o upsert do banco fazem a atualização atômica. `markRead()` libera a chave e a expiração não aparece como alerta ativo.

A validação rejeita chaves desconhecidas, HTML/controles em texto, JSON inválido, objetos PHP e chaves sensíveis conhecidas em mapas aninhados. O produtor ainda é responsável por **não enviar segredos em texto livre**: senhas, tokens, cookies, chaves de API, dados de cartão, headers de autorização e payloads brutos não pertencem ao contexto. Todos os dados são escapados no Admin. Nenhum contexto original ou mensagem SQL é gravado no logger.

A publicação usa a conexão Magento do chamador. Se ela estiver em uma transação aberta, um rollback do chamador também desfaz o registro; não existe durabilidade independente. Publique após o commit quando essa durabilidade for necessária. Se a própria transação estiver comprometida por uma falha do banco, o retorno `null` não a recupera.

A configuração global `mss_security/general/event_retention_days` aceita 1 a 3650 dias e tem padrão 90. O cron diário `mss_security_purge_events` remove eventos anteriores ao cutoff UTC em até dez lotes de 1000 IDs; notificações relacionadas permanecem com `event_id = null`. As centrais mantêm 20 itens por página, ACLs e filtro de eventos por origem, tipo, severidade e datas UTC. Nenhum dado de exemplo é persistido em produção.

## Verificação local

Na raiz do projeto Docker, execute os testes com o PHP do contêiner:

```bash
docker compose exec -T phpfpm vendor/bin/phpunit --no-configuration --bootstrap dev/tests/unit/framework/bootstrap.php app/code/MSS/Security/Test/Unit --no-coverage
node src/app/code/MSS/Security/Test/js/license-validation.test.js
```

O `phpunit.xml.dist` atual do Magento referencia uma configuração Allure ausente neste ambiente; por isso o comando acima usa o bootstrap unitário sem aquele arquivo.
