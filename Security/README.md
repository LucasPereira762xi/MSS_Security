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

Módulos filhos publicam registros por `MSS\Security\Api\RecordPublisherInterface`: `publishEvent($source, $type, $description, $severity)` e `publishNotification($source, $title, $message, $severity)`. Severidade aceita `info`, `warning` ou `critical`. Os campos são obrigatórios, limitados e rejeitam HTML e controles. Não envie credenciais, tokens ou payloads sensíveis. O MSS mantém `mss_security_event` e `mss_security_notification` e lista 20 itens por página; eventos podem ser filtrados por origem, severidade e datas UTC. Nenhum dado de exemplo é persistido em produção.

## Verificação local

Na raiz do projeto Docker, execute os testes com o PHP do contêiner:

```bash
docker compose exec -T phpfpm vendor/bin/phpunit --no-configuration --bootstrap dev/tests/unit/framework/bootstrap.php app/code/MSS/Security/Test/Unit --no-coverage
node src/app/code/MSS/Security/Test/js/license-validation.test.js
```

O `phpunit.xml.dist` atual do Magento referencia uma configuração Allure ausente neste ambiente; por isso o comando acima usa o bootstrap unitário sem aquele arquivo.
