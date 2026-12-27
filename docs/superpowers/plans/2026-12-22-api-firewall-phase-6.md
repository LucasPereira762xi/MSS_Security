# API Firewall — Fase 6: integrações autenticadas

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** restringir integrações Magento autenticadas por endpoint/método REST, mantendo o comportamento permissivo quando não há regra e a ACL nativa sempre obrigatória.

**Architecture:** o guard REST passa o tipo e ID fornecidos por `UserContextInterface` ao contexto de política depois da validação nativa. O motor aplica a regra de integração após endpoint, método, guest e IP. Um diretório consulta somente ID, nome e status da tabela nativa `integration` via `ResourceConnection`; o repositório usa esse diretório para validar IDs e estado ativo. Regras ficam em tabela própria com snapshot cacheado e invalidação após gravação. A `CollectionFactory` nativa é um stub vazio sob o bootstrap PHPUnit deste projeto; `IntegrationServiceInterface::get()` carrega credenciais OAuth desnecessárias.

**Tech Stack:** Magento Open Source 2.4.6-p5, PHP 8.1, Magento_Integration, schema declarativo, UI Components, PHPUnit.

**Spec:** `planos/mss-security-api-firewall-plan.md`, Fase 6 e restrições globais. Estado anterior: `docs/superpowers/plans/mss-security-api-firewall-progress.md`.

## Global Constraints

- O switch global continua desligado; nenhuma regra é criada ou ativada automaticamente.
- `allowlist` filtra somente atores com tipo integração; `integration_only` é opção explícita, desligada por padrão.
- Chave de confiança: tipo e ID do `UserContextInterface`; status ativo verificado na coleção nativa. Nunca ler token, segredo ou header como ID.
- Política MSS não substitui ACL, autenticação nem HTTPS do Magento. Veto retorna 403 vazio, com motivo interno `integration_denied`.
- Endpoint > método > guest > IP > integração; ausência de regra mantém comportamento nativo. Regras por endpoint e método são cumulativas.
- Alteração administrativa: POST, form key, ACL `manage`, confirmação e evento pelo publisher do pai sem credenciais.
- Não executar `setup:upgrade` completo enquanto incluir operações alheias à fase. Manter as mudanças locais preexistentes da Fase 5 intactas.

## Review Focus

1. Customer com mesmo ID numérico de integração: `allowlist` não o confunde com integração.
2. Integração inativa/removida depois de entrar na lista: não passa pela regra.
3. ID de integração ausente no contexto: não passa por `allowlist` nem por `integration_only`.
4. Veto anterior de endpoint, método, guest ou IP prevalece; `allowlist` não concede acesso nativo.
5. Requisição sem regra de integração mantém o fluxo REST existente, inclusive quando o switch está desligado.

---

### Task 1: Contexto e decisão

**Files:** `SecurityApiFirewall/Model/Policy/{RequestContext,Engine}.php`, `SecurityApiFirewall/Plugin/Rest/Guard.php`, `SecurityApiFirewall/Model/Integration/Directory.php`, `SecurityApiFirewall/Test/Unit/{IntegrationPolicyEngineTest,RestGuardTest}.php`.

**Interfaces:** `RequestContext::actorType(): ?int`, `actorId(): ?int`; `Engine::evaluate(RequestContext): Decision` consulta `Repository::integrationSnapshot(): array` e `Repository::isActiveIntegration(int $id): bool` somente após vetos anteriores. Política por chave `template|*`/`template|METHOD`, com `mode`, `ids`, `integration_only`.

- [x] Escrever testes RED de integração permitida, ausente, ID faltante, customer com mesmo ID, `integration_only`, inativa, precedência, switch desligado e passagem do contexto no guard.
- [x] Rodar testes focados e confirmar falha pela funcionalidade ausente.
- [x] Implementar contexto e decisão, com consulta nativa de status somente quando há regra aplicável.
- [x] Rodar testes focados e suíte Unit completa do filho; registrar resultados.

### Task 2: Persistência e validação

**Files:** `SecurityApiFirewall/etc/{db_schema,module,di}.xml`, `SecurityApiFirewall/Model/Policy/Repository.php`, `SecurityApiFirewall/Model/Integration/Directory.php`, `SecurityApiFirewall/Test/Integration/IntegrationPolicyRepositoryTest.php`.

**Interfaces:** `Directory::isActive(int $id): bool`, `activeOptions(): array`; `Repository::integrationSnapshot(): array`, `isActiveIntegration(int $id): bool`; `setIntegrationPolicy(string $scope, string $template, ?string $method, string $mode, array $ids, bool $integrationOnly, ?int $actorId = null): bool`. `mode=any|allowlist`; IDs inteiros positivos, únicos, no máximo 64; allowlist não vazia e IDs ativos no momento do save. `any` + `integration_only=false` remove a regra.

- [x] Escrever integração RED para validação, persistência, cache/invalidação, idempotência e evento de auditoria sem segredo.
- [x] Confirmar RED; adicionar schema e implementação mínima.
- [x] Rodar teste focado e suite Integration do filho; validar XML contra os XSDs Magento.

### Task 3: Administração

**Files:** `SecurityApiFirewall/Controller/Adminhtml/Policy/Save.php`, `SecurityApiFirewall/Controller/Adminhtml/Integration/Edit.php`, `SecurityApiFirewall/Ui/DataProvider/IntegrationForm.php`, `SecurityApiFirewall/Ui/Options/Integrations.php`, `SecurityApiFirewall/view/adminhtml/{layout,ui_component,templates}/...`, `SecurityApiFirewall/Ui/Column/{EndpointActions,PolicyState}.php`, `SecurityApiFirewall/Test/Unit/IntegrationAdminTest.php`.

**Interfaces:** editor por endpoint/método mostra estado atual, integrações ativas (ID/nome), modo `any|allowlist` e `integration_only`; POST reaproveita `Policy/Save` com form key e ACL. Ações da grade abrem o editor; status da coluna reflete política aplicável.

- [x] Escrever testes RED para dados do formulário, rota com ACL, POST inválido, e ações da grade (teste de rota confirmado por mutação RED após implementação).
- [x] Confirmar RED; implementar editor e persistência administrativa.
- [x] Rodar Unit do filho; validar UI XML e compilação DI se o ambiente permitir.

### Task 4: Verificação e documentação

**Files:** `SecurityApiFirewall/README.md`, `docs/superpowers/plans/mss-security-api-firewall-progress.md`, `docs/superpowers/evidence/mss-api-firewall-phase-6.txt`.

- [x] Rodar Unit e Integration do filho e Unit do pai, PHP lint, XML/XSD, `git diff --check` e checar switch `0`.
- [ ] Em ambiente isolado, validar fluxo HTTP com duas integrações e usuário comum, inclusive ACL nativa e integração revogada; se indisponível, marcar gate não homologado.
- [x] Registrar instalação/schema pendente, cobertura real, rollback e limitações; atualizar README e progresso sem declarar gate fechado sem prova.
