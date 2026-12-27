# API Firewall — Fase 7: rate limiting REST

**Escopo autorizado:** limites de janela fixa para REST, sem ativação automática e sem iniciar métricas ou GraphQL.

## Desenho

- Regras `global`, `endpoint` e `method` ficam em tabela própria; ausência de regra significa nenhum limite. Validar limites positivos antes de salvar e invalidar o snapshot.
- Após os vetos já existentes, o motor verifica cada limite aplicável. A chave de bucket usa apenas escopo, template/método quando aplicáveis e identidade confiável (`tipo:id` ou IP canônico do guest). Um pedido consome uma tentativa por regra aplicável até o primeiro limite excedido.
- A janela é fixa em segundos Unix UTC. O contador InnoDB usa transação curta, incremento atômico e leitura sob o bloqueio da linha. Expiração ocorre em cron, em lotes.
- Falha do contador libera somente o limite de taxa e gera alerta operacional limitado. Resposta bloqueada é 429, corpo vazio e `Retry-After` até a virada da janela.
- Edição Admin com ACL `manage`, POST, form key e confirmação. Limites começam ausentes; o switch global continua desligado.

## Tarefas verificáveis

1. **Motor e resposta:** escrever testes RED para 3/60, virada da janela, isolamento de ator/rota, global+local, precedência dos vetos e fallback; implementar `Limiter`, ampliar `Decision` e propagar 429/`Retry-After` pelo guard/resposta.
2. **Persistência concorrente:** escrever teste de integração RED para regras, validação, snapshot e contador com DB real; implementar schema, repositório de regras e contador transacional. Executar teste multiprocesso para provar que workers não ultrapassam o limite.
3. **Admin e limpeza:** escrever testes RED para salvar e editar regras, depois implementar formulário, rotas, ações da grade e cron de expiração em lotes.
4. **Verificação:** suíte Unit e Integration do filho, Unit do pai, lint, XSD, DI, HTTP real 429/reversão e registro de latência/queries se o ambiente permitir. Atualizar README, progresso e evidência; manter gate aberto para qualquer prova indisponível.
