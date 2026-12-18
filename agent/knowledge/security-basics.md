# Fundamentos de segurança defensiva

Contexto essencial de AppSec (segurança de aplicações) e Cibersegurança para o agente usar explicações precisas e consistentes nas análises defensivas.

## Conceitos centrais: vulnerabilidade, ameaça e risco

Esses três termos costumam ser confundidos, mas descrevem partes diferentes do mesmo problema:

- **Vulnerabilidade:** é uma fraqueza ou falha em um sistema, código, configuração ou processo que pode ser explorada. Exemplo: concatenar diretamente a entrada do usuário em uma consulta SQL.
- **Ameaça:** é qualquer agente, ação ou evento com potencial de explorar uma vulnerabilidade e causar dano. Exemplo: uma pessoa mal-intencionada enviando entradas manipuladas para um formulário de login.
- **Risco:** é a combinação entre a **probabilidade** de uma ameaça explorar uma vulnerabilidade e o **impacto** que isso causaria. Exemplo: alta chance de acesso indevido a um banco de clientes com exposição de dados pessoais.

Em resumo, com uma analogia simples: uma porta destrancada é a **vulnerabilidade**, alguém que tenta abri-la é a **ameaça**, e a chance de algo de valor ser levado é o **risco**.

## Como avaliar o risco

Na prática defensiva, o risco ajuda a decidir o que corrigir primeiro:

- **Impacto:** o tamanho do dano caso a falha seja explorada (vazamento de dados, fraude, indisponibilidade, impacto legal ou de reputação).
- **Probabilidade:** a chance de a exploração acontecer, considerando exposição (público na internet ou interno), facilidade técnica e se exige autenticação.
- **Severidade:** a prioridade resultante da combinação entre Impacto e Probabilidade (Baixa, Média, Alta ou Crítica).

## A tríade CID

A **tríade CID** reúne os três pilares básicos que buscamos proteger em qualquer sistema:

- **Confidencialidade:** garantir que apenas pessoas ou sistemas autorizados acessem a informação. *Exemplo de violação:* credenciais expostas no GitHub permitindo leitura de dados privados.
- **Integridade:** garantir que os dados e o código não sejam alterados de forma indevida ou sem detecção. *Exemplo de violação:* uma falha que deixa um usuário mudar o valor de um pedido ou alterar registros de outro usuário.
- **Disponibilidade:** garantir que o serviço e os dados continuem acessíveis quando quem tem permissão precisa usá-los. *Exemplo de violação:* uma falha sem limite de requisições que derruba a API e impede o acesso dos usuários.

Ao explicar uma falha, conecte-a a pelo menos um pilar da tríade CID para deixar claro **o que** está sendo protegido.

## Boas práticas de segurança defensiva

Práticas simples e contínuas eliminam a maioria das falhas comuns antes mesmo de chegarem em produção:

1. **Valide e sanitize entradas:** trate todo dado vindo de fora (formulários, query params, headers, webhooks, arquivos) como não confiável.
2. **Use consultas parametrizadas:** evite montar comandos SQL concatenando strings; use *prepared statements* ou recursos seguros do ORM.
3. **Proteja saídas no navegador:** aplique *escape* contextual e políticas como CSP (*Content Security Policy*) para reduzir riscos de XSS.
4. **Gerencie segredos corretamente:** nunca grave senhas, tokens ou chaves no código-fonte. Use variáveis de ambiente ou cofres de segredos e revogue/rotacione chaves expostas imediatamente.
5. **Aplique o princípio do menor privilégio:** dê a cada usuário, serviço ou token apenas a permissão mínima necessária para executar sua tarefa.
6. **Valide autenticação e autorização no servidor:** nunca confie apenas em bloqueios feitos no front-end; cheque sempre se o usuário autenticado tem permissão sobre aquele recurso.
7. **Mantenha dependências atualizadas:** acompanhe atualizações e vulnerabilidades conhecidas em pacotes e imagens base.
8. **Registre logs sem vazar dados:** monitore erros e eventos críticos para investigar incidentes, mas mascare senhas, tokens e dados pessoais.
9. **Erre de forma segura:** evite exibir *stack traces* ou detalhes internos para o usuário final; trate exceções com mensagens genéricas e registre os detalhes internamente.
10. **Aplique defesa em profundidade:** não dependa de uma única barreira. Combine boas práticas de código, controle de acesso, backups testados e monitoramento.

## Resumo rápido

| Conceito | Em uma frase |
|----------|--------------|
| Vulnerabilidade | Fraqueza no sistema, código ou configuração que pode ser explorada. |
| Ameaça | Agente ou evento capaz de explorar uma vulnerabilidade e causar dano. |
| Risco | Combinação entre a probabilidade de exploração e o impacto esperado. |
| Confidencialidade (C) | Só quem tem permissão acessa os dados. |
| Integridade (I) | Os dados permanecem corretos e sem alterações indevidas. |
| Disponibilidade (D) | O sistema continua acessível para quem precisa usá-lo. |

## O que isso significa para o agente

Sempre que atuar com a skill `skills/vulnerability-analysis/SKILL.md`, traduza termos técnicos em impacto real para quem está aprendendo, mantenha o foco em ambientes autorizados e priorize a correção segura e preventiva.
