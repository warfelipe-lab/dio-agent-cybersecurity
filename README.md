# 🛡️ Argos.AI — Especialização do DIO Agent em Cibersegurança

> Evolução do [DIO Agent](https://github.com/digitalinnovationone/dio-agent) transformando-o em **Argos**, um mentor defensivo de cibersegurança (AppSec) que analisa o contexto antes de agir.

---

## 🎯 Sobre a Especialização

O **Argos.AI** foi desenvolvido como parte do Desafio de Projeto da **DIO** sem treinar nenhum modelo de IA: todo o comportamento defensivo é definido por arquivos Markdown (`SKILL.md`, `persona.md`, `security-basics.md` e `AGENTS.md`).

Em vez de entregar respostas prontas ou comandos no escuro, o agente atua como um profissional de segurança:
- **Coleta o contexto do ambiente** antes de sugerir qualquer ação;
- **Identifica a causa raiz** e relaciona a falha à matriz **MITRE ATT&CK** quando aplicável;
- **Avalia o risco de forma estruturada** (Impacto, Probabilidade e Severidade);
- **Orienta a correção segura** com base na tríade **CID** (Confidencialidade, Integridade e Disponibilidade).

---

## 🗂️ Arquivos Criados e Alterados

| Arquivo | Ação | Descrição |
|---------|------|-----------|
| `skills/vulnerability-analysis/SKILL.md` | Criado | Roteiro defensivo da nova skill (com `name` e `description`) para análise de vulnerabilidades. |
| `skills/vulnerability-analysis/README.md` | Criado | Documentação da skill para leitura humana. |
| `agent/knowledge/security-basics.md` | Criado | Base de conhecimento com vulnerabilidade, ameaça, risco, tríade CID e boas práticas defensivas. |
| `agent/persona.md` | Alterado | Adicionada a identidade **Argos** e a postura defensiva de AppSec/Cibersegurança. |
| `AGENTS.md` | Alterado | Registrada a skill `vulnerability-analysis` na tabela de habilidades do agente. |
| `docs/evidencia-teste-app.md` | Criado | Log completo da análise de segurança realizada no código Python (`app.py`). |

---

## 🚀 Como Executar no Harness

Este projeto foi configurado e testado utilizando o **Google Antigravity** (harness recomendado no repositório base):

1. Clone ou baixe este repositório.
2. Abra a pasta do projeto (onde está o arquivo `AGENTS.md`) no **Google Antigravity** (ou em outro harness compatível, como o Hermes).
3. Inicie uma conversa e descreva um cenário de laboratório ou peça a análise de um trecho de código.

---

## 📸 Evidências dos Testes

### 1. Identidade e Skills Disponíveis
O Argos se apresenta com a nova persona defensiva e lista as 7 skills disponíveis, incluindo `vulnerability-analysis`:

![Identidade e Skills do Argos](docs/images/teste1-identidade.png)

### 2. Coleta de Contexto antes de Agir (Servidor Ubuntu de Laboratório)
Ao receber um cenário hipotético de servidor Ubuntu exposto, o agente evita sugerir comandos no escuro e pede o contexto técnico primeiro:

![Argos pedindo contexto antes de sugerir comandos](docs/images/teste2-contexto-ubuntu.png)

### 3. Análise de Código (`app.py` — SQL Injection)
Análise priorizada identificando a vulnerabilidade de SQL Injection (`f-string`), impacto na tríade CID e severidade crítica:

![Análise de SQL Injection e tríade CID](docs/images/teste3a-sql-injection.png)

Código reescrito de forma segura com consulta parametrizada (`?`), `with closing(...)` e comparação de hash segura:

![Código corrigido com consulta parametrizada](docs/images/teste3b-codigo-seguro.png)

📄 **[Leia o log completo da análise em `docs/evidencia-teste-app.md`](docs/evidencia-teste-app.md)**

---

## ⚠️ Aviso Ético
Todos os testes e exemplos deste repositório foram realizados exclusivamente em cenários hipotéticos e de laboratório, com foco educacional e defensivo.