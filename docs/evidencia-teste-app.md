Analise este código de um app.py de laboratório como especialista em AppSec. Encontre a falha, explique a exploração, cite a técnica do MITRE ATT&CK, avalie Impacto/Probabilidade/Severidade e reescreva de forma segura:

import sqlite3

def login(usuario, senha):
    conn = sqlite3.connect("lab.db")
    cursor = conn.cursor()
    query = f"SELECT * FROM usuarios WHERE usuario = '{usuario}' AND senha = '{senha}'"
    return cursor.execute(query).fetchone()

Olá! Eu sou o Argos, seu mentor defensivo de cibersegurança aqui no DIO Agent. Fiz uma análise de AppSec (segurança de aplicações) com foco em causa raiz, priorização de risco e correção segura.

1. Resumo do contexto

  
Escopo analisado: função login(usuario, senha) em um app.py de laboratório (Python + SQLite).

  
Autorização e postura: análise defensiva em ambiente de estudo/laboratório, sem fornecer payloads ofensivos prontos.

  
Premissas assumidas: como não temos o restante da aplicação, considerei o cenário de maior risco (essa função podendo receber entradas de usuários via API ou interface web em produção). Se rodar apenas localmente na sua máquina de estudo, a probabilidade de ataque externo cai bastante — vou destacar isso na classificação.

  
2. Achados priorizados
Achado 1 — SQL Injection (Injeção de SQL) — Crítica

  
Onde está: na montagem da consulta SQL com f-string:
  
python
query = f"SELECT * FROM usuarios WHERE usuario = '{usuario}' AND senha = '{senha}'"

  

  
Por que é um problema: o código mistura instrução SQL e dado digitado pelo usuário na mesma string. Sem separação, o banco não sabe onde termina o texto do usuário e onde começa um comando SQL.

  
Como a exploração funciona (visão conceitual): se alguém envia caracteres que encerram as aspas simples ou inserem lógica booleana (como operadores de condição ou comentários de SQL), a consulta muda de significado. Em vez de checar se usuário e senha coincidem, a condição WHERE pode se tornar sempre verdadeira ou ignorar a verificação da senha — permitindo entrar na conta de outro usuário (incluindo um administrador) sem saber a senha. No SQLite, cursor.execute() executa apenas uma instrução por chamada (o que dificulta encadear múltiplos comandos como apagar tabelas direto ali), mas o contorno de autenticação já é suficiente para comprometer o sistema.

  
Pilar da tríade CID afetado:
  
  

  
Confidencialidade (principal): acesso indevido a contas e dados privados.

  
Integridade (secundário): se o usuário autenticado puder alterar registros, a integridade dos dados também é comprometida.

  

  
MITRE ATT&CK (base pública que cataloga táticas e técnicas de ataque):
  
  

  
Tática: Initial Access (Acesso Inicial — como o atacante entra no ambiente).

  
Técnica: Exploit Public-Facing Application (T1190), caso essa função esteja exposta em uma aplicação web/API acessível pela rede ou internet. (Se for estritamente local, não há superfície pública, mas o risco técnico no código continua o mesmo.)

  

  
Avaliação de risco:
  
  

  
Impacto: Alto / Crítico — permite burlar o login e acessar dados de qualquer conta no banco.

  
Probabilidade: Alta — se exposta externamente, é trivial de explorar e não exige autenticação prévia. (Em lab isolado, seria Baixa, resultando em severidade Média.)

  
Severidade: Crítica (Impacto Alto/Crítico × Probabilidade Alta).

  

  
Achado 2 — Comparação de senha em texto puro (armazenamento inseguro) — Alta

  
Onde está: na cláusula AND senha = '{senha}'.

  
Por que é um problema: comparar a senha diretamente na consulta indica que o banco lab.db provavelmente armazena senhas em texto puro, sem hash criptográfico (transformação irreversível) e sem salt (valor aleatório único por usuário que impede que senhas iguais gerem o mesmo hash).

  
Pilar da tríade CID afetado: Confidencialidade (se o arquivo lab.db vazar ou for lido, todas as senhas ficam expostas imediatamente).

  
MITRE ATT&CK:
  
  

  
Tática: Credential Access (Acesso a Credenciais).

  
Técnica: Unsecured Credentials (T1552).

  

  
Avaliação de risco:
  
  

  
Impacto: Alto — vazamento direto de senhas, com risco de reutilização em outros serviços.

  
Probabilidade: Média — depende de o arquivo do banco ser acessado ou lido por outra falha.

  
Severidade: Alta (Impacto Alto × Probabilidade Média).

  

  
Achado 3 — Conexão aberta e excesso de dados retornados — Baixa (Média em produção)

  
Onde está: conn = sqlite3.connect("lab.db") sem fechamento (close) e SELECT *.

  
Por que é um problema:
  
  

  
Conexões abertas sem fechamento vazam recursos do sistema operacional e podem travar o arquivo SQLite em acessos simultâneos.

  
SELECT * traz colunas desnecessárias (incluindo a própria senha/hash), aumentando o risco de vazamento acidental em logs ou respostas de API.

  

  
Pilar da tríade CID afetado: Disponibilidade (esgotamento de conexões/travamento) e Confidencialidade (exposição de campos sensíveis).

  
Avaliação de risco:
  
  

  
Impacto: Médio — pode degradar o serviço ou expor campos extras caso o retorno seja serializado.

  
Probabilidade: Baixa em laboratório (aumenta em produção com múltiplos acessos).

  
Severidade: Baixa no laboratório (Média em produção).

  

  
3. Plano de correção segura

A ordem de prioridade é: (1) eliminar a SQL Injection com consulta parametrizada, (2) validar a senha com hash forte e comparação em tempo constante, e (3) fechar a conexão e restringir as colunas retornadas.

Abaixo está uma reescrita segura usando apenas a biblioteca padrão do Python:

python
import hashlib
import hmac
import sqlite3
from contextlib import closing
def verificar_senha(senha: str, hash_armazenado: str) -> bool:
    """Compara a senha digitada com o hash salvo no formato 'salt_hex:hash_hex'."""
    try:
        salt_hex, esperado_hex = hash_armazenado.split(":", 1)
        salt = bytes.fromhex(salt_hex)
        hash_esperado = bytes.fromhex(esperado_hex)
    except ValueError:
        return False
    hash_calculado = hashlib.scrypt(
        senha.encode("utf-8"),
        salt=salt,
        n=16384,
        r=8,
        p=1,
    )
    # hmac.compare_digest evita ataques por tempo de resposta (timing attack)
    return hmac.compare_digest(hash_calculado, hash_esperado)
def login(usuario: str, senha: str) -> dict | None:
    if not isinstance(usuario, str) or not isinstance(senha, str):
        return None
    if not usuario or not senha:
        return None
    # closing() garante que a conexão SQLite seja fechada ao sair do bloco
    with closing(sqlite3.connect("lab.db")) as conn:
        cursor = conn.cursor()
        # Consulta parametrizada (?): separa comando SQL dos dados do usuário
        linha = cursor.execute(
            "SELECT id, usuario, senha_hash FROM usuarios WHERE usuario = ?",
            (usuario,),
        ).fetchone()
    if linha is None:
        return None
    user_id, nome_usuario, senha_hash = linha
    if not verificar_senha(senha, senha_hash):
        return None
    # Nunca retorne o hash da senha
    return {"id": user_id, "usuario": nome_usuario}

O que mudou e por quê:


  
Consulta parametrizada (?): é o padrão seguro (prepared statement). O valor de (usuario,) (note a vírgula para formar uma tupla em Python) é tratado exclusivamente como dado, nunca como código SQL.

  
hashlib.scrypt + hmac.compare_digest: protege as senhas armazenadas com um algoritmo feito para ser lento contra força bruta e compara os bytes em tempo constante. (Em projetos maiores de produção, bibliotecas dedicadas como argon2-cffi ou bcrypt são muito adotadas; o scrypt da biblioteca padrão já é excelente para o laboratório.)

  
closing(sqlite3.connect(...)): no Python, with sqlite3.connect(...) gerencia commit/rollback, mas não fecha a conexão. O closing() garante o fechamento correto.

  
Colunas explícitas e retorno mínimo: evita retornar o senha_hash e responde igualmente None para usuário inexistente ou senha errada (dificultando descobrir quais usuários existem).

  

  

Observação: essa correção assume que a tabela usuarios passe a ter uma coluna senha_hash (salva no cadastro com salt = secrets.token_bytes(16) + hashlib.scrypt), em vez de senha em texto puro.


  
4. Verificação e prevenção

  
Validação segura no laboratório: crie testes automatizados verificando três cenários: (1) login válido retorna id e usuario sem senha_hash; (2) senha errada retorna None; (3) entradas contendo aspas ou trechos que lembram SQL são tratadas como texto literal e retornam None (sem erro de sintaxe nem acesso indevido).

  
Análise estática (SAST): rode ferramentas que analisam o código sem executá-lo — como bandit ou semgrep — para flagrar f-strings em SQL automaticamente.

  
Prevenção contínua:
  
  

  
Adote como regra nunca montar SQL com f-string, + ou .format().

  
Em produção, adicione limite de tentativas de login (rate limiting) e registre logs de falha sem gravar senhas.

  
Para se aprofundar, vale procurar na plataforma da DIO por Cursos, Formações ou Bootcamps focados em Cibersegurança e desenvolvimento seguro (além de praticar essas correções em um Desafio de Projeto no seu GitHub).

  

  

Ficou claro como a consulta parametrizada corta a falha pela raiz e por que a classificação de risco muda conforme a exposição? Se quiser, posso mostrar no próximo passo a função segura de cadastro de usuário para migrar seu lab.db para senha_hash.