# linux-cybersecurity-portfolio
Portfólio de Linux e Cibersegurança — Skodji Digital Reskilling. Laboratórios práticos, análise forense, segurança de redes, hardening e auditoria de sistemas Linux.



# Laboratório Avaliativo 1 — Análise Forense em Servidores Linux

## Identificação

| Informação | Descrição |
|---|---|
| Programa | Skodji Digital Reskilling |
| Módulo | Linux e Cibersegurança |
| Formando | Elton Ramos |
| Formador | Péricles Borges |
| Sessão | 03 — Auditoria de Logs e Forense |
| Objetivo | OA2 — Avaliar |
| Plataforma | TryHackMe — Linux Server Forensics |
| Ambiente | Kali Linux, WSL2, OpenVPN e SSH |
| Estado | Tarefas 1 a 5 concluídas |

---

## Evidências da realização prática

### Perfil e atividade no TryHackMe

- Utilizador: interpend26
- Perfil: https://tryhackme.com/p/interpend26
- Laboratório: https://tryhackme.com/room/linuxserverforensics
- Tarefas obrigatórias concluídas: 5/5 (100%)
- Progresso global da sala: 56%

O âmbito da avaliação corresponde às cinco primeiras
tarefas do laboratório Linux Server Forensics.


## 1. Resumo da investigação

O presente laboratório teve como objetivo investigar um incidente de segurança no servidor Linux da empresa fictícia ACME Web Design.

Através da análise dos logs do Apache, identifiquei atividades de reconhecimento realizadas com Nmap e DirBuster, bem como pedidos suspeitos dirigidos à página de contactos.

A investigação permitiu identificar uma falha de validação de dados, um ficheiro suspeito, uma tarefa CRON associada a uma reverse shell e uma conta adicional com privilégios de administrador.

As evidências foram recolhidas num ambiente autorizado de aprendizagem, sem executar os ficheiros maliciosos encontrados.

---

## 2. Provas e análise forense

### Parte 1 — Reconhecimento

#### 1.1. Identificação dos ficheiros de logs

Comandos utilizados:

```bash
cd /var/log/apache2
ls -lah
wc -l access.log.1
```

Resultados relevantes:

| Ficheiro | Resultado |
|---|---|
| access.log | 0 bytes |
| access.log.1 | 1,4 MB |
| error.log | 239 bytes |
| error.log.1 | 6,6 KB |
| access.log.1 | 7501 linhas |

**Interpretação:**

O ficheiro access.log encontrava-se vazio. Por essa razão, utilizei o ficheiro histórico access.log.1 para investigar as atividades registadas no servidor.

#### 1.2. Identificação das ferramentas

```bash
cut -d'"' -f6 access.log.1 | sort | uniq -c | sort -rn
```

```bash
grep -aic nmap access.log.1
grep -aic dirbuster access.log.1
grep -aic sqlmap access.log.1
grep -aic nikto access.log.1
```

Resultados:

| Ferramenta | Ocorrências |
|---|---:|
| DirBuster | 7310 |
| Nmap | 24 |
| SQLmap | 0 |
| Nikto | 0 |

Foram identificadas duas ferramentas de reconhecimento: Nmap e DirBuster.

O Nmap foi utilizado para reconhecimento de serviços e recursos, enquanto o DirBuster foi utilizado para procurar diretórios e ficheiros no servidor web.

#### 1.3. Identificação do endereço IP

```bash
grep -ai nmap access.log.1
grep -ai dirbuster access.log.1
```

Resultados relevantes:

- IP de origem: 192.168.56.24
- Data: 20 de abril de 2021
- Nmap: 09:53:46 UTC
- DirBuster: atividade observada às 09:55 UTC

Os registos associam as duas ferramentas ao mesmo endereço IP de origem.

#### 1.4. Caminho solicitado pelo Nmap

Foi identificado o seguinte pedido:

```text
GET /nmaplowercheck1618912425 HTTP/1.1
```

Código de resposta: 404.

Este pedido constitui um indicador de reconhecimento automatizado realizado pelo Nmap.

---

### Parte 2 — Ponto de entrada

#### 2.1. Identificação da página vulnerável

```bash
ls -la /var/www/html
```

A análise permitiu identificar a página:

```text
contact.php
```

Também foi identificado um diretório de uploads com permissões excessivas.

#### 2.2. Análise dos pedidos POST

```bash
grep -a POST access.log.1
```

Resultados relevantes:

| Hora UTC | IP de origem | Pedido | Código HTTP |
|---|---|---|---:|
| 09:57:40 | 192.168.56.24 | POST /contact.php | 200 |
| 09:59:45 | 192.168.56.24 | POST /contact.php | 200 |
| 09:59:53 | 192.168.56.24 | POST /contact.php | 200 |

**Interpretação:**

O mesmo endereço IP associado ao reconhecimento efetuou três pedidos POST à página de contactos.

Estes pedidos são compatíveis com tentativas de exploração da página. Contudo, o código HTTP 200, isoladamente, não comprova a execução de código malicioso.

#### 2.3. Descoberta do aviso de segurança

```bash
ls -laR /var/www/html/resources
```

```bash
cat /var/www/html/resources/development/2021/docs/SECURITY.md
```

Foi encontrado o documento SECURITY.md no seguinte caminho:

```text
/resources/development/2021/docs/SECURITY.md
```

O documento, assinado por Fred, alertava para a ausência de validação na página de contactos.

```bash
grep -ai security access.log.1
```

Os logs mostram que o documento foi solicitado pelo endereço 192.168.56.24 às 09:55:34 UTC, com resposta HTTP 200.

Esta exposição de informação poderia facilitar a identificação da vulnerabilidade por um atacante.

#### 2.4. Identificação de um ficheiro suspeito

```bash
ls -la /var/www/html/uploads
```

Resultado relevante:

```text
-rwxrwxrwx 1 www-data www-data 44 Apr 20 2021 shell.sh
```

A análise do conteúdo do ficheiro revelou uma tentativa de estabelecer uma reverse shell.

Indicadores identificados:

- Ficheiro: shell.sh
- Interpretador: Bash
- Destino: 192.168.56.24
- Porta: 4242
- Permissões: 777

O ficheiro foi analisado sem ser executado.

#### 2.5. Outros clientes HTTP

A análise dos User-Agents identificou também 19 ocorrências de curl/7.74.0.

O endereço IP e os horários específicos dessas ocorrências não foram confirmados nesta investigação.

---

### Parte 3 — Mecanismos de persistência

#### 3.1. Análise das tarefas CRON

```bash
cat /etc/crontab
```

Foi identificada uma entrada suspeita, cujos campos relevantes são apresentados abaixo:

| Campo | Valor |
|---|---|
| Agendamento | * * * * * |
| Utilizador | root2 |
| Comando e opção | sh -i |
| IP de destino | 192.168.56.206 |
| Porta de destino | 1234 |
| Mecanismo | Reverse shell |

O comando completo da reverse shell foi omitido deste relatório público, mantendo-se os indicadores necessários à análise.

#### 3.2. Interpretação

A configuração CRON foi programada para tentar executar o comando a cada minuto, utilizando a conta root2.

O objetivo aparente era estabelecer uma ligação de retorno para outro sistema e manter um mecanismo de acesso remoto.

A existência desta configuração comprova a presença de um mecanismo suspeito de persistência, mas não comprova que a ligação tenha sido estabelecida com sucesso.

O endereço de destino desta tarefa é diferente do endereço encontrado no ficheiro shell.sh. Não existem provas suficientes para atribuir ambos os endereços à mesma pessoa.

---

### Parte 4 — Investigação das contas de utilizador

#### 4.1. Identificação das contas com UID 0

```bash
id root2
```

Resultado:

```text
uid=0(root) gid=0(root) groups=0(root)
```

```bash
awk -F: '$3 == 0 {print $1, $3, $4}' /etc/passwd
```

Resultado:

```text
root 0 0
root2 0 0
```

Foram identificadas duas contas com UID 0.

| Conta | UID | GID | Privilégios |
|---|---:|---:|---|
| root | 0 | 0 | Administrador |
| root2 | 0 | 0 | Administrador |

#### 4.2. Análise da conta suspeita

```bash
grep '^root2:' /etc/passwd
```

Resultado sanitizado:

```text
root2:***:0:0:root:/root:/bin/bash
```

A conta root2 possui os mesmos privilégios da conta root, permitindo o controlo administrativo do sistema.

Foi também identificado um hash de palavra-passe diretamente no ficheiro /etc/passwd, em vez do marcador x normalmente utilizado.

O hash apresentava um formato compatível com DES crypt, um algoritmo antigo e inadequado para a proteção moderna de palavras-passe.

#### 4.3. Permissões dos ficheiros

```bash
ls -l /etc/passwd /etc/shadow
```

Resultados relevantes:

```text
-rw-rw-r-- 1 root root   2060 /etc/passwd
-rw-r----- 1 root shadow 1150 /etc/shadow
```

| Ficheiro | Permissões |
|---|---|
| /etc/passwd | 664 |
| /etc/shadow | 640 |

O ficheiro /etc/passwd apresentava permissões de escrita para o grupo, diferentes das permissões habituais 644.

#### 4.4. Auditoria da palavra-passe

Durante o exercício, utilizei John the Ripper no ambiente local Kali Linux para compreender o processo de auditoria de palavras-passe.

Foram realizados testes com uma lista de palavras e regras de transformação. Estes testes não recuperaram a palavra-passe.

Posteriormente, a Tarefa 5 foi concluída com recurso à pista disponibilizada pela plataforma TryHackMe.

Por razões de segurança, a palavra-passe e o respetivo hash não são apresentados neste relatório.

---

## 3. Linha temporal do incidente

Data dos registos Apache: 20 de abril de 2021.

Todos os horários apresentados estão em UTC.

| Hora UTC | IP | Acontecimento | Evidência |
|---|---|---|---|
| 09:53:46 | 192.168.56.24 | Reconhecimento com Nmap | access.log.1 — grep -ai nmap |
| 09:55 | 192.168.56.24 | Enumeração com DirBuster | access.log.1 — grep -ai dirbuster |
| 09:55:34 | 192.168.56.24 | Acesso ao SECURITY.md | access.log.1 — grep -ai security |
| 09:57:40 | 192.168.56.24 | Primeiro POST para contact.php | access.log.1 — grep -a POST |
| 09:59:45 | 192.168.56.24 | Segundo POST para contact.php | access.log.1 — grep -a POST |
| 09:59:53 | 192.168.56.24 | Terceiro POST para contact.php | access.log.1 — grep -a POST |

### Evidências sem horário confirmado

| Evidência | Descrição |
|---|---|
| shell.sh | Ficheiro suspeito no diretório uploads |
| /etc/crontab | Mecanismo de persistência associado a root2 |
| /etc/passwd | Existência de uma segunda conta com UID 0 |

Não foi possível determinar a hora exata da criação destas três evidências.

---

## 4. Recomendações de segurança

### 4.1. Corrigir a aplicação web

- Implementar validação dos dados no servidor.
- Restringir os tipos de ficheiros permitidos nos uploads.
- Impedir a execução de scripts no diretório de uploads.
- Retirar documentos internos de segurança das áreas públicas.

### 4.2. Reforçar a segurança das contas

- Preservar as evidências antes de desativar a conta suspeita.
- Auditar todas as contas com UID 0.
- Corrigir as permissões de /etc/passwd.
- Alterar as credenciais comprometidas.
- Utilizar algoritmos modernos de hashing de palavras-passe.

### 4.3. Reforçar a monitorização e prevenir a persistência

- Auditar regularmente as tarefas CRON.
- Monitorizar os logs do Apache e do sistema.
- Restringir ligações de rede de saída não autorizadas.
- Manter o sistema e as aplicações atualizados.
- Restaurar o servidor a partir de uma origem confiável, se necessário.

---

## Conclusão

Este laboratório permitiu desenvolver competências práticas de análise forense em servidores Linux, interpretação de logs, identificação de vulnerabilidades e investigação de mecanismos de persistência.

A análise demonstrou a importância da validação de dados, da gestão de privilégios, da proteção das credenciais e da monitorização contínua dos sistemas.

As cinco tarefas obrigatórias do laboratório foram concluídas com sucesso na plataforma TryHackMe.

---

## Ferramentas utilizadas

- Kali Linux
- Windows Subsystem for Linux 2
- OpenVPN
- SSH
- Apache
- grep
- awk
- cut
- sort
- uniq
- John the Ripper
- Nano
- GitHub
- TryHackMe

## Referências

- TryHackMe — Linux Server Forensics
  https://tryhackme.com/room/linuxserverforensics
- Enunciado do Laboratório Avaliativo 1 — Sessão 3
- Materiais pedagógicos de Linux e Cibersegurança — Skodji Digital Reskilling

---

*Relatório elaborado exclusivamente para fins académicos, num ambiente autorizado de aprendizagem. Não contém palavras-passe, hashes de credenciais ou chaves privadas.*
