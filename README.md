# 🛡️ Monitoramento de Segurança e Detecção de Ameaças com Wazuh SIEM

![Wazuh](https://img.shields.io/badge/SIEM-Wazuh-0055FF?style=for-the-badge&logo=wazuh&logoColor=white)
![Ubuntu](https://img.shields.io/badge/Server-Ubuntu_Linux-E95420?style=for-the-badge&logo=ubuntu&logoColor=white)
![Windows](https://img.shields.io/badge/Endpoint-Windows_Agent-0078D6?style=for-the-badge&logo=windows&logoColor=white)
![Focus](https://img.shields.io/badge/Focus-SOC_Tier_1_%7C_Blue_Team-10B981?style=for-the-badge)

## 📋 Visão Geral do Projeto

Este projeto documenta a implantação, configuração e validação de um ambiente de **SIEM (Security Information and Event Management)** utilizando o **Wazuh** em um laboratório virtualizado. 

O objetivo principal é simular o fluxo operacional de um **Analista SOC Nível 1**, abrangendo desde a coleta centralizada de logs e criação de regras de correlação customizadas (*Detection Engineering*) até a simulação de ataques reais, triagem de alertas e definição de ações de mitigação.

---

## 🏗️ Arquitetura do Laboratório

O ambiente foi estruturado em rede local virtualizada (VMware) com comunicação criptografada entre o servidor central e o endpoint monitorado:

```text
            +-----------------------------------+          +---------------------------------------+
            |     ENDPOINT MONITORADO           |          |         SERVIDOR SIEM                 |
            |     Windows (Wazuh Agent)         |          |         Ubuntu Server                 |
            |                                   |  Logs &  |                                       |
            |  - Windows Event Logs (4625)      |  Alertas |  - Wazuh Manager (Análise e Regras)   |
            |  - FIM em Tempo Real              | =======> |  - Wazuh Indexer (Armazenamento)      |
            |  - PowerShell Operational (4104)  |  TCP     |  - Wazuh Dashboard (Visualização)     |
            +-----------------------------------+ 1514/1515+---------------------------------------+
```

* **Wazuh Manager / Indexer / Dashboard:** Hospedado em **Ubuntu Server**.
* **Endpoint Monitorado:** Estação **Windows** com agente Wazuh configurado via `ossec.conf`.
* **Telemetria Habilitada:** Auditoria de Logon do Windows, Monitoramento de Integridade de Arquivos (FIM) em tempo real e *PowerShell Script Block Logging*.

---

## 🎯 Cenários de Simulação e Triagem SOC

Para validar a eficácia do monitoramento, foram executados três cenários baseados em técnicas mapeadas no framework **MITRE ATT&CK**.

---

### 1. Ataque de Força Bruta (Brute Force) — `MITRE T1110`

#### 🔹 Cenário / Simulação
Simulação de tentativas sucessivas de acesso não autorizado contra a estação Windows por meio de múltiplas falhas consecutivas de autenticação em um curto intervalo de tempo, gerando eventos nativos de falha de logon (`Event ID 4625`).

#### 🔹 Engenharia de Detecção (Tuning)
Como tentativas de logon local nem sempre preenchem o endereço IP de origem exigido pelas regras nativas de rede, foi desenvolvida uma regra customizada de correlação temporal no arquivo `/var/ossec/etc/rules/local_rules.xml` do Wazuh Manager:

```xml
<group name="windows,authentication_failed,">
  <rule id="100100" level="10" frequency="4" timeframe="60">
    <if_matched_sid>60122</if_matched_sid>
    <description>Brute Force detectado: Multiplas falhas de logon no Windows (4+ tentativas em 60s).</description>
    <mitre>
      <id>T1110</id>
    </mitre>
  </rule>
</group>
```

#### 🔹 Telemetria e Evidências
* **Evento Base:** Windows Event ID `4625` / Regra Wazuh `60122`.
* **Alerta de Correlação:** Regra customizada `100100` (Severidade Level `10`).
* **Campos Analisados:** `agent.name`, `rule.level`, `data.win.eventdata.targetUserName` e frequência de eventos.

> 📸 **Evidências:**
<p align="center">
  <img src="./brute-force-test/01-bruteforce-dashboard.png" alt="Dashboard Brute Force" title="Dashboard Brute Force" width="800" />
</p>
<p align="center">
  <img src="./brute-force-test/02-bruteforce-events.png" alt="Correlação de Eventos" title="Correlação de Eventos" width="800" />
</p>
<p align="center">
  <img src="./brute-force-test/03-bruteforce-detalhes.png" alt="Detalhes do Alerta" title="Detalhes do Alerta" />
</p>


#### 🔹 Resposta a Incidentes (Visão SOC Nível 1)
1. **Triagem:** Confirmar se as falhas partem de um comportamento humano legítimo (usuário esquecendo a senha) ou de uma origem/automação suspeita.
2. **Contenção:** Caso haja origem externa ou tentativa de acesso administrativo, bloquear o IP de origem no firewall/EDR e verificar se houve algum logon bem-sucedido (`Event ID 4624`) logo após a sequência de falhas.
3. **Remediação:** Notificar o usuário ou realizar o reset preventivo de credenciais caso haja indício de comprometimento.

---

### 2. Monitoramento de Integridade de Arquivos (FIM) — `MITRE T1565 / T1070`

#### 🔹 Cenário / Simulação
Simulação de atividade pós-exploração em um diretório sensível (`C:\Arquivos_Criticos_SOC`), executando o ciclo completo de manipulação de arquivos:
1. Criação de arquivo de configuração (`config_sistema.txt`).
2. Adulteração do conteúdo interno simulando inserção de persistência/backdoor.
3. Exclusão do arquivo para tentar apagar rastros no sistema.

#### 🔹 Configuração no Agente (`ossec.conf`)
Configuração aplicada no módulo `<syscheck>` do agente Windows para garantir visibilidade imediata e auditoria de conteúdo (`diff`):

```xml
<directories check_all="yes" realtime="yes" report_changes="yes">C:\Arquivos_Criticos_SOC</directories>
```

#### 🔹 Telemetria e Evidências
* **Regras Disparadas:**
  * `554`: *File added to the system* (Criação)
  * `550`: *Integrity checksum changed* (Modificação)
  * `553`: *File deleted* (Exclusão)
* **Campos Analisados:** `syscheck.path`, alteração de hashes criptográficos (`md5_before` vs. `md5_after` / `sha256`) e o campo `syscheck.diff` revelando exatamente a linha inserida no arquivo.

> 📸 **Evidências:**
<p align="center">
  <img src="./fim-test/01-timeline-fim.png" alt="Linha do Tempo FIM" title="Linha do Tempo FIM" width="800"/>
</p>
<p align="center">
  <img src="./fim-test/02-hashes-fim.png" alt="Diff e Hashes FIM" title="Diff e Hashes FIM" />
</p>

#### 🔹 Resposta a Incidentes (Visão SOC Nível 1)
1. **Triagem:** Validar o diretório afetado, o hash do arquivo e se havia janela de manutenção programada para aquela alteração.
2. **Contenção:** Se a modificação não for autorizada, isolar o endpoint da rede via EDR/firewall para impedir propagação lateral e coletar o artefato para análise.
3. **Remediação:** Restaurar o arquivo íntegro a partir de backup confiável e investigar o processo pai responsável pela modificação.

---

### 3. Execução Suspeita via PowerShell — `MITRE T1059.001`

#### 🔹 Cenário / Simulação
Simulação de técnica *Living off the Land* (LOTL), utilizando o interpretador nativo do Windows (`powershell.exe`) para executar um payload codificado em **Base64** (`-EncodedCommand`), prática amplamente utilizada por atacantes para ofuscar comandos maliciosos.

#### 🔹 Configuração de Telemetria
Habilitação do **PowerShell Script Block Logging** no Windows (`Event ID 4104`) e integração do canal operacional no `ossec.conf` do agente:

```xml
<localfile>
  <location>Microsoft-Windows-PowerShell/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

#### 🔹 Telemetria e Evidências
* **Evento Base:** Windows PowerShell Operational (`Event ID 4104`).
* **Campos Analisados:** `agent.name`, `rule.id`, `rule.description` e payload registrado no bloco de execução do script.

> 📸 **Evidências:**
<p align="center">
  <img src="./poweshell-test/01-alerta-powershell.png" alt="Eventos PowerShell" title="Eventos PowerShell" width="800" />
</p>
<p align="center">
  <img src="./poweshell-test/02-powershell-detalhes.png" alt="Detalhes PowerShell" title="Detalhes PowerShell" />
</p>

#### 🔹 Resposta a Incidentes (Visão SOC Nível 1)
1. **Triagem:** Extrair a string codificada em Base64 do log, realizar a decodificação em ambiente seguro (ex: CyberChef) e analisar a real intenção do comando (download de payload, reconhecimento, alteração de registro).
2. **Contenção:** Caso o comando decodificado apresente comportamento malicioso (como conexão a C2 ou tentativa de desativar defesas), isolar imediatamente o host e encerrar processos filhos suspeitos.
3. **Remediação:** Bloquear domínios/IPs acionados pelo script no proxy/firewall e realizar varredura completa no endpoint.

---

## 🧠 Principais Aprendizados

* **Correlação vs. Ruído:** Eventos isolados (como uma única falha de senha) geram apenas ruído operacional; o ajuste fino de regras com frequência e janela de tempo (`frequency` e `timeframe`) transforma logs brutos em alertas acionáveis.
* **Importância da Telemetria Granular:** Ferramentas nativas como o PowerShell exigem habilitação explícita de logs avançados (`Event ID 4104`) para que o SIEM tenha visibilidade real do que foi executado.
* **Mentalidade Investigativa:** A análise de hashes (`FIM`) e o cruzamento de campos técnicos permitem reconstruir a linha do tempo de um incidente com precisão.

---

## 🚀 Próximos Passos

* Integrar este ambiente SIEM com um **Agente de IA em Python** (Projeto 2) para automatizar a triagem inicial de alertas e geração de resumos de incidentes.
* Expandir a cobertura de detecção com regras adicionais baseadas na matriz MITRE ATT&CK.
