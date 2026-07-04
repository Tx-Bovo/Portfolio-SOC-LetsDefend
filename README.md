# 🔐 Incident Reports & Threat Analysis

> **Análise forense profissional de incidentes de segurança reais**

![TLP Clear](https://img.shields.io/badge/TLP-CLEAR-brightgreen?style=flat-square)
![Cases](https://img.shields.io/badge/cases-1-blue?style=flat-square)
![Last Update](https://img.shields.io/badge/last%20update-2026--07--04-blue?style=flat-square)
![License](https://img.shields.io/badge/license-Apache--2.0-green?style=flat-square)

---

## 📚 Casos Publicados

### 🔴 **Action1 RMM Abuse via Phishing Financeiro**

**Data:** 04 de julho de 2026 | **Severidade:** 🔴 ALTA | **Tipo:** Phishing → Living off the Land

Um boleto bancário desfocado propositalmente + pop-up falso do Adobe Reader. Ao clicar em "Atualizar", a vítima baixa um agente de RMM legítimo (Action1) pré-configurado com credenciais do atacante, concedendo **acesso remoto completo** à máquina. Sem malware customizado, apenas abuso de software comercial.

**Técnicas MITRE:** T1566.001 → T1204.002 → T1036.005 → T1543.003 → T1219

<details>
<summary><b>📄 Visualizar Relatório Técnico</b></summary>

**Público:** Analistas de segurança, resposta a incidentes, threat hunters  
**Conteúdo:** Análise estática completa, MITRE mapping, IOCs, regras de detecção  
**Formato:** Markdown (GitHub-friendly)

👉 **[Ler relatório técnico completo](./threat-intelligence/2026/action1-phishing-rmm-abuse/relatorio-tecnico-action1-phishing.md)**

</details>

<details>
<summary><b>📊 Visualizar Resumo Executivo</b></summary>

**Público:** CISOs, stakeholders não-técnicos, apresentações  
**Conteúdo:** O que aconteceu, por que é perigoso, ações recomendadas  
**Formato:** PDF (3 páginas, imprimível)

👉 **[Baixar PDF executivo](./threat-intelligence/2026/action1-phishing-rmm-abuse/relatorio-executivo-action1-phishing.pdf)** | 86 KB

</details>

<details>
<summary><b>🔍 Indicadores de Comprometimento (IOCs)</b></summary>

**Público:** Equipes de SOC/SIEM, threat intel platforms  
**Conteúdo:** 17 indicadores estruturados (hashes, URLs, IDs custom)  
**Formato:** JSON estruturado, MISP/YARA compatible

👉 **[Ver IOCs.json](./threat-intelligence/2026/action1-phishing-rmm-abuse/IOCs.json)**

**IOCs Principais:**
- **SHA-256 (PDF-isca):** `d66d3b61...26cc72`
- **SHA-256 (MSI):** `bb5a8851...dc5d8`
- **URL:** `hxxps://www[.]dropbox[.]com/.../action1_agent-Adobe_Install_2026.msi?...&dl=1`
- **Action1 Customer ID:** `eb1ea510-606a-11f1-a36f-2d37e1ca6b1b` ⚠️ **reportar a Action1**
- **Email operacional:** `financeirofabianab@gmail.com`

</details>

<details>
<summary><b>🛡️ Regras de Detecção (Sigma)</b></summary>

**Público:** Equipes de SOC, implementadores de SIEM/EDR  
**Conteúdo:** 4 regras prontas, conversa para Splunk/Elastic/Sentinel/Wazuh  
**Formato:** Sigma YAML

👉 **[Ver sigma-action1-detection.yaml](./threat-intelligence/2026/action1-phishing-rmm-abuse/detection-rules/sigma-action1-detection.yaml)**

**Regras Incluídas:**
1. Silent Installation of Action1 with Suspicious Customer ID
2. Service Creation from Non-Standard Path
3. Hidden MSI Properties (Anti-Forensics Detection)
4. PDF with Hidden URL Annotation (Experimental)

**Como usar em seu SIEM:**
```bash
# Com sigma-cli
sigma convert -t splunk sigma-action1-detection.yaml
sigma convert -t elastic sigma-action1-detection.yaml
sigma convert -t sentinel sigma-action1-detection.yaml
```

</details>

<details>
<summary><b>📸 Evidências Visuais & Análise</b></summary>

**O que você vai ver:**
- Print real do boleto-isca com pop-up falso do Adobe Reader
- Estrutura do PDF analisada (pdfid, pdf-parser)
- Coordenadas do link invisível sobreposto ao botão

👉 **[Visualizar evidências](./threat-intelligence/2026/action1-phishing-rmm-abuse/evidencias/boleto-isca-pop-up-falso.png)**

</details>

---

## 🎯 Como Usar Este Repositório

### Para Analistas de Segurança
1. Comece pelo **Relatório Técnico** (Markdown) — contém análise completa
2. Consulte a seção MITRE ATT&CK para contexto de técnicas
3. Use os comandos de análise listados para reproduzir em seu ambiente

### Para Equipes de SOC/SIEM
1. Extraia os **IOCs (IOCs.json)** — importe em sua plataforma de inteligência de ameaças
2. Converta as **Regras Sigma** para seu SIEM (Splunk, Elastic, Sentinel, Wazuh)
3. Implante em produção e monitore para variantes similares

### Para Executivos & Stakeholders
1. Leia o **Resumo Executivo (PDF)** — 3 páginas, linguagem clara
2. Apresente as "Ações Recomendadas" ao seu time
3. Use a imagem da isca real para conscientização de usuários

### Para Threat Hunters
1. Adapte os **IOCs e padrões comportamentais** para sua infraestrutura
2. Use as **regras Sigma** como base para caça customizada
3. Procure por variantes: boletos de outros bancos, outros RMMs legítimos, etc

---

## 📊 Estatísticas Rápidas

| Métrica | Valor |
|---------|-------|
| **Total de casos analisados** | 1 |
| **Análises técnicas publicadas** | 1 |
| **IOCs validados** | 17 |
| **Regras de detecção** | 4 |
| **Documentação** | 2 (Técnica + Executiva) |
| **Tamanho total** | ~404 KB |
| **Última atualização** | 2026-07-04 |

---

## 🔥 Destaques Técnicos

### Por que este caso é interessante?

✅ **Living off the Land (LotL)** — uso de software comercial legítimo como arma  
✅ **Duplo pretexto** — combinação de urgência financeira + atualização de software  
✅ **PDF com anotações ocultas** — link invisível sobre botão falso (falso negativo em varreduras automáticas)  
✅ **Anti-forense** — MsiHiddenProperties para suprimir evidências dos logs do Windows  
✅ **Atribuição direta** — A1_CUSTOMERID permite rastreamento inequívoco ao atacante  

### Técnicas MITRE Mapeadas

```
Initial Access: T1566.001 (Phishing: Spearphishing Attachment)
                T1566.002 (Phishing: Spearphishing Link)
     Execution: T1204.002 (User Execution: Malicious File)
               T1218.007 (System Binary Proxy Execution: Msiexec)
    Persistence: T1543.003 (Create or Modify System Process)
Defense Evasion: T1036.005 (Masquerading: Match Legitimate Name)
                T1562.006 (Impair Defenses: Indicator Blocking)
               T1553 (Subvert Trust Controls)
Command & Control: T1219 (Remote Access Software)
```

---

## 🛠️ Ferramentas Utilizadas na Análise

- **pdfid.py / pdf-parser.py** — engenharia reversa de PDF
- **msitools / msiinfo** — extração e análise de instaladores Windows
- **pdfplumber / pypdf** — extração de conteúdo e análise estrutural
- **Sysmon / EDR** — detecção de comportamento em tempo real
- **Sigma** — framework agnóstico de detecção

---

## ❓ Perguntas Frequentes

<details>
<summary><b>Como integro os IOCs em minha plataforma de threat intel?</b></summary>

A maioria das plataformas (MISP, OpenCTI, Splunk, Sentinel) pode importar JSON diretamente. Consulte a documentação de sua ferramenta e importe `IOCs.json`. Os indicadores estão estruturados conforme esquema padrão da comunidade.

</details>

<details>
<summary><b>As regras Sigma funcionam no meu SIEM?</b></summary>

Sigma é agnóstico — funciona em **Splunk, Elasticsearch, Microsoft Sentinel, Wazuh, Suricata** e muitos outros. Use `sigma-cli` para converter para o formato nativo do seu SIEM:

```bash
pip install sigma-cli
sigma convert -t <seu-siem> sigma-action1-detection.yaml
```

Consulte a [documentação Sigma](https://sigma.readthedocs.io/) para detalhes.

</details>

<details>
<summary><b>Posso usar estes casos para conscientização de usuários?</b></summary>

**Sim!** Use a imagem da isca real (`boleto-isca-pop-up-falso.png`) em:
- Treinamentos de phishing
- Simulados de phishing
- Cartazes de security awareness
- Newsletters de segurança

A imagem é real e efetiva para mostrar o que os atacantes estão fazendo.

</details>

<details>
<summary><b>Este repo é atualizado regularmente?</b></summary>

Sim, novos casos são adicionados conforme disponíveis (geralmente mensalmente ou trimestral). Acompanhe via "Watch" no GitHub ou verifique a data do último commit.

</details>

---

## 🔐 Informações de Sigilo

- **Classificação:** TLP:CLEAR (público)
- **Distribuição:** Permitida sem restrições para fins educacionais e defensivos
- **Material sensível truncado:** Chaves privadas e certificados do atacante foram removidos
- **Dados de clientes:** Nenhuma informação real de clientes foi incluída

---

## 📜 Licença

Este repositório está licenciado sob a **Apache License 2.0**.

✅ Você pode usar comercialmente, copiar, modificar e distribuir  
📝 Requer a preservação dos avisos de direitos autorais e licença  
🛡️ Fornecido "como está", sem garantias e sem responsabilização do autor  

---

## 👤 Autor & Contato

**Thiago Bovo Costa**  
Security Analyst | Incident Response | Threat Intelligence

🔗 **GitHub:** [Tx-Bovo](https://github.com/Tx-Bovo)  
📧 **Email:** [contato@thiagosec.dev](mailto:contato@thiagosec.dev)  
💼 **LinkedIn:** [Thiago Bovo Costa](https://linkedin.com/in/thiagobovocosta)  

---

## 🌟 Feedback & Sugestões

Encontrou um erro? Tem uma sugestão de melhoria? Quer adicionar um caso?

👉 **Envie um e-mail** para [contato@thiagosec.dev](mailto:contato@thiagosec.dev]) com o assunto apropriado:
- `[bug]` — erro na análise ou documentação
- `[enhancement]` — sugestão de melhoria
- `[new-case]` — novo caso a analisar
- `[question]` — dúvida sobre um caso específico

---

**TLP:CLEAR** — Este documento pode ser livremente compartilhado dentro e fora de sua organização para fins defensivos e educacionais.

---

*Última atualização: 04 de julho de 2026*