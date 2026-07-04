# Análise Forense de Campanha de Phishing com Abuso de RMM Legítimo (Action1)

**Classificação:** TLP:CLEAR

**Autor:** Thiago Bovo Costa

**Data da análise:** 04 de julho de 2026

**Ambiente de análise:** Debian 12 (Bookworm) x64, isolado/air-gapped de rede de produção

**Tipo de incidente:** Phishing financeiro → Living off the Land (LotL) via RMM comercial

**Severidade:** Alta (acesso remoto completo e persistente ao host da vítima)

---

## Sumário Executivo

Esta campanha entrega um instalador de uma ferramenta de RMM (*Remote Monitoring & Management*) legítima e assinada — o **Action1 Agent** — mascarada como um "atualizador de componentes da Adobe". O vetor inicial é um e-mail com tema de cobrança financeira (boleto) que carrega um PDF-isca. O PDF não contém texto extraível: é uma imagem de página inteira que combina **dois pretextos de engenharia social sobrepostos** — um boleto real desfocado/ilegível ao fundo e, por cima, um **pop-up falso imitando o Adobe Reader** solicitando "atualização" para visualizar o documento. Uma anotação de link **invisível** é posicionada com precisão sobre o botão "Atualizar" desse pop-up falso, direcionando o clique da vítima para um link do Dropbox que hospeda o instalador MSI malicioso.

O ponto crítico da campanha é a ausência de malware customizado. Ao usar um agente RMM comercial, válido e assinado, o atacante reduz drasticamente a superfície de detecção por assinatura (AV/EDR tradicional) e ganha, após a instalação, controle remoto completo (tela, input, arquivos) sobre o host da vítima através da infraestrutura em nuvem legítima da própria Action1 — um caso claro de **T1219 – Remote Access Software** combinado com *masquerading* de instalador.

A extração da tabela `Property` do banco MSI recuperou os segredos de provisionamento do agente (`A1_CUSTOMERID`, par de chave/certificado RSA), permitindo atribuição direta do host comprometido ao tenant controlado pelo atacante na plataforma Action1 — e abrindo caminho para uma ação de takedown coordenada com o fornecedor.

**Nenhuma execução do binário Windows foi realizada.** Toda a triagem foi feita estaticamente em ambiente Unix isolado (parsing de PDF, extração de streams MSI, cálculo de hashes), sem contato do payload com um host Windows de produção ou de teste.

---

## 1. Cadeia de Ataque (Attack Chain)

```
[1] E-mail (email.mht)
     │  Tema: cobrança financeira / boleto vencido
     │  Engenharia social: urgência de pagamento
     ▼
[2] Anexo: BOLETO 3287.pdf
     │  Página = imagem JPEG única (sem texto real)
     │  Imagem mostra o boleto DESFOCADO/ilegível de propósito,
     │  sobreposto por um falso diálogo "Adobe Reader" pedindo
     │  atualização do leitor para visualizar o documento
     │  Annotation /Link invisível posicionada exatamente sobre
     │  o botão "Atualizar" do diálogo falso
     ▼
[3] Vítima, sem conseguir ler o boleto, clica em "Atualizar"
     │  Aciona Action /URI (Objeto 17)
     ▼
[4] Download forçado (dl=1) via Dropbox
     │  action1_agent-Adobe_Install_2026.msi
     ▼
[5] Execução manual do instalador pela vítima (T1204.002)
     │  Nome mascarado como atualizador Adobe (T1036.005)
     ▼
[6] msiexec instala o Action1 Agent genuíno
     │  Serviço Windows criado (T1543.003)
     │  Propriedades de provisionamento (customer ID, cert, chave)
     │  embutidas e ocultas via MsiHiddenProperties (T1562.006)
     ▼
[7] Agente registra o host no tenant do atacante (Action1 Cloud)
     │  Comando e controle via canal legítimo HTTPS (T1219)
     ▼
[8] Controle remoto total: tela, input, transferência de arquivos,
     execução remota de scripts/comandos via console Action1
```

---

## 2. Artefatos Analisados

| # | Arquivo | Tamanho | Tipo | SHA-256 |
|---|---------|---------|------|---------|
| 1 | `email.mht` | 134 KB | MIME HTML (Web Archive) | `c443fbd0f275c7c43b93f481a6e43cafd6cc8b1ac56f57c43725923dc727395d` |
| 2 | `BOLETO 3287.pdf` | 399 KB | Adobe PDF v1.7 | `d66d3b617bc0677e24251270b00cfa40667dd3b00fc8e0f23ef8b0d88c26cc72` |
| 3 | `action1_agent(Adobe_Install_2026).msi` | 7,1 MB | Windows Installer | `bb5a8851c4182bcf7dfaccf8b1bf11eda3ebad0c8e2959d09a5662c2822dc5d8` |
| 4 | `action1_agent.exe` (extraído do MSI) | — | PE32 (Action1 Corporation) | `a003f6b6cb5f21efff1df7a5e77412acf72bb9a700bda3fdf381c23e87f1596a` |
| 5 | `action1_remote.exe` (extraído do MSI) | — | PE32 (Action1 Corporation) | `02c4dbca87486b983addbf0aefffdf436adf7fd533f801f4eda3c3c186157f89` |
| 6 | `7z.dll` (extraído do MSI) | — | DLL de suporte | `6ae188911268b39f7c1ec7fd7d5d9ba1e1c861f8080651a76821cd07165f0a7a` |
| 7 | `sas.dll` (extraído do MSI) | — | DLL de suporte | `996b01e15f85e165899630721a141b178a9c372b6e878012180ec9e9d4e7bd06` |

> **Nota metodológica:** todos os binários PE do Windows foram extraídos e verificados estaticamente a partir de um host Linux (`msiextract`/`msitools`), sem execução em ambiente Windows, eliminando o risco de comprometimento do laboratório de análise.

---

## 3. Análise do Vetor de Entrega — `email.mht`

O arquivo `.mht` (MIME HTML / Web Archive) empacota o corpo de e-mail e seus recursos (imagens, CSS) em um único container MIME codificado majoritariamente em Base64. A decodificação dos blocos revelou:

- Corpo textual imitando comunicação corporativa/financeira legítima (cobrança de boleto).
- Blocos Base64 de tamanho elevado correspondendo unicamente a imagens PNG/JPG embutidas (logotipos e assinatura visual da empresa-alvo), usadas para elevar a credibilidade visual do phishing.
- Nenhum script ativo (JS) ou objeto executável embutido diretamente no `.mht` — o vetor de entrega serve apenas para conduzir a vítima até o anexo PDF.

**Conclusão:** o `.mht` funciona como *wrapper* de engenharia social; a carga maliciosa real está no PDF anexado.

---

## 4. Engenharia Reversa do Documento-Isca — `BOLETO 3287.pdf`

### 4.1 Triagem com `pdfid`

```
PDFiD 0.2.10 BOLETO 3287.pdf
 obj                    8
 /JS                    0
 /JavaScript            0
 /OpenAction            0
 /URI                   0
 /Launch                0
```

Todos os contadores de indicadores clássicos de malícia (`/JS`, `/JavaScript`, `/OpenAction`, `/URI`, `/Launch`) retornam **zero**. Isoladamente, o `pdfid` classificaria este arquivo como benigno — **um falso negativo relevante para triagem automatizada baseada apenas nesta ferramenta.**

O único sinal de alerta é a presença de `/ObjStm: 1`, indicando que parte da árvore de objetos está comprimida dentro de um *Object Stream* (`/FlateDecode`), o que oculta objetos (incluindo o link malicioso) da varredura direta de contadores do `pdfid`.

### 4.2 Expansão estrutural com `pdf-parser -O`

A flag `-O` força a descompressão dos Object Streams, revelando os objetos ocultos:

```
obj 7 0                                    → Imagem JPEG full-page (DCTDecode, 2480x3509, RGB)
obj 16 0  /Annot /Link                     → Rect [379.83 334.85 465.81 356.75]
obj 17 0  /Action /URI                     →
  https://www.dropbox.com/scl/fi/ommyvq1b6rh6qhyaoq15c/
  action1_agent-Adobe_Install_2026.msi?rlkey=73yobfe3zuq2fa7lrp8y6bup7
  &st=zylqfdlt&dl=1
```

**Mecânica do engano (confirmada por renderização e extração da imagem embutida):**

1. A página não contém texto real — é integralmente uma imagem JPEG (Objeto 7) renderizada em página cheia (`MediaBox 595x842`, formato A4).
2. A imagem foi deliberadamente construída em duas camadas visuais: (a) o "boleto" ao fundo, **desfocado/em baixa nitidez de propósito**, tornando os campos e valores ilegíveis; e (b) sobreposto a ele, um **pop-up falso simulando a interface do Adobe Reader**, com o ícone oficial do produto, o texto *"Este documento requer uma versão mais recente do Adobe Reader para ser visualizado corretamente / Atualize seu Adobe Reader para versão mais recente"* e um botão azul **"Atualizar"**.
3. Este é o gatilho clássico de pretexto de **"atualização de software falsa"**: a vítima não consegue ler o conteúdo do boleto (por design) e é conduzida a acreditar que precisa atualizar seu leitor de PDF para visualizá-lo — uma dor familiar para qualquer usuário de Adobe Reader, o que reduz a suspeita sobre a ação de clicar.
4. A anotação `/Link` (Objeto 16), invisível e sem borda (`/Border [0 0 0]`), foi posicionada com precisão de pixel sobre a área do botão **"Atualizar"** do pop-up falso — confirmado por renderização do PDF e sobreposição das coordenadas do retângulo `[379.83, 334.85, 465.81, 356.75]` (eixo Y medido a partir da base da página) diretamente sobre o botão na imagem extraída.
5. Ao clicar em "Atualizar" — a ação mais natural e esperada dentro da própria narrativa visual da isca — a vítima aciona a ação `/URI` do Objeto 17.
6. O parâmetro `dl=1` na URL do Dropbox força o download direto do arquivo, em vez de abrir a página de visualização/preview do Dropbox — reduzindo o atrito e a chance de o usuário perceber a extensão `.msi`.

> **Por que isso é mais eficaz do que um link "genérico" sobre a imagem inteira:** ao desfocar o documento real e apresentar um pop-up de atualização de software plausível, o atacante **cria a própria justificativa da ação de clique** dentro da isca, em vez de depender apenas da curiosidade ou urgência financeira da vítima. É uma combinação de dois pretextos de engenharia social (cobrança financeira + atualização de software) na mesma cadeia de ataque.

**Evidência visual (imagem extraída do Objeto 7 do PDF, `pdfimages`):**

![Boleto-isca com pop-up falso do Adobe Reader](./evidencias/boleto-isca-pop-up-falso.png)

*Figura 1 — Conteúdo completo da página única do PDF: boleto real desfocado ao fundo, sobreposto por um diálogo falso do Adobe Reader. O retângulo do link invisível (Objeto 16) foi confirmado, por renderização e sobreposição de coordenadas, como estando posicionado exatamente sobre o botão "Atualizar".*

### 4.3 Metadados do documento

Extraídos do Object Stream 18 (objeto 2 — `/Info`):

| Campo | Valor |
|---|---|
| Producer | airSlate inc. Mellivora 3.10.2 |
| CreationDate / ModDate | `D:20260604235414Z00'00'` (04/06/2026) |
| Owner | `financeirofabianab@gmail.com` |
| DocumentID | `4B77-7BBB-98F5-0002` |

O PDF foi produzido através da plataforma SaaS comercial **airSlate** (serviço legítimo de geração/assinatura de documentos), não por uma ferramenta de exploração de PDF — reforçando a tese de que o atacante prioriza infraestrutura legítima em toda a cadeia (airSlate → Dropbox → Action1) para minimizar sinais de anomalia em soluções de segurança de e-mail e web.

O e-mail `financeirofabianab@gmail.com` associado ao "Owner" do documento é um indicador de atribuição/infraestrutura do atacante (possível conta descartável ou identidade de "money mule" usada para operar a conta airSlate).

---

## 5. Desconstrução do Payload — `action1_agent(Adobe_Install_2026).msi`

### 5.1 Extração binária

```
msiextract 'action1_agent(Adobe_Install_2026).msi'
→ Action1/7z.dll
→ Action1/sas.dll
→ Action1/action1_remote.exe
→ Action1/action1_agent.exe
```

Os quatro binários extraídos correspondem, byte a byte, a componentes legítimos do agente Action1 na versão **6.0.663.1** — não há shellcode, loader, ou binário desconhecido embutido junto ao instalador. Esta é a assinatura característica de um ataque **LotL (Living off the Land)** baseado em software comercial: o "malware" é, do ponto de vista de engenharia reversa binária, um produto legítimo, e todo o risco reside na **configuração de provisionamento** embutida no MSI.

### 5.2 Metadados do instalador (`msiinfo suminfo`)

| Campo | Valor |
|---|---|
| Subject | Action1 Agent provides the ability to remotely manage computers using Action1 Platform |
| Author | Action1 Corporation |
| Comments | Version: 6.0.663.1. Copyright (C) 2021 Action1 Corporation |
| Application (ferramenta de build) | Windows Installer XML Toolset (WiX) 3.14.1.8722 |
| Revision (UUID) | `{1AE41C18-A07C-4592-B852-AB2E3F481680}` |
| Criado em | 08/05/2026 10:27:20 |

### 5.3 Extração da tabela `Property` — segredos de provisionamento

Diferente de trojans tradicionais, ferramentas de RMM comerciais não embutem C2 hardcoded em código binário — a configuração de *tenant* fica no banco de dados relacional interno do MSI (`msiinfo export ... Property`). A extração recuperou:

| Propriedade | Valor | Relevância |
|---|---|---|
| `ProductName` | Action1 Agent | Confirma se tratar do produto genuíno |
| `ProductVersion` | 6.0.663.1 | Versão exata do agente |
| `ProductCode` | `{A7C9C264-EAE3-44C5-83B2-E581E7FB8569}` | GUID do produto MSI |
| `UpgradeCode` | `{C5867813-DA93-40D9-84F4-345FB7D7C8B2}` | GUID de upgrade do produto |
| **`A1_CUSTOMERID`** | `eb1ea510-606a-11f1-a36f-2d37e1ca6b1b` | **IOC primário de atribuição** — identifica o tenant/conta do atacante na nuvem Action1 |
| **`A1_CERTIFICATE`** | Certificado X.509 (CN=`eb1ea510-606a-11f1-a36f-2d37e1ca6b1b`, Issuer `ca.app.action1.com`) | Credencial de registro do agente junto à plataforma |
| **`A1_PRIVATEKEY`** | Chave privada RSA 2048-bit | Par criptográfico usado pelo agente para autenticação mútua com o backend Action1 |
| `NEWORG` | `no` | Indica que o agente se junta a uma organização **já existente** (o tenant do atacante), não cria uma nova |
| `MsiHiddenProperties` | `A1_CERTIFICATE;A1_PRIVATEKEY` | Instrução para o Windows Installer **omitir esses valores dos logs de instalação** |
| `SecureCustomProperties` | inclui `A1_CERTIFICATE;A1_CUSTOMERID;A1_PRIVATEKEY;...` | Reforça o tratamento "seguro" (não persistido em texto plano nas propriedades padrão do MSI) dessas variáveis pela lógica do instalador |

> Certificado (truncado por escopo/segurança — evitar redistribuição de material criptográfico completo mesmo pertencente à infraestrutura do atacante):
> ```
> Subject: CN=eb1ea510-606a-11f1-a36f-2d37e1ca6b1b, O=server.action1.com
> Issuer:  CN=ca.app.action1.com
> Validity: 2026-06-04 → 2053-10-19
> ```

**Interpretação técnica:** o valor de `A1_CUSTOMERID` é o elo direto e inequívoco entre o host que viria a ser comprometido e a conta específica do atacante na nuvem pública da Action1. Combinado com `NEWORG=no`, confirma que o atacante já possui uma conta/tenant Action1 ativo e pré-configurado, ao qual todos os hosts infectados por esta campanha se conectam automaticamente e sem interação adicional após a instalação silenciosa.

O uso de `MsiHiddenProperties` para suprimir `A1_CERTIFICATE` e `A1_PRIVATEKEY` dos logs do MSI (gerados, por exemplo, com `msiexec /qn /l*v log.txt`) é uma técnica deliberada de **anti-forense/evasão de defesa (T1562.006)** — o atacante sabe que instalações silenciosas de MSI são frequentemente logadas por soluções de EDR/GPO e busca impedir que as credenciais de C2 apareçam em texto plano nesses artefatos.

---

## 6. Indicadores de Comprometimento (IOCs)

| Tipo | Valor | Contexto |
|---|---|---|
| SHA-256 | `d66d3b617bc0677e24251270b00cfa40667dd3b00fc8e0f23ef8b0d88c26cc72` | `BOLETO 3287.pdf` (isca) |
| SHA-256 | `bb5a8851c4182bcf7dfaccf8b1bf11eda3ebad0c8e2959d09a5662c2822dc5d8` | `action1_agent(Adobe_Install_2026).msi` (payload) |
| SHA-256 | `c443fbd0f275c7c43b93f481a6e43cafd6cc8b1ac56f57c43725923dc727395d` | `email.mht` (vetor de entrega) |
| SHA-256 | `a003f6b6cb5f21efff1df7a5e77412acf72bb9a700bda3fdf381c23e87f1596a` | `action1_agent.exe` extraído |
| SHA-256 | `02c4dbca87486b983addbf0aefffdf436adf7fd533f801f4eda3c3c186157f89` | `action1_remote.exe` extraído |
| URL | `hxxps://www[.]dropbox[.]com/scl/fi/ommyvq1b6rh6qhyaoq15c/action1_agent-Adobe_Install_2026.msi?rlkey=73yobfe3zuq2fa7lrp8y6bup7&st=zylqfdlt&dl=1` | URL de download do payload |
| Filename | `action1_agent(Adobe_Install_2026).msi` | Nome mascarado do instalador |
| Filename | `BOLETO 3287.pdf` | Nome do documento-isca |
| E-mail | `financeirofabianab@gmail.com` | Metadado "Owner" do PDF / possível identidade operacional do atacante |
| **Customer ID (Action1)** | `eb1ea510-606a-11f1-a36f-2d37e1ca6b1b` | **IOC de atribuição de maior valor** — tenant do atacante na Action1 Cloud |
| MSI ProductCode | `{A7C9C264-EAE3-44C5-83B2-E581E7FB8569}` | GUID do produto instalado |
| Software Producer (PDF) | airSlate inc. Mellivora 3.10.2 | Plataforma usada para gerar/assinar o PDF-isca |

> **Recomendação de manuseio dos IOCs:** ao inserir a URL do Dropbox em listas de bloqueio, considerar que o domínio `dropbox.com` é infraestrutura legítima e amplamente utilizada — bloquear apenas o caminho/URL completo (ou o hash do arquivo referenciado), não o domínio inteiro, para evitar impacto operacional desnecessário.

---

## 7. Mapeamento MITRE ATT&CK

| Tática | Técnica (ID) | Evidência no incidente |
|---|---|---|
| Reconnaissance | T1589 – Gather Victim Identity Information *(inferido)* | Uso de tema financeiro/boleto específico sugere pré-seleção do alvo ou de seu setor |
| Resource Development | T1583.001 – Acquire Infrastructure: Domains/Web Services | Uso de Dropbox e airSlate como infraestrutura de hospedagem/geração de isca |
| Resource Development | T1584.001 / T1585 – Compromise/Establish Accounts | Conta Action1 tenant (`A1_CUSTOMERID`) e conta airSlate/e-mail operacional pré-provisionadas |
| Initial Access | **T1566.001** – Phishing: Spearphishing Attachment | `.mht` entregando o PDF-isca com tema de cobrança financeira |
| Initial Access | **T1566.002** – Phishing: Spearphishing Link | Link invisível dentro do PDF direcionando para download externo |
| Execution | **T1204.002** – User Execution: Malicious File | Vítima precisa clicar no botão "Atualizar" de um pop-up falso do Adobe Reader embutido na imagem do PDF, e depois executar o `.msi` baixado |
| Execution | T1218.007 – System Binary Proxy Execution: Msiexec | Instalação processada via `msiexec.exe`, binário nativo do Windows |
| Persistence | **T1543.003** – Create or Modify System Process: Windows Service | O instalador WiX cria um serviço Windows para o Action1 Agent iniciar com o boot |
| Defense Evasion | **T1036.005** – Masquerading: Match Legitimate Name or Location | Renomeação do instalador para `action1_agent(Adobe_Install_2026).msi` |
| Defense Evasion | **T1562.006** – Impair Defenses: Indicator Blocking | Uso de `MsiHiddenProperties` para ocultar certificado/chave privada dos logs do MSI |
| Defense Evasion | T1553 – Subvert Trust Controls *(indireto)* | Abuso de binário assinado/legítimo para contornar verificação de reputação de EDR/AV |
| Credential/Cert Access | T1552.004 – Unsecured Credentials: Private Keys | Chave RSA privada de provisionamento embutida em texto no banco `Property` do MSI |
| Command and Control | **T1219** – Remote Access Software | Canal C2 é o próprio tráfego HTTPS legítimo do agente Action1 até a nuvem do fornecedor |
| Command and Control | T1102 – Web Service | Dropbox usado como serviço web legítimo de estágio de entrega do payload |
| Collection / Impact potencial | T1113 – Screen Capture *(capacidade do produto)* | `action1_remote.exe` fornece controle de tela/input remoto assim que o agente é registrado |

---

## 8. Detecção e Caça a Ameaças (Threat Hunting)

### 8.1 Regra de detecção (formato Sigma-like, para adaptação em SIEM/EDR)

```yaml
title: Instalação Silenciosa de Agente Action1 com Propriedades de Provisionamento Suspeitas
id: 8f3c1a2e-0000-4a11-9d21-action1phish01
status: experimental
description: >
  Detecta execução do msiexec.exe instalando um pacote MSI com propriedades
  de linha de comando associadas ao provisionamento do agente Action1 RMM,
  fora de fluxos de deployment corporativo homologados.
logsource:
  category: process_creation
  product: windows
detection:
  selection_process:
    Image|endswith: '\msiexec.exe'
  selection_props:
    CommandLine|contains:
      - 'A1_CUSTOMERID'
      - 'A1_PRIVATEKEY'
      - 'A1_CERTIFICATE'
  selection_path:
    CommandLine|contains:
      - '\Downloads\'
      - '\AppData\Local\Temp\'
  condition: selection_process and (selection_props or selection_path)
falsepositives:
  - Deploy corporativo legítimo de Action1 via GPO/RMM homologado (validar contra CMDB de RMMs autorizados)
level: high
```

### 8.2 Hunting adicional recomendado

- **EDR/Sysmon Event ID 1 (Process Creation):** buscar `msiexec.exe` com linha de comando contendo `/qn` ou `/quiet` e caminho de origem em diretórios de usuário (`\Downloads\`, `\AppData\`), fora de horários/baseline de patch management corporativo.
- **Sysmon Event ID 3 / Firewall logs:** conexões de saída para domínios de infraestrutura Action1 (`*.action1.com`) não associados ao tenant corporativo legítimo (correlacionar client ID/customer ID quando disponível na telemetria de rede/proxy).
- **Proxy/DNS logs:** acessos a `dropbox.com` com padrão de URL `/scl/fi/.../*.msi?...&dl=1` originados de estações de usuário final (não de servidores de TI).
- **Windows Event Log – System (Service Control Manager, Event ID 7045):** novo serviço criado com nome/binário associado a `action1_agent.exe` ou `action1_remote.exe` fora da lista de RMMs autorizados pela organização.
- **Inventário de software / CMDB:** comparar todos os agentes Action1 instalados no parque contra a lista de `A1_CUSTOMERID` legítimos da organização — qualquer `CustomerID` divergente de `eb1ea510-606a-11f1-a36f-2d37e1ca6b1b` (ou de outros IDs não corporativos identificados) indica host comprometido.

---

## 9. Recomendações de Contenção, Erradicação e Mitigação

### 9.1 Contenção imediata (0–24h)
1. Bloquear a URL completa de download identificada em proxy/SWG/DNS de segurança (não bloquear `dropbox.com` genericamente).
2. Isolar da rede qualquer host que apresente o serviço `action1_agent.exe` sem correspondência no inventário de RMM autorizado.
3. Buscar em todo o parque, via EDR/osquery, a presença dos arquivos e hashes listados na Seção 6.

### 9.2 Erradicação
1. Desinstalar o Action1 Agent malicioso dos hosts afetados e revogar/expirar quaisquer credenciais locais expostas durante a instalação.
2. Rotacionar credenciais de domínio/local de usuários que tenham interagido com o host comprometido, considerando o potencial de `action1_remote.exe` ter permitido keylogging/captura de tela durante a janela de comprometimento.
3. Notificar formalmente o time de **Trust & Safety da Action1 Corporation**, reportando o `A1_CUSTOMERID` (`eb1ea510-606a-11f1-a36f-2d37e1ca6b1b`) para suspensão do tenant do atacante — ação que interrompe o C2 globalmente para todas as vítimas desta campanha, não apenas para o cliente afetado.

### 9.3 Prevenção (médio/longo prazo)
1. **E-mail/Gateway:** reforçar sandboxing de anexos PDF com extração e análise de anotações `/Link` e ações `/URI`, não apenas de `/JavaScript` — este caso demonstra que verificadores focados apenas em JS geram falso negativo.
2. **Application Control (AppLocker/WDAC):** restringir a execução de instaladores MSI não assinados pela cadeia de certificação corporativa ou não presentes em lista de aplicação permitida (allow-listing), mesmo quando o binário subjacente é de um fornecedor legítimo.
3. **Governança de RMM:** manter uma lista formal de ferramentas de RMM homologadas e seus respectivos Customer/Tenant IDs; qualquer instalação de RMM com ID fora dessa lista deve gerar alerta automático de alta severidade — esta é a mitigação mais eficaz contra este padrão específico de ataque (RMM legítimo abusado).
4. **Conscientização do usuário:** treinamento específico sobre boletos/cobranças recebidas por e-mail, reforçando a verificação por canal alternativo (telefone, sistema interno) antes de clicar em anexos financeiros, mesmo quando o remetente aparenta legitimidade.
5. **DLP/Proxy:** monitorar e alertar sobre downloads de instaladores `.msi` a partir de serviços de armazenamento em nuvem de uso pessoal (Dropbox, Google Drive, etc.) por estações de usuário final.

---

## 10. Avaliação de Confiança e Limitações

- A atribuição ao tenant `eb1ea510-606a-11f1-a36f-2d37e1ca6b1b` tem **alta confiança**, por ser extraída diretamente do banco de dados interno do instalador, e não inferida por heurística.
- A atribuição da identidade humana por trás de `financeirofabianab@gmail.com` tem **confiança baixa/média** — pode ser conta comprometida, conta descartável ou identidade de terceiro (mula) usada para operar a plataforma airSlate.
- A análise foi inteiramente estática (nenhum código foi executado em ambiente Windows); portanto, comportamentos em tempo de execução do Action1 Agent (ex.: telemetria de rede exata, domínios de callback ativos) não foram observados diretamente nesta análise e devem ser validados via captura de tráfego em sandbox controlado, caso necessário para investigação adicional.

---

## Anexo A — Comandos de Análise Utilizados

```bash
# Triagem inicial do PDF
python3 pdfid.py "BOLETO 3287.pdf"
python3 pdf-parser.py -O "BOLETO 3287.pdf"

# Extração do payload MSI
msiextract "action1_agent(Adobe_Install_2026).msi"

# Cálculo de hashes de integridade
sha256sum * >> hashs_iniciais.txt

# Extração da imagem embutida na página do PDF (evidência visual da isca)
pdfimages -png "BOLETO 3287.pdf" boleto_img

# Renderização do PDF e sobreposição das coordenadas do link
# invisível para confirmar visualmente sobre qual elemento (botão
# "Atualizar" do pop-up falso) a anotação /Link estava posicionada
pdftoppm -png -r 100 "BOLETO 3287.pdf" boleto_render

# Inspeção do banco MSI
msiinfo streams "action1_agent(Adobe_Install_2026).msi"
msiinfo tables  "action1_agent(Adobe_Install_2026).msi"
msiinfo suminfo "action1_agent(Adobe_Install_2026).msi"
msiinfo export  "action1_agent(Adobe_Install_2026).msi" Property
```

---

*Relatório elaborado para fins de resposta a incidente e compartilhamento de inteligência de ameaças (TLP:CLEAR). Material criptográfico (chave privada/certificado) truncado intencionalmente nesta versão pública.*
