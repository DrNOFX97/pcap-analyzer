# PCAP Analyzer 2.0

**Português** · [English (UK)](README.en.md)

<p align="center">
  <img src="https://img.shields.io/badge/HTML5-FICHEIRO_UNICO-E34F26?style=flat-square&logo=html5&logoColor=white" alt="HTML5, ficheiro único">
  <img src="https://img.shields.io/badge/JAVASCRIPT-SEM_DEPENDENCIAS-F7DF1E?style=flat-square&logo=javascript&logoColor=black" alt="JavaScript, sem dependências">
  <img src="https://img.shields.io/badge/MITRE-ATT%26CK-C8102E?style=flat-square" alt="Mapeamento MITRE ATT&CK">
  <img src="https://img.shields.io/badge/LICENSE-MIT-D4B900?style=flat-square" alt="Licença MIT">
</p>

## O que é

Analisador de capturas PCAP e PCAPNG que corre todo no browser, num único ficheiro HTML, sem dependências e sem fazer nenhum pedido de rede. As capturas nunca saem da máquina.

## Como usar

1. Abrir a versão online em https://drnofx97.github.io/pcap-analyzer/ ou, em alternativa, abrir o `index.html` localmente no browser.
2. Arrastar ou escolher uma captura (`.pcap`, `.pcapng` ou `.cap`).

Há também uma versão da interface em inglês (Reino Unido): https://drnofx97.github.io/pcap-analyzer/en/ (ficheiro `en/index.html`).

## O que deteta

Descodifica Ethernet, ARP, IPv4/IPv6, TCP, UDP, DNS, HTTP, TLS, SMB e RDP.

Tem cerca de 40 deteções, entre elas:

* varrimentos de portas, de hosts e de ARP
* brute force
* beaconing
* DGA
* túnel DNS e túnel ICMP
* exfiltração
* SYN flood e ICMP flood
* Heartbleed
* indicador de BlueKeep
* LLMNR e NBT-NS
* Telnet
* credenciais em claro
* user-agents de ferramentas de ataque

As deteções estão mapeadas para MITRE ATT&CK, com CVE e IOCs associados.

## Em funcionamento

Capturas de ecrã tiradas com o `index.html` a analisar [`exemplos/captura-sintetica.pcap`](exemplos/captura-sintetica.pcap), uma captura **sintética** de 2933 pacotes gerada por [`exemplos/gerar_captura_sintetica.py`](exemplos/gerar_captura_sintetica.py). Contém um varrimento de portas, brute force SSH, beaconing HTTP, túnel DNS e credenciais Telnet em claro. Não são tráfego real.

**Visão geral:** prioridade P1, índice de compromisso 66/100 e 6 alertas.

![Visão geral com prioridade P1 e índice de compromisso 66 de 100](docs/img/01-visao-geral.jpg)

**Alertas:** o varrimento vertical é detetado com as portas abertas descobertas (22, 80 e 445) e as técnicas ATT&CK associadas.

![Alerta de varrimento de portas com evidência por pacote](docs/img/02-alertas.jpg)

**MITRE ATT&CK:** 10 técnicas em 5 táticas, cada uma ligada aos alertas que a suportam.

![Cobertura MITRE ATT&CK](docs/img/03-mitre-attck.jpg)

**Regras SIEM:** regras Suricata, Sigma, Elastic, Wazuh e Zeek geradas a partir dos alertas. A página avisa que ainda não foram testadas.

![Regras SIEM geradas](docs/img/04-regras-siem.jpg)

**Seguir fluxo TCP:** reconstrói a conversa a partir dos segmentos (retransmissões descartadas, fora de ordem reordenados) e mostra os dois sentidos a cores, em ASCII ou hex. Assinala as lacunas quando a captura perdeu pacotes.

![Fluxo TCP reconstruído com os dois sentidos a cores](docs/img/06-fluxo-tcp.jpg)

**Ficheiros:** extrai os ficheiros transferidos por HTTP em claro (descomprime gzip e deflate), com SHA-256, tipo real pelos primeiros bytes e avisos, por exemplo quando o tipo declarado não coincide com o conteúdo. Os downloads levam a extensão `.bin`. Estas capturas usam [`exemplos/captura-ficheiros.pcap`](exemplos/captura-ficheiros.pcap), gerada por [`exemplos/gerar_captura_ficheiros.py`](exemplos/gerar_captura_ficheiros.py); os «ficheiros» são inofensivos.

![Ficheiros extraídos de HTTP](docs/img/05-ficheiros.jpg)

## Privacidade

A página tem uma Content-Security-Policy que proíbe qualquer pedido de rede (`connect-src 'none'`, sem imagens, fontes, frames nem formulários externos), por isso a afirmação «nada sai da máquina» é verificável no código e aplicada pelo browser. Os scripts continuam inline (`'unsafe-inline'`), pelo que a política impede o envio de dados mas não substitui rever o código. Os links externos (MITRE, NVD, VirusTotal) só abrem quando se clica e não enviam o endereço da página (`no-referrer`).

## O que gera

* Índice de compromisso, prioridade de incidente, kill chain e plano de resposta.
* Regras Suricata, Zeek, Sigma, KQL e Elastic.
* Exportação em zip, CSV de IOCs, linha temporal e relatório JSON.
* Fluxos TCP reconstruídos e ficheiros extraídos de HTTP, com lista em CSV e ZIP.
* Leitura por janelas, para abrir capturas grandes sem as carregar inteiras.
* Mapa de tráfego interativo: grafo de hosts e ligações (até 150), colorido por protocolo, com zoom, arrastar, filtros por protocolo e alertas, painel de detalhes por host ou ligação repetição animada da captura no tempo (de 1× a 300×, com os alertas a aparecer), peso por pacotes ou bytes ecrã inteiro, animação ambiente nas ligações mais ativas (desligável, e desligada por omissão se o sistema pede menos movimento), botão de etiquetas (auto, todas, nenhuma) e histórico de navegação com «Voltar» e ligações entre pares. No separador «Conversas», cada conversa tem um esquema dos pacotes entre origem e destino.
* Linguagem de pesquisa de pacotes: `ip:` (também prefixo e CIDR), `src:`, `dst:`, `port:`, `sport:`, `dport:`, `proto:`, `app:`, `flag:`, `len:`, `payload:`, `ttl:`, `n:`, `t:`, `scope:`, `info:`, `dns:`, `http:`, `sni:`, `flow:` (conversa nos dois sentidos), `has:`, `alert:` e `note:`, com comparações e intervalos (`len:>1200`, `dport:1-1023`), OU com `or` e `a|b`, exclusão com `!` e frases entre aspas. Mostra o erro quando a chave ou o valor não existem, e tem exemplos clicáveis.
* Notas e marcadores em pacotes e hosts, num separador «Notas». Ficam guardados só no browser (por SHA-256 da captura), exportam-se para Markdown e CSV e entram no relatório JSON; filtram-se com `has:star`, `has:note` e `note:`.
* Teste das regras Suricata no próprio browser: corre as regras do pacote (ou um ficheiro `.rules` teu) sobre a captura e mostra quais disparam e em que pacote. Cobre `content` (com `nocase`, `depth`, `offset`, `distance`, `within`, `startswith`, `endswith`), `pcre`, `flow`, `flags`, `dsize` e os buffers HTTP, DNS, TLS e JA3. Avalia pacote a pacote, sem remontar fluxos, e marca como «não avaliável» as palavras-chave que não suporta. Não substitui o Suricata.
* Impressão em PDF.

## Estrutura do projeto

```text
pcap-analyzer/
├── index.html       aplicação completa (interface, leitor de capturas, deteções e exportações)
├── en/index.html    versão em inglês (Reino Unido) da mesma aplicação
├── docs/img/        capturas de ecrã usadas nos README (docs/img/en/ para as em inglês)
├── exemplos/        capturas sintéticas de demonstração e os scripts que as geram
├── LICENSE
├── README.md        README em português
└── README.en.md     README em inglês
```

## Limitações

* As regras geradas ainda não foram validadas contra um Suricata, Zeek ou SIEM real.
* Foi testado com as capturas sintéticas de `exemplos/`. Não há testes automáticos.
* A extração de ficheiros só cobre HTTP/1.x em claro. Não extrai HTTPS, HTTP/2, uploads nem SMB ou FTP.
* Capturas até 1 GB ficam inteiras em memória. As maiores são lidas por janelas de 32 MB e só se guardam os metadados dos pacotes: os bytes (hex, seguir fluxo, extração) são lidos do ficheiro quando são precisos, por isso o ficheiro tem de continuar no mesmo sítio. A análise pára aos 2,5 milhões de pacotes (aparece o aviso «limitado») e cada sentido de um fluxo é cortado aos 64 MB. Testado com capturas sintéticas: 300 MB (214 mil pacotes) abre em 22 s com cerca de 290 MB de memória JavaScript no máximo. Em 1 GB (1,49 milhões de pacotes) a leitura por janelas levou 159 s e cerca de 1,4 GB, contra 95 s e 2,4 GB com a captura inteira em memória, por isso o limiar está nos 1 GB. Não foi testado acima de 1 GB.
* Capturas comprimidas (gzip) e formatos proprietários não são suportados. É preciso descomprimir antes.

## Licença

Distribuído sob a licença MIT. Ver o ficheiro [LICENSE](LICENSE).
