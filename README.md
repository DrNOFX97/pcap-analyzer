# PCAP Analyzer 2.0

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

## O que gera

* Índice de compromisso, prioridade de incidente, kill chain e plano de resposta.
* Regras Suricata, Zeek, Sigma, KQL e Elastic.
* Exportação em zip, CSV de IOCs, linha temporal e relatório JSON.
* Impressão em PDF.

## Estrutura do projeto

```text
pcap-analyzer/
├── index.html   aplicação completa (interface, leitor de capturas, deteções e exportações)
├── LICENSE
└── README.md
```

## Limitações

* As regras geradas ainda não foram validadas contra um Suricata, Zeek ou SIEM real.
* Só foi testado o arranque e um varrimento de portas simulado.
* Capturas comprimidas (gzip) e formatos proprietários não são suportados. É preciso descomprimir antes.

## Licença

Distribuído sob a licença MIT. Ver o ficheiro [LICENSE](LICENSE).
