# pcap-analyzer

## O que é

Analisador de capturas PCAP e PCAPNG que corre todo no browser, num único ficheiro HTML, sem dependências e sem fazer nenhum pedido de rede. As capturas nunca saem da máquina.

## Como usar

1. Abrir o `index.html` no browser.
2. Carregar uma captura PCAP ou PCAPNG.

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

## Limitações

* As regras geradas ainda não foram validadas contra um Suricata, Zeek ou SIEM real.
* Só foi testado o arranque e um varrimento de portas simulado.
