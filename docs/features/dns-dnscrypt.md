# Arquitetura e Integração do DNSCrypt no SECENTRAL

Este documento descreve a integração do **DNSCrypt v2** e **Anonymized DNS** no SECENTRAL para sistemas **Debian (12/13)**, **Ubuntu (22.04/24.04)** e derivados.

---

## 1. Visão Geral da Arquitetura

O SECENTRAL combina a alta performance do **Unbound DNS** com a criptografia de curvas elípticas do **dnscrypt-proxy**:

```mermaid
graph LR
    subgraph LAN["Rede LAN"]
        Clients[Dispositivos / PCs / Celulares]
    end

    subgraph SECENTRAL["Appliance SECENTRAL"]
        Unbound["Unbound DNS (:53 / :853)<br/>• Cache Ultrarrápido<br/>• Bloqueio RPZ / Anti-Malware<br/>• Domínio Corporativo / AD<br/>• Auditoria Forense dnstap"]
        DNSCryptProxy["dnscrypt-proxy (127.0.0.1:5354)<br/>• Criptografia Curve25519<br/>• Relays Anônimos (Mixnet)<br/>• Servidores DNSCrypt Globais"]
    end

    subgraph WAN["Internet"]
        Resolvers["Provedores DNSCrypt (Quad9, AdGuard, etc.)"]
    end

    Clients -->|Porta 53 / DoT 853| Unbound
    Unbound -->|Encaminhamento 127.0.0.1:5354| DNSCryptProxy
    DNSCryptProxy -->|DNSCrypt v2 / ODoH| Resolvers
```

---

## 2. Prevenção Estrita de Conflito de Portas (Debian / Ubuntu)

No Debian e Ubuntu, o pacote `dnscrypt-proxy` por padrão tenta registrar sockets systemd em portas como `127.0.2.1:53` ou `127.0.0.1:53`.

Para garantir **zero colisão de binds** com o Unbound e dnsmasq:
1. **Isolamento de Socket:** O drop-in `/etc/systemd/system/dnscrypt-proxy.socket.d/secentral.conf` sobrescreve os listeners padrão para escutar exclusivamente em `127.0.0.1:5354` (UDP e TCP).
2. **Configuração TOML Determinística:** O arquivo `/etc/dnscrypt-proxy/dnscrypt-proxy.toml` é gerado pelo NetDaemon com `listen_addresses = ['127.0.0.1:5354']`.
3. **Gerenciamento Sob Demanda:** O serviço `dnscrypt-proxy` só é mantido ativo quando o operador seleciona o perfil de upstream `dnscrypt`. Se outro perfil (como DoT Quad9/Cloudflare) estiver em uso, o serviço é automaticamente parado e desabilitado para economizar memória e CPU.

---

## 3. Comandos Úteis e Diagnóstico

* **Verificar status do dnscrypt-proxy:**
  ```bash
  sudo systemctl status dnscrypt-proxy
  ```
* **Verificar portas em escuta:**
  ```bash
  ss -tulpn | grep 5354
  ```
* **Testar resolução direta via dnscrypt-proxy:**
  ```bash
  dig @127.0.0.1 -p 5354 google.com
  ```
* **Testar resolução através do Unbound:**
  ```bash
  dig @127.0.0.1 google.com
  ```
