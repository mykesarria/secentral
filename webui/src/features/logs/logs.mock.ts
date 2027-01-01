interface LogTemplate {
  level: string
  service: string
  message: string
}

export const logTemplates: LogTemplate[] = [
  {
    level: 'INFO',
    service: 'nftables',
    message:
      'Regra aplicada via Netlink: chain input, action drop, src 198.51.100.156',
  },
  {
    level: 'INFO',
    service: 'unbound',
    message: 'Query resolvida: example.com → 203.0.113.34 (cache miss)',
  },
  {
    level: 'WARN',
    service: 'suricata',
    message:
      'Alerta ET SCAN: 192.168.1.54 → 10.0.0.1:22 (sid:2001219)',
  },
  {
    level: 'INFO',
    service: 'net-daemon',
    message: 'Heartbeat UDS ok — Manager-API conectado',
  },
  {
    level: 'INFO',
    service: 'dhcp',
    message:
      'Lease concedido: 192.168.1.201 → 44:65:0d:11:22:33 (alexa-1)',
  },
  {
    level: 'INFO',
    service: 'nftables',
    message:
      'Chain forward: ACCEPT 192.168.1.101:52000 → 8.8.8.8:443',
  },
  {
    level: 'WARN',
    service: 'suricata',
    message:
      'DROP: ET TROJAN beacon 192.168.1.33 → 198.51.100.122:4444',
  },
  {
    level: 'INFO',
    service: 'unbound',
    message: 'RPZ block: ads.tracker.io → NXDOMAIN (192.168.1.12)',
  },
  {
    level: 'ERROR',
    service: 'net-daemon',
    message: 'Falha ao ler /proc/net/dev — tentando novamente',
  },
  {
    level: 'INFO',
    service: 'nftables',
    message:
      'Conntrack expirou: 192.168.1.105:62000 → 172.16.0.1:443',
  },
]
