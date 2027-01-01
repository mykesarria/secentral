# Tela Configurações

A tela **Configurações** centraliza identidade do equipamento, serviços,
segurança, manutenção, diagnósticos e informações do sistema. A interface Vue
usa exclusivamente APIs do Manager; qualquer operação privilegiada é validada
e enviada ao Net-Daemon pelo socket IPC local.

## Guias

### Geral

- modo Host ou Gateway;
- hostname e domínio local;
- idioma preferido da interface;
- fuso horário, incluindo `America/Porto_Velho`;
- retenção de conexões, eventos do firewall, métricas e auditoria.

A mudança para Gateway exige atribuições WAN e LAN distintas. A mudança para
Host exige uma interface Host válida. Hostname, fuso e ambiente do Net-Daemon
são aplicados com rollback quando uma etapa falha.

### Serviços

Mostra estado, PID, memória e uptime de nftables, Unbound, Suricata, Manager,
Net-Daemon e DHCP. O administrador pode controlar somente serviços presentes na
allowlist do Net-Daemon. nftables não possui controle systemd genérico: suas
regras são reaplicadas a partir da política persistida.

Iniciar ou reiniciar um serviço gerenciado também o habilita para o próximo
boot; parar também o desabilita. A alteração do runtime e a persistência do
systemd formam uma operação com rollback. Unbound, Suricata e DHCP continuam
usando seus controladores especializados, porque seus estados dependem também
de DNS, firewall, arquivos gerados e configuração salva no SQLite.

### Segurança

- usuários administradores, operadores e somente leitura;
- criação, edição, suspensão, bloqueio e exclusão;
- redefinição administrativa de senha temporária;
- troca obrigatória no primeiro acesso;
- encerramento de sessão e revogação de tokens;
- proteção do último administrador ativo;
- limitação progressiva de tentativas de login;
- auditoria das alterações administrativas.

### Manutenção

- limpeza do cache do Unbound;
- reaplicação atômica das regras persistidas;
- otimização e análise do SQLite;
- expurgo de conexões, eventos do firewall, métricas e auditoria conforme a
  retenção configurada;
- limpeza do conntrack;
- reinício coordenado dos serviços;
- exportação e restauração de backup criptografado.

### Rede

- ping;
- consulta DNS;
- traceroute;
- teste agregado de gateway, Internet, DNS e HTTPS.

### Sistema

- sistema operacional, hostname, kernel, arquitetura, CPU e uptime;
- componentes instalados e versões;
- parâmetros sysctl relevantes ao firewall;
- consulta e atualização forçada dos índices APT por meio do Net-Daemon.

## Permissões

- **Administrador:** configurações gerais, serviços, usuários, manutenção e
  backup;
- **Operador:** diagnósticos, conectividade e consulta forçada de atualizações;
- **Somente leitura:** leitura das informações permitidas pela API.

A matriz completa de endpoints, os limites de privilégio e o roteiro de teste
estão em [Configurações: backend, API e segurança](settings-backend.md).
