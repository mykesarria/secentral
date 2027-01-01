# Desinstalação

O instalador registra o estado da máquina antes da primeira mudança. O
desinstalador usa esse registro para devolvê-la como estava.

## Uso

Veja antes o que será feito, sem mudar nada:

```bash
sudo secentral-uninstall --dry-run
```

Depois remova:

```bash
sudo secentral-uninstall
```

| Opção | Efeito |
| --- | --- |
| `--dry-run` | Só mostra as ações |
| `--purge` | Apaga também banco, chaves, certificados, logs e a conta `secentral`; não há como desfazer |
| `--yes` | Não pede confirmação |
| `--allow-missing-state` | Remove mesmo sem o registro do estado anterior |

A partir do código-fonte, use `sudo bash installer/uninstall.sh`. Esse caminho
também serve para usar `--purge` depois de uma remoção normal.

## O que é restaurado

| Item | Como |
| --- | --- |
| UFW, firewalld, netfilter-persistent, nftables | Voltam a ativo, desativado ou mascarado, como estavam |
| `/etc/nftables.conf` | Volta ao conteúdo original |
| sysctl | Cada valor alterado volta ao que era, sem reiniciar |
| DNS (`/etc/resolv.conf`, NetworkManager, systemd-resolved) | Volta à configuração anterior |
| Unbound, Suricata, dnscrypt-proxy, Lynis, chkrootkit | Voltam ao estado anterior; os que a instalação trouxe ficam parados |

O registro fica em `/var/lib/secentral-privileged/preinstall`, acessível somente
ao root. Atualizações não o substituem. Depois da remoção, ele passa a
`preinstall.restored`, e uma nova instalação faz outro registro.

## Proteções

- O firewall anterior volta **antes** de as regras do SECENTRAL saírem. Se ele
  não voltar, nada é removido e as regras continuam ativas.
- Se não houver como restaurar o DNS, a remoção para antes de mudar qualquer coisa.
- Só as tabelas `inet secentral` e `ip secentral_nat` são apagadas. Regras de
  outros programas, como Docker, não são tocadas.
- Arquivos editados por você depois da instalação ficam como estão.
- Em caso de falha, corrija o problema indicado e execute de novo.

## O que não é desfeito

- **Pacotes do sistema:** continuam instalados. O comando para removê-los aparece no fim.
- **Nome da máquina e fuso horário** alterados na tela de Configurações.
- **Regras nftables carregadas à mão**, fora de um serviço: uma cópia fica em
  `preinstall.restored/nft-ruleset.txt`, exceto com `--purge`.
- **Regras do Docker e do libvirt**, apagadas na instalação: se a rede dos
  contêineres ou VMs falhar, reinicie esses serviços.
- **Endereços e VLANs da LAN** no modo Gateway: somem ao reiniciar a máquina.

## Instalações sem registro

Versões instaladas antes deste recurso não têm o estado original. O
desinstalador recusa a remoção e explica o motivo. Com `--allow-missing-state`
ele remove o SECENTRAL e libera os firewalls mascarados, mas **não os ativa**:
a máquina fica sem firewall até você reativar o seu, por exemplo com
`sudo systemctl enable --now ufw`.

## Testes

- `scripts/test-uninstaller.sh`: 23 casos em um diretório isolado, com comandos
  do sistema simulados. Faz parte de `make check-contracts`.
- `make test-uninstaller`: executa os dois testes; o segundo usa `nft` e
  `sysctl` reais nos caminhos reais, dentro de namespaces sem privilégio.

Nenhum deles usa um systemd real. Antes de confiar em uma máquina importante,
teste instalação, reinício e remoção em uma VM.
