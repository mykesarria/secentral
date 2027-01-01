# Firewall commit-confirm e suavização contínua dos gráficos — 2026-08-12

## Gráficos ao vivo

O pipeline ao vivo mantém atualização por `requestAnimationFrame`, deslocamento visual a cada 125 ms, blur simétrico e `cubicInterpolationMode: monotone`. A interpolação entre amostras deixou de assumir uma janela fixa de 1 s e passou a estimar o intervalo real de telemetria (EMA limitada entre 750 ms e 4 s). A curva temporal usa `smoothstep` cúbico, que tem inclinação zero nos extremos e não produz overshoot. Isso preserva picos reais, mas suaviza tanto a subida quanto a queda, evitando ponta/barbatana e o padrão anda–para–anda quando a amostra chega em cadência maior que 1 s.

## Firewall commit-confirm

Criação, edição, ativação/desativação e remoção de regras agora usam uma política temporária de 60 s. O SQLite continua contendo a última política confirmada enquanto o Net-Daemon aplica a candidata. O canário de conectividade imediato continua ativo, mas é apenas a primeira barreira.

A política candidata não é gravada em `/etc/nftables.conf` e não substitui `lastFirewallPayload` até a confirmação explícita. O Net-Daemon mantém um temporizador próprio; se o prazo expirar ou o operador rejeitar a alteração, restaura a política anterior mesmo que o navegador ou o Manager deixem de responder. Ao confirmar, o Net-Daemon persiste a política de recuperação e o Manager efetiva a mutação no SQLite. Se a persistência SQLite falhar após a confirmação do daemon, o Manager reaplica a política anterior para evitar divergência entre runtime, boot e estado desejado.

O bundle atual inclui um runtime de compatibilidade que intercepta respostas HTTP 202 das mutações de regras, mostra contagem regressiva e oferece **Manter alteração** / **Reverter agora**. O fonte Vue também possui o fluxo nativo; uma marca no HTML faz o runtime de compatibilidade se desativar depois de uma build frontend futura.
