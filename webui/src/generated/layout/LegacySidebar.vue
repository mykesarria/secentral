<template>
<aside class="sidebar">
    <div class="logo-area">
      <div class="logo-icon-box">S</div>
      <div class="logo-name-slim">SECENTRAL</div>
      <div class="logo-info-slim" id="logo-os-lbl">v0.1.0-dev<br>Debian</div>
      <div class="logo-badge-slim" id="mode-badge">—</div>
    </div>
    
    <div class="nav-item-slim active" data-page="dashboard" title="Dashboard">
      <i data-lucide="home"></i>
      <span class="nav-label">Dashboard</span>
    </div>
    <div class="nav-item-slim" data-page="firewall" title="Firewall">
      <i data-lucide="shield"></i>
      <span class="nav-label">Firewall</span>
      <span class="status-indicator online"></span>
    </div>
    <div class="nav-item-slim" data-page="nat" title="NAT">
      <i data-lucide="arrow-left-right"></i>
      <span class="nav-label">NAT</span>
    </div>
    <div class="nav-item-slim" data-page="connections" title="Conexões">
      <i data-lucide="globe"></i>
      <span class="nav-label">Conexões</span>
    </div>
    <div class="nav-item-slim" data-page="blocklists" title="Blocklists">
      <i data-lucide="list"></i>
      <span class="nav-label">Blocklists</span>
    </div>
    <div class="nav-item-slim" data-page="dns" title="DNS (Unbound)">
      <i data-lucide="database"></i>
      <span class="nav-label">DNS</span>
      <span class="status-indicator" id="dns-sidebar-dot"></span>
    </div>
    <div class="nav-item-slim" data-page="idsips" title="IDS / IPS">
      <i data-lucide="zap"></i>
      <span class="nav-label">IDS / IPS</span>
      <span class="status-indicator online"></span>
    </div>
    <div class="nav-item-slim" data-page="interfaces" title="Interfaces">
      <i data-lucide="network"></i>
      <span class="nav-label">Interfaces</span>
    </div>
    <div class="nav-item-slim" data-page="routes" title="Rotas">
      <i data-lucide="route"></i>
      <span class="nav-label">Rotas</span>
    </div>
    <div class="nav-item-slim" data-page="dhcp" title="DHCP Server">
      <i data-lucide="monitor"></i>
      <span class="nav-label">DHCP</span>
    </div>
    <div class="nav-item-slim" data-page="users" title="Usuários">
      <i data-lucide="users"></i>
      <span class="nav-label">Usuários</span>
    </div>
    <div class="nav-item-slim" data-page="system" title="Configurações">
      <i data-lucide="settings"></i>
      <span class="nav-label">Config</span>
    </div>
    <div class="nav-item-slim" data-page="logs" title="Logs ao vivo">
      <i data-lucide="file-text"></i>
      <span class="nav-label">Logs</span>
    </div>
  </aside>
</template>
