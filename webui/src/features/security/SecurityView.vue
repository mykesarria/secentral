<script setup lang="ts">
import SecurityOverview from './SecurityOverview.vue'
import SecurityFindingsView from './SecurityFindingsView.vue'
import SecurityCorrelationsView from './SecurityCorrelationsView.vue'
import LynisView from './LynisView.vue'
import ChkrootkitView from './ChkrootkitView.vue'
import { useSecurityNavigation } from './useSecurityNavigation'
import { useSecuritySession } from './useSecuritySession'
import TetragonView from '@/features/tetragon/TetragonView.vue'

import './security.css'

const securityNav = useSecurityNavigation()
const session = useSecuritySession()

const tabs = [
  ['overview', 'Visão geral'],
  ['findings', 'Achados'],
  ['correlations', 'Correlações'],
  ['tetragon', 'Tetragon'],
  ['lynis', 'Lynis'],
  ['chkrootkit', 'chkrootkit'],
] as const

const tabContext = {
  overview: 'Panorama', findings: 'Panorama', correlations: 'Panorama',
  tetragon: 'Módulo', lynis: 'Módulo', chkrootkit: 'Módulo',
} as const
</script>

<template>
  <div id="page-security" class="page security-page" data-native-view="security" data-feature-status="s7-correlations" data-security-ui-revision="security-nav-6">
    <header class="security-actionbar security-command-surface">
      <div class="security-title-block">
        <div class="security-shield-mark" aria-hidden="true"><span></span></div>
        <div>
          <span class="security-kicker">SECENTRAL · DEFESA EM PROFUNDIDADE</span>
          <strong>Central de Segurança</strong>
          <span class="security-title-description">Postura, integridade, runtime e sinais de rede com proveniência preservada.</span>
        </div>
      </div>
      <div class="security-actionbar-meta">
        <span class="security-observation-state"><i aria-hidden="true"></i>Observação e investigação</span>
        <span class="pill pill-gray">{{ session.roleLabel.value }}</span>
      </div>
    </header>

    <div class="tabs security-primary-tabs" role="tablist" aria-label="Seções da Central de Segurança">
      <button
        v-for="tab in tabs"
        :key="tab[0]"
        type="button"
        :class="['tab', { active: securityNav.activeSection.value === tab[0] }]"
        :data-tab-context="tabContext[tab[0]]"
        role="tab"
        :aria-selected="securityNav.activeSection.value === tab[0]"
        @click="securityNav.selectSection(tab[0])"
      >
        {{ tab[1] }}
      </button>
    </div>

    <div v-if="session.error.value" class="security-alert warn" role="status">
      <strong>Permissões não confirmadas</strong>
      <span>{{ session.error.value }} Ações privilegiadas permanecem bloqueadas.</span>
    </div>

    <SecurityOverview
      v-if="securityNav.activeSection.value === 'overview'"
      @open-findings="securityNav.selectSection('findings')"
      @open-correlations="securityNav.selectSection('correlations')"
      @open-tetragon="securityNav.selectSection('tetragon')"
      @open-lynis="securityNav.selectSection('lynis')"
      @open-chkrootkit="securityNav.selectSection('chkrootkit')"
    />
    <SecurityFindingsView v-else-if="securityNav.activeSection.value === 'findings'" />
    <SecurityCorrelationsView v-else-if="securityNav.activeSection.value === 'correlations'" />
    <TetragonView v-else-if="securityNav.activeSection.value === 'tetragon'" class="security-current-module" data-security-module="tetragon" />
    <LynisView v-else-if="securityNav.activeSection.value === 'lynis'" />
    <ChkrootkitView v-else-if="securityNav.activeSection.value === 'chkrootkit'" />
  </div>
</template>
