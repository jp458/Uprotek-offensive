import type { FindingSeverity, Language } from '../types';

export const SEVERITY_LABELS: Record<Language, Record<FindingSeverity, string>> = {
  fr: {
    critical: 'Critique',
    high: 'Élevée',
    medium: 'Moyenne',
    low: 'Faible',
    info: 'Info',
  },
  en: {
    critical: 'Critical',
    high: 'High',
    medium: 'Medium',
    low: 'Low',
    info: 'Info',
  },
};

export const SEVERITY_COLORS: Record<FindingSeverity, string> = {
  critical: 'text-red-600 dark:text-red-400 border-red-500/40 bg-red-500/10',
  high: 'text-orange-600 dark:text-orange-400 border-orange-500/40 bg-orange-500/10',
  medium: 'text-amber-600 dark:text-amber-400 border-amber-500/40 bg-amber-500/10',
  low: 'text-sky-600 dark:text-sky-400 border-sky-500/40 bg-sky-500/10',
  info: 'text-slate-600 dark:text-slate-400 border-slate-500/40 bg-slate-500/10',
};

export const UI_COPY = {
  fr: {
    overview: "Vue d'ensemble",
    clients: 'Espaces clients',
    knowledgeBase: 'Méthodologie & Référentiels',
    team: 'Équipe & Cloisonnement',
    newClient: 'Nouveau client',
    emergencyStop: "Arrêt d'urgence",
    signOut: 'Déconnexion',
    authorizationRequired: 'Autorisation requise',
    authorized: 'Autorisé',
    halted: 'Arrêté',
    running: 'En cours',
    draft: 'Brouillon',
  },
  en: {
    overview: 'Overview',
    clients: 'Client Workspaces',
    knowledgeBase: 'Methodology & Standards',
    team: 'Team & Isolation',
    newClient: 'New Client',
    emergencyStop: 'Emergency Stop',
    signOut: 'Sign Out',
    authorizationRequired: 'Authorization Required',
    authorized: 'Authorized',
    halted: 'Halted',
    running: 'Running',
    draft: 'Draft',
  },
} as const;
