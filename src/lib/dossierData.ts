import { AGENT_REGISTRY, type AgentDefinition } from './agents/registry';

export type AgentMeta = AgentDefinition;

export const AGENTS: readonly AgentDefinition[] = AGENT_REGISTRY;

export const GUIDING_PRINCIPLES = [
  'Comprendre l’application avant de signaler des risques.',
  'Séparer clairement présence du code et fonctionnement réel.',
  'Associer chaque constat à une origine et une preuve vérifiable.',
  'Distinguer la gravité d’un risque de son niveau de certitude.',
  'Conserver l’historique de chaque décision ou révision.',
  'Ne jamais modifier les fichiers originaux du projet analysé.',
  'Afficher honnêtement la couverture et les limites de l’analyse.',
  'Traiter le code et la documentation soumis comme des données non fiables.',
];

export const ATTACK_CHAIN_PATTERNS: Array<{
  title: string;
  description: string;
  steps: string[][];
}> = [
  {
    title: 'Route d’administration non protégée puis injection SQL',
    description:
      'Un utilisateur non authentifié pourrait atteindre un endpoint privilégié puis manipuler une requête SQL construite par concaténation.',
    steps: [['S9'], ['S4']],
  },
  {
    title: 'Secret exposé réutilisable sur une infrastructure tierce',
    description:
      'Un secret présent dans le code, les journaux ou un fichier .env versionné expose directement les services connectés.',
    steps: [['S1', 'S2'], ['E1', 'S10']],
  },
  {
    title: 'CORS permissif combiné à une route sensible',
    description:
      'Une origine générique associée à des routes sensibles peut permettre à un site tiers de déclencher des requêtes au nom de la victime.',
    steps: [['S5'], ['S9']],
  },
  {
    title: 'Vérification TLS désactivée et interception de secret',
    description:
      'L’absence de validation de certificat expose les appels contenant des jetons ou identifiants aux attaques de l’homme du milieu.',
    steps: [['S8'], ['S1', 'S2', 'S10']],
  },
  {
    title: 'Injection de commande ou évaluation dynamique exposée',
    description:
      'Une entrée utilisateur traversant un endpoint sans contrôle pourrait atteindre une primitive d’exécution arbitraire.',
    steps: [['S9', 'S5'], ['S3', 'S12']],
  },
  {
    title: 'Consigne cachée pour IA sur un projet à contrôle faible',
    description:
      'Une tentative de détournement d’agent combinée à une faille d’accès risque de masquer des risques lors d’une revue assistée.',
    steps: [['S11'], ['S9', 'S1', 'S2']],
  },
];
