export interface AgentMeta {
  index: number;
  code: string;
  name: string;
  shortName: string;
  mission: string;
  output: string;
  limit: string;
}

export const AGENTS: AgentMeta[] = [
  {
    index: 0,
    code: 'EX',
    name: 'Exploration & inventaire',
    shortName: 'Exploration',
    mission:
      'Identifier les langages, frameworks, points d’entrée et fichiers sensibles du projet.',
    output: 'Inventaire technique structuré',
    limit: 'Analyse statique locale bornée à 1 500 fichiers lisibles (300 Ko par fichier).',
  },
  {
    index: 1,
    code: 'AR',
    name: 'Architecture & dépendances',
    shortName: 'Architecture',
    mission:
      'Cartographier les modules, relations internes, fonctionnalités et vérifier les dépendances via OSV.dev.',
    output: 'Cartographie, compréhension et avis SCA',
    limit: 'Relations déduites des imports statiques ; le comportement en exécution n’est pas observé.',
  },
  {
    index: 2,
    code: 'SE',
    name: 'Sécurité',
    shortName: 'Sécurité',
    mission:
      'Détecter les secrets exposés, injections, faiblesses de contrôle d’accès, TLS et consignes cachées.',
    output: 'Constats avec extraits et références CWE',
    limit: 'Une alerte statique nécessite une vérification contextuelle avant confirmation définitive.',
  },
  {
    index: 3,
    code: 'QU',
    name: 'Diagnostic & qualité',
    shortName: 'Qualité',
    mission:
      'Repérer les exceptions silencieuses, fichiers trop longs, instructions de débogage et dettes visibles.',
    output: 'Diagnostic de maintenabilité',
    limit: 'Qualité de code et vulnérabilités de sécurité restent distinguées.',
  },
  {
    index: 4,
    code: 'TF',
    name: 'Tests fonctionnels',
    shortName: 'Tests',
    mission:
      'Inventorier les tests présents et comparer les fonctionnalités documentées au code source.',
    output: 'Vérification documentaire',
    limit: 'Aucun test du projet n’est exécuté automatiquement.',
  },
  {
    index: 5,
    code: 'SP',
    name: 'Synthèse & preuves',
    shortName: 'Synthèse',
    mission:
      'Dédoublonner les constats, appliquer les vérifications automatiques et attacher des preuves hachées SHA-256.',
    output: 'Rapport consolidé et chaînes d’attaque',
    limit: 'Les éléments non vérifiables restent explicitement classés probables ou inconnus.',
  },
];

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
