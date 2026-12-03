// =====================================================================
//  RÉGLAGES DU SITE — le seul fichier à modifier.
//  Les deux valeurs se trouvent dans Supabase :
//  Project Settings > API (ou « Data API ») > Project URL et clé « publishable » (ou « anon »).
//  Cette clé est faite pour être publique : la sécurité est dans la base (schema.sql).
//  Ne mets JAMAIS ici la clé « secret » / « service_role », ni l'URL du webhook Discord.
//  Tant que ces valeurs ne sont pas remplies, le site s'ouvre en MODE DÉMO.
// =====================================================================
window.SUIVI_CONFIG = {
  supabaseUrl: "https://znuydikogbtilguevkyf.supabase.co",
  supabaseKey: "sb_publishable_ELU8q-mg8q48KM7nA2EVMQ_XHYBiYRR",
  nomServeur: "Atome RP",
  // Liens affichés en bas de chaque page (laisse url vide pour cacher un lien ; seules les adresses https:// sont acceptées)
  liens: [
    { nom: "Discord", url: "" },
    { nom: "Boutique", url: "" }
  ]
};
