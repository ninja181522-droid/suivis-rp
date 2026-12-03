# Suivis RP · Atome RP : guide d'installation

Ce dossier contient tout le site :

| Fichier | À quoi il sert |
|---|---|
| `index.html` | Le site lui-même. Tu n'as pas besoin d'y toucher. |
| `config.js` | Les **réglages** à remplir (adresse Supabase, clé publique, liens Discord et boutique). |
| `fond.jpg` | L'image de fond d'origine de l'accueil. Le plus simple pour la changer : **Réglages**, **Image de fond**. |
| `apercu.jpg` | L'image qui s'affiche quand on colle le lien du site sur Discord. |
| `polices/`, `vendor/` | Les polices et la bibliothèque Supabase, hébergées avec le site (aucune requête vers Google ou un autre service). Garde les dossiers tels quels. |
| `logo.png`, `logo-sombre.png` | Le logo d'Atome (violet d'origine en mode clair, version éclaircie en mode sombre). |
| `favicon-64.png`, `icone-180.png`, `icone-192.png`, `icone-512.png`, `icone-maskable-512.png`, `manifest.json` | L'icône de l'onglet et ce qu'il faut pour installer le site sur un téléphone. |
| `.github/workflows/entretien.yml` | La tâche automatique qui garde Supabase éveillé et sauvegarde la base (étape 11). |
| `schema.sql` | La base de données, à coller une seule fois dans Supabase. |
| `GUIDE.md` | Ce guide. |

Tant que `config.js` n'est pas rempli, le site s'ouvre en **mode démo**. Tu peux double-cliquer sur `index.html` pour le tester tout de suite, en joueur et en staff. Rien n'y est enregistré.

Compte environ **30 minutes** pour tout installer. Tout est gratuit.

---

## Ce que TU dois faire toi-même

Je ne peux pas créer de compte, ni taper de mot de passe ou de clé à ta place. Il y a 3 comptes en jeu :
- **GitHub** : tu l'as déjà (`ninja181522-droid`).
- **Supabase** : à créer, gratuit (connexion avec ton GitHub).
- **Discord Developer Portal** : c'est ton compte Discord habituel.

Les URL des **webhooks Discord** restent chez toi : tu les colles directement dans Supabase (étape 7). Elles ne sont jamais dans le site, ni sur GitHub.

---

## Étape 1 : créer le projet Supabase

1. Va sur **supabase.com**, clique sur **Start your project** et connecte-toi avec GitHub.
2. Clique sur **New project**.
   - Name : `suivis-atome`
   - Database Password : clique sur **Generate a password** et **garde-le** dans un endroit sûr (tu n'en auras presque jamais besoin).
   - Region : **West EU (Paris)** ou **Central EU (Frankfurt)**.
3. Clique sur **Create new project** et attends 1 à 2 minutes.

## Étape 2 : installer la base de données

1. Dans le menu de gauche, ouvre **SQL Editor**, puis **New query**.
2. Ouvre `schema.sql` avec le Bloc-notes, fais **Ctrl+A** puis **Ctrl+C**, et colle tout dans Supabase.
3. Clique sur **Run** (en bas à droite).
4. Tu dois voir **Success. No rows returned**.

Tu peux relancer ce fichier plus tard sans risque : il n'efface aucune donnée.

## Étape 3 : mettre le site sur GitHub Pages

On le fait maintenant parce qu'il nous faut l'adresse du site pour Discord.

1. Sur GitHub, clique sur **+** en haut à droite, puis **New repository**.
   - Repository name : `suivis-rp`
   - Coche **Public** (GitHub Pages gratuit demande un dépôt public ; aucun secret n'y sera mis).
   - Clique sur **Create repository**.
2. Clique sur **uploading an existing file** et glisse `index.html`, `config.js`, `fond.jpg`, `manifest.json`, `logo.png`, `logo-sombre.png`, `favicon-64.png` les 4 fichiers `icone-…png` et `apercu.jpg`, puis les **dossiers** `polices` et `vendor` (glisse-les tels quels, GitHub garde les dossiers). Clique sur **Commit changes**. (Le dossier `.github` se met à l'étape 11.)
3. Va dans **Settings**, puis **Pages** (menu de gauche).
   - Source : **Deploy from a branch**
   - Branch : **main** et **/ (root)**, puis **Save**.
4. Attends 1 minute. L'adresse du site sera :
   **`https://ninja181522-droid.github.io/suivis-rp/`**

## Étape 4 : créer l'application Discord (pour « Se connecter avec Discord »)

1. Dans Supabase : **Authentication**, puis **Sign In / Providers** (ou **Providers**), puis **Discord**. **Copie** l'adresse affichée dans **Callback URL** (elle finit par `/auth/v1/callback`). Laisse cet onglet ouvert.
2. Dans un autre onglet, va sur **discord.com/developers/applications** et clique sur **New Application**.
   - Name : `Atome Suivis RP`, accepte les conditions, puis **Create**.
3. Dans le menu de gauche, clique sur **OAuth2**.
   - **Client ID** : clique sur **Copy**.
   - **Client Secret** : clique sur **Reset Secret**, puis **Copy**. Ce code est secret : ne le partage avec personne.
   - **Redirects** : clique sur **Add Redirect** et colle la **Callback URL** de Supabase. Clique sur **Save Changes**.
4. Retourne dans Supabase (page Discord de l'étape 1) :
   - Active **Enable Sign in with Discord**.
   - Colle le **Client ID** et le **Client Secret**.
   - Clique sur **Save**.

## Étape 5 : dire à Supabase où est le site

Dans Supabase : **Authentication**, puis **URL Configuration**.
- **Site URL** : `https://ninja181522-droid.github.io/suivis-rp/`
- **Redirect URLs** : clique sur **Add URL** et ajoute la même adresse.
- Clique sur **Save**.

## Étape 6 : remplir `config.js`

1. Dans Supabase : **Project Settings** (roue dentée), puis **API Keys** (ou **Data API**).
   - Copie le **Project URL** (il ressemble à `https://abcd1234.supabase.co`).
   - Copie la clé **publishable** (ou **anon public**).
   - Ne prends **jamais** la clé **secret** ou **service_role**.
2. Sur GitHub, dans ton dépôt `suivis-rp`, clique sur `config.js`, puis sur le crayon (**Edit**).
3. Remplace les deux valeurs entre guillemets :
   ```js
   supabaseUrl: "https://abcd1234.supabase.co",
   supabaseKey: "sb_publishable_…",
   ```
4. Plus bas dans le même fichier, colle l'adresse de ton **Discord** et de ta **boutique** dans `liens` (elles s'affichent en bas de chaque page ; laisse vide pour cacher un lien).
5. Clique sur **Commit changes**.

La clé publishable est faite pour être visible : ce sont les règles de `schema.sql` qui protègent les données (un joueur ne voit que ses dossiers, seul le staff valide, etc.).

## Étape 7 : brancher Discord (webhooks)

Le site peut écrire dans **trois** salons. Seul le premier est obligatoire.

| Nom dans Supabase | Salon conseillé | Ce qui y arrive |
|---|---|---|
| `discord_webhook` | un salon public, ex. #suivis-validés | Chaque suivi **validé**, avec la mention du joueur. |
| `discord_webhook_staff` | un salon **staff** | Nouveau compte à accepter, nouveau dossier (avec le grade déclaré, à vérifier), nouveau suivi à relire, suivi corrigé, validation à confirmer. |
| `discord_webhook_joueurs` | facultatif, ex. #suivis-réponses | Le joueur est mentionné quand le staff demande une correction, refuse ou lui répond. Sans ce webhook, ces messages vont dans `discord_webhook`. |

1. Pour chaque salon : **Modifier le salon**, **Intégrations**, **Webhooks**, **Nouveau webhook**, puis **Copier l'URL du webhook**.
2. Dans Supabase, **SQL Editor**, **New query**, colle ceci **en remplaçant les textes en majuscules par tes URL** (garde les apostrophes, enlève les lignes dont tu n'as pas besoin) :
   ```sql
   select vault.create_secret('URL_DU_SALON_VALIDATIONS', 'discord_webhook');
   select vault.create_secret('URL_DU_SALON_STAFF', 'discord_webhook_staff');
   select vault.create_secret('URL_DU_SALON_REPONSES', 'discord_webhook_joueurs');
   select vault.create_secret('https://ninja181522-droid.github.io/suivis-rp/', 'site_url');
   ```
3. Clique sur **Run**.

**Facultatif, mentionner le rôle staff** dans le salon staff : sur Discord, **Paramètres utilisateur**, **Avancés**, active le **Mode développeur**. Puis **Paramètres du serveur**, **Rôles**, clic droit sur ton rôle staff, **Copier l'identifiant**, et lance :
```sql
select vault.create_secret('IDENTIFIANT_DU_ROLE', 'discord_role_staff');
```

Les webhooks sont rangés dans le coffre chiffré de Supabase. Le site ne les voit jamais.

Pour **changer** un webhook plus tard (remplace le nom si besoin) :
```sql
select vault.update_secret((select id from vault.secrets where name = 'discord_webhook'), 'NOUVELLE_URL');
```

Pour ne pas inonder Discord, le joueur est mentionné **au plus une fois toutes les 10 minutes** pour les réponses du staff sur un même suivi.

## Étape 8 : devenir fondateur

Le **fondateur** est au-dessus de tout le monde : c'est le seul qui peut nommer ou retirer des admins, et personne ne peut lui retirer son grade.

1. Ouvre le site et clique sur **Se connecter avec Discord**.
2. Dans Supabase, **SQL Editor**, lance d'abord ceci pour voir qui est inscrit :
   ```sql
   select id, pseudo, cree_le from public.profils order by cree_le;
   ```
3. Repère **ta** ligne, puis lance ceci en mettant ton pseudo exactement comme affiché :
   ```sql
   update public.profils set est_fondateur = true where pseudo = 'TON_PSEUDO';
   ```
4. Recharge le site : les onglets **Relecture**, **Accès**, **Mon travail**, **Tous les dossiers**, **Équipe**, **Membres** et **Réglages** apparaissent.

## Étape 9 : la whitelist, les admins et le staff

**Personne n'entre sans être accepté.** Quand quelqu'un se connecte pour la première fois, il voit « Accès en attente » et ne peut rien faire. Le staff est prévenu dans le salon staff, puis l'accepte ou le refuse dans la page **Accès**. Les membres du staff ont accès d'office.

Pour les grades, chaque personne doit se connecter **une fois** au site. Ensuite, page **Membres** :
- **Nommer admin** : seulement toi (le fondateur).
- **Donner le staff** : toi et les admins.

| Grade | Ce qu'il peut faire |
|---|---|
| **Fondateur** | Tout, plus nommer et retirer les admins. |
| **Admin** | Relire et valider directement, confirmer ou changer les décisions du staff, voir l'**Équipe**, laisser des notes privées, donner le staff, gérer les **Réglages**. |
| **Staff** | Accepter ou refuser les comptes (page **Accès**). Relire, demander des corrections, refuser, valider. **Ses validations restent « À confirmer » tant qu'un admin ne les a pas confirmées.** Il voit son propre travail dans **Mon travail**. |
| **Joueur** | Ses dossiers et ses suivis. |

## Étape 10 : régler les catégories et les clans

Page **Réglages** (toi et les admins) :
- **Catégories de suivi** : 8 au départ (Entraînement, Mission, Montée de grade, Scène RP, Création d'attaque, Scientifique, Création d'outil, Trame). Tu peux en créer, les renommer, changer leur icône, leur champ en plus du récit, leur ordre, ou les masquer. Chaque catégorie a une **consigne** (affichée au joueur), une **longueur minimum de récit** et un **nombre de captures minimum** : la base refuse un suivi qui ne les respecte pas.
- **Page d'accueil** : le grand titre, la phrase et les 3 cartes que voient les visiteurs avant de se connecter (avec leurs icônes).
- **Image de fond** : envoie une image (de préférence en paysage), elle est allégée et remplace la photo floue de l'accueil. « Remettre l'image d'origine » revient à `fond.jpg`.
- **Grades** : du plus bas au plus haut (flèches pour l'ordre). Coche **Réservé au staff** pour un grade qu'un joueur ne peut pas choisir en créant son dossier (Kage au départ). **Renommer** met à jour tous les dossiers et l'historique, sans compter de promotion. Un grade encore utilisé ne peut pas être retiré.
- **Villages** : ajouter, renommer (dossiers et clans suivent), changer l'icône. Un village encore utilisé ne peut pas être retiré.
- **Réponses rapides** : les textes tout faits que le staff insère dans ses notes (« Récit trop court », etc.).
- **Journal** : qui a accepté qui, donné quel grade, créé, renommé, masqué ou supprimé quoi.
- **Clans** : la liste proposée aux joueurs quand ils créent un dossier. Ajoute ou masque des clans, et indique leur village si besoin.

Une catégorie ou un clan masqué n'est plus proposé, mais les anciens suivis et dossiers restent intacts.

**Si tu avais déjà installé une ancienne version** : recolle simplement le nouveau `schema.sql` dans le SQL Editor et clique sur **Run**. Il ajoute ce qui manque sans rien effacer.

## Étape 11 : réveil automatique et sauvegardes (GitHub)

Une tâche GitHub garde Supabase éveillé **tous les jours** et fait **tous les lundis** une sauvegarde chiffrée de la base **et des captures d'écran**.

1. Dans ton dépôt `suivis-rp`, clique sur **Add file**, puis **Create new file**.
2. Comme nom, tape exactement `.github/workflows/entretien.yml` (les `/` créent les dossiers).
3. Ouvre `entretien.yml` avec le Bloc-notes, copie tout et colle-le. Clique sur **Commit changes**.
4. Va dans **Settings**, **Secrets and variables**, **Actions**, **New repository secret**, et crée :
   - `SUPABASE_URL` : la même adresse que dans `config.js` ;
   - `SUPABASE_KEY` : la même clé publishable que dans `config.js` ;
   - `SUPABASE_DB_URL` : dans Supabase, bouton **Connect** en haut, onglet **Connection String**, choisis **Session pooler**, copie la chaîne et remplace `[YOUR-PASSWORD]` par le mot de passe de la base (étape 1) ;
   - `SAUVEGARDE_MOT_DE_PASSE` : un mot de passe que tu inventes, **garde-le**, il sert à ouvrir les sauvegardes ;
   - `SUPABASE_SERVICE_KEY` (pour les captures) : dans Supabase, **Project Settings**, **API Keys**, la clé **secrète** (elle commence par `sb_secret_` ; l'ancienne clé `service_role` marche aussi). **Attention : cette clé donne tous les droits sur ta base.** Colle-la seulement ici, jamais dans `config.js`, sur Discord ou dans un fichier.
5. Onglet **Actions**, **Entretien du site des suivis**, **Run workflow** pour tester. Les deux étapes doivent devenir vertes.

Les sauvegardes se téléchargent dans **Actions**, sur chaque exécution du lundi :
- `sauvegarde-suivis` : la base (comptes, dossiers, suivis, messages, réglages), gardée **90 jours** ;
- `captures-suivis` : toutes les captures et portraits, gardés **35 jours** (5 sauvegardes, pour ne pas remplir ton espace GitHub).

Elles sont chiffrées : même si le dépôt est public, personne ne peut les lire sans ton mot de passe. Pour les ouvrir (avec Gpg4win sur Windows) :
- la base : `gpg -d sauvegarde-AAAA-MM-JJ.sql.gz.gpg > sauvegarde.sql.gz`, puis décompresse le fichier ;
- les captures : `gpg -d captures-AAAA-MM-JJ.tar.gpg > captures.tar`, puis ouvre `captures.tar` avec 7-Zip.

Sans le secret `SUPABASE_SERVICE_KEY`, seule la base est sauvegardée (un avertissement s'affiche dans **Actions**).

## Étape 12 : tester avant d'ouvrir aux joueurs

Fais ce parcours avec **deux personnes de confiance** (un joueur, un staff) avant d'annoncer le site. Coche chaque ligne.

**Connexion et accès**
- [ ] Le joueur se connecte avec Discord et voit « Accès en attente ».
- [ ] Le salon staff reçoit « Nouveau compte ».
- [ ] Le staff l'accepte dans **Accès**, le joueur clique « Vérifier à nouveau » et entre.

**Dossier et suivi**
- [ ] Le joueur crée un dossier avec un portrait.
- [ ] Il dépose un suivi avec 2 captures (une collée avec Ctrl+V). Le salon staff reçoit « Nouveau suivi ».
- [ ] Un suivi trop court est refusé avec un message clair.

**Relecture**
- [ ] Le staff clique « Je m'en occupe », demande une correction avec une réponse rapide. Le joueur est mentionné sur Discord.
- [ ] Le joueur corrige et renvoie. Le staff valide : le suivi passe « À confirmer », le salon staff est prévenu.
- [ ] Toi (ou un admin) tu confirmes. Le salon des validations reçoit le message, avec le joueur mentionné.
- [ ] Pour une montée de grade : le grade du dossier change tout seul.

**Sécurité** (avec le compte du joueur)
- [ ] Il ne voit pas les dossiers des autres ni les pages du staff (essaie d'ouvrir `#/staff` à la main).
- [ ] Il ne peut pas modifier un suivi validé.

**Téléphone et Discord**
- [ ] Le site s'utilise bien sur téléphone, et s'ajoute à l'écran d'accueil.
- [ ] Le lien collé sur Discord affiche l'aperçu avec le logo.

**Confidentialité** (avec un compte de test, pas un vrai joueur)
- [ ] Page **Confidentialité**, **Supprimer mon compte** : le compte, ses dossiers et ses captures disparaissent (vérifie dans Supabase, **Table Editor** et **Storage**).

Si une ligne ne marche pas, note ce que tu as fait et le message affiché, et envoie-le-moi.

---

## Comment ça marche au quotidien

**Joueur**
1. **Mes dossiers**, puis **Nouveau dossier** : prénom RP, clan, village, grade.
2. Dans le dossier, **Déposer un suivi** : la consigne de la catégorie s'affiche. Récit (avec **gras**, *italique*, > pensée, - dialogue), captures (allégées automatiquement, on peut aussi les coller avec Ctrl+V), liens vidéo et joueurs présents (choisis dans la liste des personnages). Le texte est gardé en **brouillon** si on quitte la page.
3. Il suit le statut : **En attente**, **À corriger**, **Validé** ou **Refusé**. Il répond au staff dans la discussion du suivi. Une pastille « Nouveau » s'affiche quand le staff a répondu.
4. Si c'est « À corriger » : **Corriger et renvoyer**, et le suivi repart en relecture.

**Staff**
1. **Accès** : accepter ou refuser les nouveaux comptes (seulement les joueurs whitelistés).
2. **Relecture** : les suivis en attente, les plus anciens en haut. On peut chercher et filtrer par type, par village et par « qui s'en occupe ».
3. Ouvrir un suivi et cliquer **Je m'en occupe** : les autres voient que tu es dessus. À droite, un **résumé du dossier** (suivis déjà validés, parcours des grades) aide à décider.
4. Discuter avec le joueur, puis **Valider**, **À corriger** ou **Refuser**. Une note est obligatoire pour « À corriger » et « Refuser » ; le menu **Réponse rapide** la remplit en un clic.
5. **Mon travail** : chaque staff voit ses décisions, ses chiffres et les notes que les admins lui ont laissées.
6. Dans **Modifier le dossier**, le staff peut changer le grade et l'**état** du personnage (actif, mort en RP, retiré). Un personnage qui n'est plus actif ne reçoit plus de suivis.
7. **Supprimer un dossier** (perso wipe) : **admins seulement**, bouton « Supprimer le dossier » dans le dossier, en écrivant SUPPRIMER pour confirmer. Le dossier, ses suivis, messages, captures et portrait sont effacés pour de bon. Pour un perso mort ou retiré en RP, change plutôt son état : son historique reste visible.
8. **Scène partagée** : quand plusieurs joueurs ont joué la même scène, un seul dépose le suivi. Dans le suivi, panneau **Scène partagée**, le staff clique **Rattacher un joueur présent** (les noms cités par l'auteur sont proposés en premier). Le suivi apparaît alors dans le dossier de chaque joueur rattaché, compte pour lui, et il est prévenu sur Discord. Les joueurs rattachés voient le suivi et ses captures, mais pas la discussion. Le **×** détache un joueur.
9. **Avertissements** : bouton **Avertir** (ou le compteur « 2 avertissements ») dans **Accès**, **Membres**, le dossier d'un joueur et le panneau « Dossier de… » d'un suivi. Motif + gravité (léger ou grave). Visibles du staff seulement, le joueur n'est pas prévenu. Celui qui l'a mis ou un admin peut le retirer.
10. **Qui a cette technique ?** Dans **Tous les dossiers**, la première barre de recherche trouve les techniques, outils et recherches **validés** (ex. « Raiton ») et montre à quels personnages ils appartiennent.

**Admins (et toi)**
1. **Relecture**, onglet **À confirmer** : les validations du staff à confirmer. **Confirmer** rend la validation définitive (message Discord, grade mis à jour). Tu peux aussi demander une correction, refuser ou renvoyer en relecture.
2. **Équipe** : chaque membre du staff avec ses chiffres (validations, corrections, refus, décisions changées, temps de réponse moyen). Une fiche par staff avec tout son historique.
3. Sur un suivi, la partie **Côté staff** montre qui a fait quoi et permet de laisser une **note privée** au staff concerné. Le joueur ne la voit jamais.
4. Une décision finale (validée ou refusée) ne peut être changée que par un admin, avec **Changer la décision**. Le changement est noté dans l'historique du staff.

**Ce qu'un joueur ne peut pas faire** (bloqué dans la base, pas seulement caché sur le site) : entrer sans être accepté, voir les dossiers des autres, changer son grade, son village ou l'état de son perso, se valider lui-même, modifier un suivi déjà validé, se donner le rôle staff, déposer plus de **10 suivis par jour**, envoyer plus de **20 messages en 10 minutes**, avoir plus de **10 dossiers**, se créer un perso **Kage**, ou passer devant les autres dans la file de relecture. Un compte refusé ne peut plus rien modifier.

**Grade à la création** : le joueur choisit le grade actuel de son perso (tous sauf Kage). Le salon staff reçoit « Nouveau dossier » avec ce grade : vérifiez-le et corrigez-le dans **Modifier le dossier** si besoin.

**Ce que le perso a obtenu** : en haut de chaque dossier, un encart liste les techniques, créations et recherches validées, avec le nombre de suivis validés par catégorie (scènes partagées comprises).

**Règlement des suivis** : une page publique (lien en bas de chaque page et dans le formulaire de suivi). Toi et les admins la modifiez avec le bouton **Modifier** : `##` pour un titre, `-` pour une liste, `[exemple]` … `[/exemple]` autour d'un exemple de suivi. Les consignes de chaque catégorie s'affichent en dessous toutes seules.

**Confidentialité** : une page publique qui explique ce que le site garde. Chaque joueur peut y **supprimer son compte** : ses dossiers, suivis, captures et messages sont effacés tout de suite (le fondateur ne peut pas). Une ligne anonyme est ajoutée au journal. Cette page n'est pas un avis juridique : si ton serveur grandit, fais-la relire.

**Sur téléphone** : dans le navigateur, menu **Ajouter à l'écran d'accueil**. Le site s'ouvre alors comme une appli, avec son icône.

---

## Points à savoir

- **Pause automatique** : avec l'offre gratuite, Supabase met le projet en pause s'il n'a presque pas d'activité pendant une semaine. La tâche de l'étape 11 l'évite. S'il se met quand même en pause, les données sont gardées et on le relance avec **Resume project**.
- **Place pour les captures** : 1 Go gratuit. Les captures sont allégées avant l'envoi (souvent 3 à 5 fois plus légères), ce qui fait plusieurs milliers de captures.
- **Sauvegardes** : automatiques chaque lundi avec l'étape 11 (base et captures). Sans elle, il n'y en a aucune avec l'offre gratuite.
- **Aperçu Discord** : quand on colle le lien du site sur Discord, un aperçu avec l'image de fond s'affiche. Si ton adresse n'est pas `ninja181522-droid.github.io/suivis-rp`, remplace-la dans `index.html` (lignes `og:url` et `og:image`, tout en haut). L'image est `apercu.jpg`.
- **Un suivi « retiré »** par le joueur (possible seulement tant qu'il est en attente) est supprimé pour de bon.
- **Rouvrir** un suivi validé (bouton « Remettre en attente ») ne remet pas l'ancien grade tout seul : il faut le corriger à la main dans **Modifier le dossier**.
