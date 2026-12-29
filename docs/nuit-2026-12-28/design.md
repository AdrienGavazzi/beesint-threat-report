# Rapport hebdomadaire : nouvelle mise en page et vraie carte

## Décision

### En bref
Je recommande la **maquette A, « Échéances »** : elle dit d'abord quoi corriger, et avant quand.
Le rapport passe de **16 à 6 pages**. Aujourd'hui, l'information la plus urgente n'arrive qu'en page 6.
La carte devient une **vraie carte du monde**, sans bibliothèque ni service en plus.
À faire **après** les corrections 1 à 3 de l'[audit](generation.md) : une belle page avec des chiffres faux serait pire.

**À regarder :** [le PDF de la maquette A](maquettes/maquette-a.pdf), puis [sa version téléphone](maquettes/a-mobile.png).

### Pourquoi A

| | Rapport actuel | Maquette A | Maquette B (« Atlas ») |
|---|---|---|---|
| Première chose lue | une couverture presque vide | 9 failles et leurs dates limites | la carte des rançongiciels |
| Pages du PDF | 16 | 6 | non généré |
| Poids du PDF | 545 Ko | 137 Ko | non généré |

B est écartée : son intérêt est de cliquer sur un pays, ce qu'un PDF ne permet pas.

### À faire par toi
1. Ouvrir le PDF de la maquette A.
2. Répondre aux 3 points ci-dessous.
3. Faire implémenter les étapes 1 à 4 plus bas, après les corrections de l'audit.

### Points à valider

| Question | Mon conseil |
|---|---|
| Passer du thème sombre à une couverture jaune et des pages blanches ? | **Oui.** Plus lisible imprimé, et le jaune vient du logo. Le rapport ne ressemblera plus au site, qui reste sombre. |
| La carte montre les victimes de rançongiciels par pays, et non plus les serveurs pirates ? | **Oui.** 384 victimes dans 58 pays, contre 5 serveurs. Les serveurs passent dans un petit tableau. |
| Publier aussi le rapport en page web, à côté du PDF ? | **Oui.** Un PDF A4 est illisible sur téléphone. Un fichier de plus au même endroit, aucun nouveau service. |

---

## À faire, dans l'ordre

| # | Quoi | Effort |
|---|---|---|
| 1 | Remplacer la carte | petit |
| 2 | Refaire la structure et le style | moyen |
| 3 | Écrire les règles des titres et des textes | moyen |
| 4 | Publier la page web | petit |

### 1. La carte
- **Données** : Natural Earth 1:50 millions, domaine public, 241 pays et territoires. Un fichier de 174 Ko à ajouter au dépôt, lu sans réseau.
- **Projection** : Equal Earth, qui respecte les surfaces. L'actuelle écrase et déforme les pays.
- **Couleurs** : une seule teinte, du clair au foncé, en 5 paliers (1, 2–4, 5–9, 10–49, 50 ou plus), avec légende.
- **Prototype prêt** : [`carte.py`](maquettes/outils/carte.py), environ 200 lignes, sans dépendance. Il remplace `_build_world_map_svg`, `world_map_path.py` et `world_borders_path.py`.
- **La donnée existe déjà** : `extract/ransomware_live.py` garde le pays de chaque victime, mais rien ne l'affiche.
- **Reste à faire** : j'ai placé à la main les noms écrits sur la carte. Il faut une petite table de positions pour les pays les plus fréquents.

### 2. La structure
Ordre : échéances, failles à corriger, nouvelles failles graves, rançongiciels, fuites, phishing et serveurs, sources.

- Supprimer le sommaire, les cartes de chiffres isolés, la page « Mean Time to KEV » et les graphiques presque vides.
- Limiter les groupes de rançongiciels à 10 (68 lignes sur 3 pages aujourd'hui).
- Laisser les pages se remplir seules : une semaine a compté 37 failles exploitées, pas 9.
- Une seule police, Overpass (libre, licence OFL), à ajouter avec son fichier de licence.

### 3. Les textes automatiques
**Limite importante de la maquette** : les chiffres sont réels, mais j'ai rédigé les phrases à la main. Règle proposée, sans IA :

| Texte | Règle |
|---|---|
| Titre de couverture | phrase à trous : nombre d'échéances passées, puis à venir ; une variante quand il n'y en a aucune |
| « What an attacker can do » | première phrase de la description officielle CISA, moins simple que dans la maquette |
| « Patch … first » | la faille au plus fort risque d'attaque (EPSS), seulement si elle dépasse 50 % |
| « Routers and cameras » | classement fait à la main cette semaine ; en automatique, compter par marque |

### 4. La page web
Le même modèle sert au PDF et au web : styles séparés pour l'écran et l'impression. Déposer le fichier HTML à côté du PDF et ajouter le lien sur le site (dépôt frontend, **non vérifié**).

## Plus tard
- Rendre le PDF accessible aux lecteurs d'écran : il n'a pas de balises de structure. La page web couvre ce besoin en attendant.
- Reprendre la même carte sur le site, qui utilise aujourd'hui une autre carte.

## Laisser tel quel
- Le générateur de PDF actuel (WeasyPrint) : il suffit.
- Le rapport en anglais.
- L'absence de noms de victimes et de liens vers les sites des pirates.

---

## Annexe (lecture facultative)

### Ce qui ne va pas aujourd'hui (vérifié sur le PDF et le code)

| Sujet | Constat |
|---|---|
| Hiérarchie | Failles exploitées en page 6, sans date limite ni action |
| Place perdue | Pages 1, 3, 6, 10 et 16 à moitié vides ou plus |
| Lisibilité | 18 réglages de taille sur 34 sous 9,5 px ; les plus petits à 7,5 px (5,6 points) |
| Téléphone | Page A4 réduite de moitié : le texte de 8 px tombe à environ 4 px |
| Carte | Brésil tronqué, Inde en triangle, terres manquantes, points superposés, aucune légende des couleurs |
| Graphiques | Étiquettes répétées, échelle différente à chaque ligne, couleurs sans signification |
| Texte faux | Serveurs « currently online » alors que 4 sur 5 sont éteints |
| Contraste | Gris sur fond clair du thème : 4,24 pour un minimum de 4,5 ; bordures à 1,20–1,45 |

### Contrastes mesurés
Minimum conseillé : 4,5 pour le texte.

| | Maquette A | Maquette B |
|---|---|---|
| Texte principal | 21 | 12,6 |
| Texte le plus faible | 5,35 | 5,1 |
| Palier le plus clair de la carte, face au fond | **2,08** | **2,45** |

Le palier clair est sous le repère de 3 pour les graphiques. C'est compensé : la liste des 58 pays donne tous les chiffres, et l'infobulle aussi sur écran. L'échelle de couleurs a passé un contrôle automatique de daltonisme.

### Choix de frontières
- Crimée avec l'Ukraine, indiqué dans le rapport.
- Somaliland avec la Somalie, Chypre du Nord avec Chypre.
- Sahara occidental : tracé de Natural Earth, qui le rattache en partie au Maroc.
- Petits territoires (Singapour, Réunion…) en cercles. Antarctique retiré.

### Vérifications
- **Fait** : captures relues sur ordinateur (1280 px) et téléphone (390 px) pour A et B ; PDF de A généré avec le WeasyPrint du projet ; infobulle de A et choix d'un pays dans B testés.
- **Temps de calcul du PDF** : 9 à 13 s sur le Raspberry Pi, contre environ 16 s aujourd'hui.
- **Non vérifié** : vrais téléphones, Safari et Firefox, lecteur d'écran, semaine très chargée ou presque vide.
- **Données** : semaine du 21 au 28 décembre 2026. Quatre sources manquaient, et la maquette le dit.

### Pièges pour l'implémentation (WeasyPrint 62.3)
- Les styles d'un dessin SVG doivent être **dans** le SVG.
- Les règles `@media (min-width…)` sont ignorées : répéter la mise en page large dans `@media print`.
- Un fond sur `body` cache celui de la page.
- Des colonnes en `%` s'écrasent dans une ligne `flex` : utiliser `display: table`.

### Fichiers
- Maquette A : [page web](maquettes/maquette-a-echeances.html), [PDF](maquettes/maquette-a.pdf), captures [ordinateur](maquettes/a-ordinateur.png) et [téléphone](maquettes/a-mobile.png).
- Maquette B : [page web](maquettes/maquette-b-atlas.html), captures [ordinateur](maquettes/b-ordinateur.png) et [téléphone](maquettes/b-mobile.png).
- GitHub affiche le code des pages web, pas leur rendu : les télécharger, ou regarder le PDF et les captures.
