# Plan d'amélioration du rapport (version 2)

Écrit le 2026-12-30, **rien n'est implémenté**. Base : run `ac642d3b-059a-4cb6-8ea2-f9dbf560db16` (21 → 30 déc., PDF de 7 pages).

## Méthode : pour chaque bloc

1. Quelle **question** se pose le lecteur ?
2. Quel **regroupement** des données y répond ?
3. Seulement ensuite, quel **visuel**. Le titre du graphe donne la réponse.

Règles de dessin (skill `dataviz`, à relire avant de coder) :
- Barres horizontales triées plutôt que camembert.
- Une couleur ; l'accent jaune sur ce qui compte, le reste en gris.
- Valeurs écrites sur le graphe (le PDF n'a pas d'info-bulle).
- Au plus 6 catégories + « Other ». L'inconnu va en note, pas en barre.
- Jamais deux échelles sur un même graphe. Pas de courbe avec moins de 8 points, pas de graphe pour 2-3 valeurs.

KEV = liste CISA des failles déjà exploitées. EPSS = probabilité d'attaque. CWE = type de faiblesse.

## Étape 1 — Corriger le faux (avant tout visuel)

| Problème | Cause | Correction |
|---|---|---|
| « 394,217 links … reported in this period » est faux | L'export URLhaus = tout le stock en ligne (`extract/urlhaus.py`) | Compter par `date_added` ; stock cité à part. Vérifier le KPI `malicious_url_count` |
| « 4,887 still answer » non prouvé | `transform/threatfox.py` met `"status": "online"` en dur | « listed » ; « answering » seulement pour Feodo |
| Victimes sur 9 jours (542) vs graphe 7 jours (430) | Deux fenêtres | Une fenêtre, ou libellé explicite ; dire la variation |
| 3 lignes seulement dans « New flaws » sur 403 | `_new_flaws_section` part du top 10 rempli de KEV | Classement séparé des critiques hors KEV sur toutes les CVE |
| GLPI (70 % de risque) absente de la couverture | 9 max, triées par date | Toujours afficher les failles > 50 % |
| « None of the other 11 … above 70% » | Arrondi | Nommer la 2e faille et son chiffre |

## Étape 2 — Bloc par bloc

### Couverture — « Que dois-je faire, et la semaine est-elle pire ? »
- Frise des échéances (gardée), taille du point = risque d'attaque.
- 4 tuiles (chiffre + variation) : failles exploitées et victimes **avec mini-courbe 12 semaines** ; critiques et comptes exposés sans courbe (pas d'historique fiable).

### À corriger — « Par laquelle commencer ? »
- Regrouper en 3 paquets : **en retard / cette semaine / plus tard** ; dans chaque paquet, tri par risque.
- **Nuage de points échéance × risque d'attaque**, seuls les 3-4 extrêmes nommés.
- Sous le graphe : liste courte avec barre de risque et action sur 1 ligne.
- **Colonnes 12 semaines** des ajouts KEV, semaine courante en jaune. Mesuré au 30/12 : 11, 9, 8, 6, 11, 7, 19, 5, 9, 29, 19, **7**.

### Nouvelles failles — « Qu'est-ce que ça permet, et combien m'inquiéter ? »
- **Entonnoir** : publiées → critiques → critiques à risque > 5 % → dont déjà exploitées. Uniquement les CVE de la période (pas les vieilles entrées KEV). Chiffres à calculer.
- **Barres par effet** au lieu des codes CWE. Essai sur 494 faiblesses (une CVE peut en avoir plusieurs) :

| Effet (libellé du rapport en anglais) | Nombre |
|---|---|
| Run their own commands | 157 |
| Get in without a password | 70 |
| Break the memory | 56 |
| Do what they are not allowed to | 51 |
| Read or change files | 28 |
| Trick the server or visitor | 9 |
| Other (à réduire en complétant la table) | 123 |

  À coder : **un seul effet par CVE**. CWE-78 = commandes, 306 = sans mot de passe, etc.
- Tableau des 8 hors KEV, barre de risque, sans « Scored by ».

### Rançongiciels — « Qui frappe, où, quel métier, est-ce en hausse ? »
- **Grandes colonnes 12 semaines**, valeurs lisibles.
- **Petits graphes répétés** (un par groupe, top 6, même échelle, 8 semaines), rangés en **Nouveaux** (Wasp : 24 d'un coup), **En hausse** (thegentlemen : 30 → 86), **En baisse ou en dents de scie**. Règle à fixer : nouveau = 0 avant ; hausse = > 1,5 × la moyenne des 4 semaines d'avant.
- Secteurs : « Not Found » + « Other » regroupés en note ; top 6 barres.
- Pays : carte + phrase « about 1 in 2 victims with a known country is in the US » avec **10 bonshommes** (pictogrammes). Top 8 en barres ; liste complète web seulement. Pays inconnus en note.
- Concentration : une barre fine « 5 groups = 43 % of claims » (part des 5 premiers).

### Fuites — « Suis-je concerné, et qu'est-ce qui a fuité ? »
- Seulement 4 fuites : **pas de courbe** (1 à 4 par semaine, trop peu).
- **Grille à points** : une ligne par fuite, colonnes Email, Password, Phone, Address, Birth date ; point plein = fuité. Barre des comptes à droite (total 5,0 M).

### Phishing et liens — « Quel piège circule ? »
- Liens **de la période** seulement. Regrouper : type (phishing / logiciel malveillant), puis hébergeur (top 6), puis étiquette URLhaus.
- Une barre découpée (type) + barres des hébergeurs. Volumes par groupe **non mesurés** : à faire avant de dessiner.

### Serveurs pirates — « Où sont-ils, quel logiciel ? »
- 87 % « Unknown » : dire « only 13 % are identified » avec une barre fine, puis les familles connues regroupées par **usage** (botnet, contrôle à distance, vol d'infos), table à la main.
- Barres par hébergeur réseau (`c2_top_asn`, calculé sur 60 adresses : l'écrire). Retirer le tableau d'IP.

### Sources
- Bande compacte, pannes en évidence, liens d'attribution gardés.

## Étape 3 — Données à préparer

| Donnée | Où | Note |
|---|---|---|
| KEV 12 semaines | `extract/kev.py` renvoie déjà le catalogue entier | Compter avant `filter_new_entries` |
| Effets CWE | nouvelle petite table dans `load/` | Une par CVE |
| Entonnoir, hors KEV | `orchestrate.py`, toutes les CVE | Pas depuis le top 10 |
| Groupes 8 semaines et statut | `transform/ransomware.py` (`sparkline_weekly_counts` : 6 aujourd'hui) | |
| URL de la période | `orchestrate.py` | |

Ordre : étape 1 → données → graphes page par page → web mobile. JSON public : **ajouter** des champs seulement.

## Pages

**7 pages au maximum**, plutôt que serrer pour tenir en 6 : couverture, à corriger, nouvelles failles, rançongiciels (2), fuites + liens, serveurs + sources.

## Contraintes

- Comptages sur les données complètes ; jamais de nom de victime ni de lien de fuite.
- SVG hors ligne (`viewBox` seul, styles dans le SVG) ou barres HTML ; pièges WeasyPrint du `CLAUDE.md`.
- Fichiers : `load/pdf_context.py`, `templates/report.html.j2`, `styles/report.css`, `tests/test_load_pdf_renderer.py`.
- Fin : `pytest`, PDF relu page par page, web à largeur téléphone.

## Pas vérifié

- Aucune maquette dessinée ni testée dans WeasyPrint.
- Web et mobile non regardés.
- Les chiffres « essai » viennent des flux téléchargés le 30/12 ; ils diffèrent un peu du run (ransomware.live ajoute des victimes après coup).
- Pas de run planifié visible le 28/12 (cause inconnue).
