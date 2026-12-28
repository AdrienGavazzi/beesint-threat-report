# Génération du rapport hebdomadaire : audit

## Décision

### En bref
Le pipeline est rapide et ne coûte rien, mais **plusieurs chiffres publiés sont faux**.
Le pire : du 21 au 28 décembre, le code compte 22 failles critiques au lieu de 252.
Le lancement automatique est désactivé : dernier passage le 21 décembre.
Conseil : **corriger les points 1 à 3, puis réactiver avant le lundi 4 janvier 2027**.

### Les corrections, dans l'ordre

| # | Correction | Preuve en une ligne | Effort |
|---|---|---|---|
| 1 | Compter toutes les failles critiques | 22 au lieu de 252 sur la même semaine | moyen |
| 2 | Réparer la source des liens malveillants et signaler les pannes | « 0 lien » affiché, source en erreur 410 | moyen |
| 3 | Protéger l'historique et rattraper les semaines manquées | 53 ajouts KEV sur 214 jamais publiés | petit |
| 4 | Corriger les autres chiffres trompeurs | serveurs « en ligne » éteints, mauvais total | moyen |
| 5 | Rendre les liens de phishing non cliquables, citer toutes les sources | 10 liens de phishing cliquables dans le PDF | petit |

*KEV = liste officielle américaine des failles déjà exploitées.*

### À faire par toi
1. Répondre aux 3 points ci-dessous.
2. Faire implémenter les corrections 1 à 3.
3. Sur GitHub, ouvrir le dépôt, puis l'onglet **Actions**.
4. Dans la liste à gauche, cliquer sur **Cron ETL**.
5. Cliquer sur **Enable workflow** (réactiver).
6. Cliquer sur **Run workflow**, sans cocher `notify_subscribers` (pas d'e-mail aux abonnés), puis relire le PDF.

Ne réactive pas avant les corrections : le rapport republierait les mêmes erreurs.

### Points à valider

| Question | Mon conseil |
|---|---|
| Compter aussi les failles notées par l'éditeur du logiciel, et pas seulement par l'organisme américain NVD ? | **Oui**, en affichant qui a noté. Masquer la tendance la première semaine. |
| Rendre les liens de phishing non cliquables dans le PDF et le fichier de données public ? | **Oui**, écrits sous la forme `hxxp://site[.]com`. |
| Le rapport sert-il (ou servira-t-il) un usage commercial ? | S'il reste une vitrine non commerciale, ne rien changer. Sinon, remplacer ip-api et Shodan InternetDB, gratuits pour le non-commercial seulement. |

---

## À faire (détail)

Mentions : **vérifié** = reproduit ou lu dans le code et les données. **Probable** = déduit. **Non vérifié** = à contrôler.

### 1. Failles critiques sous-comptées (priorité haute, vérifié)

- **Constat.** La requête demande `cvssV3Severity=CRITICAL` (`extract/nvd.py:115`). Ce filtre ne retient que les notes données par le NVD (la base officielle américaine).
- **Depuis avril 2026**, le NVD [ne note plus systématiquement](https://www.nist.gov/news-events/news/2026/04/nist-updates-nvd-operations-address-record-cve-growth) les failles déjà notées par leur éditeur.
- **Mesure** (semaine du 21 au 28 décembre) : 22 critiques comptées par le code actuel, 252 avec la correction. Sévérité « haute » : 47 au lieu de 1 061.
- **Correction.**
  - Télécharger toutes les failles de la semaine, sans filtre.
  - Prendre la note NVD, sinon celle de l'éditeur ; CVSS (note de gravité sur 10) 3.1, sinon 3.0, sinon 4.0.
  - Écarter les failles annulées.
  - Classer le top 10 par : présence dans KEV, puis EPSS (probabilité d'exploitation), puis note. Aujourd'hui seule la note compte.
- **Coût mesuré** : 12,9 Mo à télécharger, puis 0,5 s et 55 Mo de mémoire pour trier. Toujours gratuit.
- **Effort** : moyen.

### 2. Liens malveillants à zéro et pannes invisibles (priorité haute, vérifié)

- **Constat.** L'ancienne adresse de la source URLhaus répond « 410 disparu » (`config.py:26`). Elle a échoué aux 7 passages réussis depuis le 26 octobre.
- **Effet.** Le rapport affiche « 0 malicious URLs », puis « Top 10 of 219 ». Le compteur ne regarde qu'URLhaus (`transform/kpis.py:84`).
- **Personne n'est prévenu** : le passage reste vert.
- **Correction.**
  - Passer aux [exports avec clé](https://urlhaus.abuse.ch/api/) (nouveau format CSV). La clé abuse.ch déjà utilisée pour ThreatFox devrait convenir (**probable**).
  - Afficher « N/D » au lieu de 0 quand une source est en panne.
  - Déclencher une alerte (Sentry, healthcheck) dès qu'une source échoue.
  - Compter aussi les liens OpenPhish, sans dire « détectés cette semaine » : le flux est une photo du moment (`transform/openphish_merge.py:56-61`).
- Même règle pour la seconde source de fuites de données : un refus ponctuel est affiché comme 0.
- **Effort** : moyen.

### 3. Historique fragile et semaines perdues (priorité haute, vérifié)

**Écrasement de l'historique**
- Une simple erreur de lecture est traitée comme « fichier absent » (`orchestrate.py:139-156`), puis l'index est réécrit (`:1263-1277`).
- Testé en simulation : 40 entrées deviennent 1.
- **Correction** : ne traiter comme vide qu'un fichier réellement absent, sinon arrêter.

**Semaines perdues**
- Chaque passage couvre seulement les 7 jours précédant son heure de lancement (`orchestrate.py:735-736`).
- Du 20 juillet au 21 décembre, 53 des 214 ajouts KEV (25 %) n'apparaissent dans aucun rapport réussi : 52 à cause de passages ratés, 1 à cause d'un lancement décalé.
- **Correction** : partir de la fin du dernier rapport réussi et comparer des jours, pas des heures. Le premier rapport après réactivation couvrira alors la semaine manquée.

**Effort** : petit.

### 4. Autres chiffres trompeurs (priorité moyenne, vérifié)

- **Serveurs de commande « en ligne »** (C2 : ils pilotent les logiciels malveillants).
  - La liste n'est pas filtrée (`transform/ranking.py:14-18`). Mon essai, sans ThreatFox, montrait des serveurs vus en février et mars.
  - Correction : ne lister que les actifs.
- **« 68 of 371 victims (16.1%) ».** 371 ne compte que les 10 premiers secteurs, le pourcentage porte sur 423 (`load/pdf_context.py:910-916`). Correction : écrire 423.
- **« 0 critical CVEs have EPSS > 50% ».** Seul le top 10 est examiné (`orchestrate.py:943`). Correction : examiner toutes les critiques.
- **« vs last week ».** Compare au passage précédent, même relancé le même jour (`load/pdf_context.py:1393-1396`). Correction : comparer au rapport d'il y a 7 jours.
- **Groupe de rançongiciel « 0 victime au total »**, alors qu'il en a 38 cette semaine (`extract/ransomware_live.py:62`, cause **non vérifiée**). Correction : afficher « — ».
- **Éditeur « N/A » sur tout le top 10.** La donnée manque presque toujours (présente pour 1 faille sur 221). Correction : masquer la colonne et la section si elles sont vides.
- **« CWE-121 - CWE-121 ».** Seuls 32 types de failles ont un nom (`load/cwe_names.py`). Correction : compléter la liste.
- **Graphique des notes** : des tranches portent le même libellé (`load/pdf_context.py:544-570`). Correction : une barre par note.
- **Rançongiciels sur 3 pages** : 68 groupes listés. Correction : garder les 10 premiers.

**Effort** : moyen (petites corrections indépendantes).

### 5. Liens dangereux et mention des sources (priorité moyenne, vérifié)

- **Liens.** Le PDF de mon essai contient 10 liens « Open » vers des pages signalées comme phishing (`templates/partials/_malicious_urls.html.j2:53`). Un lecteur peut cliquer. Les 10 venaient du même domaine : limiter aussi à 2 liens par domaine.
- **Sources.** La page des sources oublie HIBP (fuites de données), EPSS, ransomware.live et BreachDirectory (`load/pdf_context.py:78`).
  - HIBP [exige un lien visible](https://haveibeenpwned.com/API/v3).
  - La mention « Public domain » de Shodan est fausse : [usage non commercial seulement](https://blog.shodan.io/introducing-the-internetdb-api/).
- **Effort** : petit.

---

## Le workflow « Cron ETL » désactivé

- **Cause (vérifié)** : GitHub [coupe les tâches programmées](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/disable-and-enable-workflows) d'un dépôt public après 60 jours sans activité. Dernier envoi de code : 19 octobre.
- **Réactiver** : voir « À faire par toi ».
- **Éviter que ça revienne** : ajouter à chaque passage `gh workflow enable cron-etl.yml`, avec le droit `actions: write`. Effet sur le délai de 60 jours **non vérifié**. Écarté : les commits vides, qui salissent l'historique.
- Envoyer ce document sur une branche ne réactive pas le workflow.

## Plus tard

- Mettre à jour `jinja2` (3.1.6), `python-dotenv` (1.2.2) et `pydantic-settings` (2.14.2). Failles connues, mais sur des fonctions non utilisées.
- Passer WeasyPrint (le moteur PDF) de 62.3 à 70. Failles exploitables seulement avec du HTML non fiable ; la mise en page risque de casser.
- Échapper les noms venus de l'extérieur dans les graphiques. Ils sont insérés tels quels, coupés à 20 caractères : risque faible.
- Retirer le téléchargement Spamhaus EDROP, [fusionné dans DROP](https://www.spamhaus.org/resource-hub/network-security/spamhaus-drop-and-edrop-to-become-a-single-list/).
- Réparer le lien du sommaire quand la section ThreatFox est absente.
- Retirer `scratch_toc.pdf` et actualiser `docs/data-anomaly-detection.md`.

## Laisser tel quel

- **Vitesse.** Environ 1 minute par passage sur GitHub. Lancer les sources en parallèle ferait gagner 4 s au mieux.
- **Coûts.** Aucun pour le calcul (dépôt public) ni pour les sources. Stockage : environ 0,6 Mo par rapport, soit 30 Mo par an.
- **Architecture.** Une source en panne n'arrête pas le rapport : à conserver.

## Tests

- 246 réussis, 2 ignorés (accès réseau) ; 87 % du code parcouru.
- Style et format : aucun défaut.
- **Limite** : les sources sont simulées avec le format attendu. Les tests ne peuvent donc pas voir un changement chez une source. L'alerte du point 2 couvre ce trou.
- À ajouter avec chaque correction : un test qui reproduit l'erreur.

## La carte actuelle

| Où | Comment elle est faite |
|---|---|
| **PDF** | Dessin vectoriel créé par `_build_world_map_svg` (`load/pdf_context.py:402`), affiché par `templates/partials/_c2_infra.html.j2` |
| Fonds du PDF | `load/world_map_path.py` (terres) et `load/world_borders_path.py` (frontières) : [Natural Earth](https://www.naturalearthdata.com/) simplifié, inclus dans le code, petites îles retirées |
| **Site web** | Composant `ThreatMap` du site (dépôt séparé) : carte interactive react-leaflet, fonds CARTO |

- La carte du PDF place un point par serveur C2 : couleur selon le rang, forme selon la famille de logiciel malveillant.
- Elle fonctionne sans réseau.
- Le script qui a simplifié les fonds n'est pas conservé.

---

## Annexe (lecture facultative)

**Temps et mémoire** (essai local sur une petite machine, sans publication ni e-mail)

| Étape | Sans cache | Avec cache |
|---|---|---|
| Récupération des sources | environ 7 s | 1,1 s |
| Transformation | non isolée | 0,1 s |
| Fabrication du PDF | 15,8 s | 15,9 s |
| **Total** | **23,4 s** | **17,1 s** |
| Mémoire maximale | 239 Mo | 241 Mo |

- Sources les plus lentes sans cache : ransomware.live 2,8 s, HIBP 1,6 s, NVD 1,3 s.
- PDF : 545 Ko, 16 pages. Données JSON : 38 Ko.
- La durée imprimée dans le PDF exclut la fabrication du PDF (1,2 s affiché pour 17 s réels).
- Sur GitHub : lancement du pipeline 20 à 36 s, tâche complète 50 à 75 s.

**Passages passés**
- Septembre-octobre : passages coupés à 30 minutes (changement de format ThreatFox), déjà corrigé.
- Novembre : 3 passages jamais démarrés, pour une raison extérieure au code.

**Limites de cet audit**
- Essai local sans clés : ThreatFox, GreyNoise et BreachDirectory non appelés. Les PDF publiés n'ont pas été ouverts.
- Non vérifié : conditions d'usage d'OpenPhish, coût du stockage.

**Méthode** : code lu au commit `b9c5719`, essais du 28 et 29 décembre 2026 avec les sources publiques gratuites, journaux des passages GitHub, `pip-audit`.
