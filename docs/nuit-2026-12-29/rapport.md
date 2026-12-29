# Rapport hebdomadaire : prêt à fusionner

**À faire avant le lundi 4 janvier, 6 h UTC** : fusionner ce dépôt, puis réactiver le lancement automatique.

## Fait
- **Chiffres corrigés.** Failles critiques : 261 sur la semaine d'exemple ; l'ancien code en voyait 22 sur 252 une semaine proche.
- **Panne corrigée en plus** : la source des failles (NVD) pouvait tomber entièrement à cause d'une colonne vide.
- **Maquette A** : 6 pages au lieu de 16, échéances d'abord, vraie carte des victimes par pays.
- **Version web** : même contenu que le PDF, avec un lien « Lire en ligne » sur le site.
- **Plus rapide** : 12 s au lieu de 17 s sur le Pi (données déjà en cache) ; PDF de 136 Ko au lieu de 545.
- **Exemple complet** (22 au 29 décembre) : [PDF](exemple-rapport.pdf), [page web](exemple-rapport.html).

## Chiffres comparés aux sources
Identiques : failles, échéances, fuites (4, soit 5 041 121 comptes), hameçonnage, serveurs de virus.
Rançongiciels : 423 victimes, identique à la même date de relevé ; 3 de plus une heure après, sans doute des ajouts.

## Non vérifié
- **4 sources absentes de l'exemple**, faute de clés ici : URLhaus, ThreatFox, GreyNoise, BreachDirectory. URLhaus a une nouvelle adresse, jamais testée avec une vraie clé.
- La version web n'a pas été essayée sur le vrai site, seulement par des tests.
- Le temps sans cache n'a pas été remesuré (23 s avant).
- Tests : rapport et site verts. API : 191 réussis, 22 en échec, les mêmes sans mes changements (au moins un vient de Redis, absent ici).

## À faire par toi
1. Lire le PDF d'exemple.
2. GitHub, dépôt du rapport : **Pull requests**, **New pull request**, branche `nuit/2026-12-28`, **Create pull request**, puis **Merge pull request**.
3. Onglet **Actions**, **Cron ETL** à gauche, puis **Enable workflow**.
4. **Run workflow**, sans cocher `notify_subscribers`. Attention : le rapport est publié sur le site, sans e-mail.
5. Relire ce rapport, surtout la dernière page : elle nomme les sources manquantes.
6. Pour « Lire en ligne » : fusionner la même branche dans GitLab, l'API d'abord (mise en ligne automatique), puis le site (cliquer sur les étapes manuelles du pipeline).
   Ces deux branches contiennent aussi le travail sur Pulse : lire son compte rendu avant.

## À valider
- **E-mail aux abonnés** : le lancement du lundi n'en envoie pas, comme avant. Conseil : garder ainsi, relire deux rapports, puis décider.
- **Usage commercial** : deux sources gratuites (ip-api, Shodan) l'interdisent. Conseil : ne rien changer tant que le rapport reste une vitrine.
