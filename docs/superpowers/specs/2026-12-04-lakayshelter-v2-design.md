# LakayShelter v2 — Document de conception

Date : 2026-12-04 · Statut : **décisions intégrées, relecture finale par Lakay**

Légende : *(décidé)* = choisi par Lakay · *(proposé)* = choix de Claude, à corriger si besoin.

---

## 1. Intention

LakayShelter est un coffre-fort **hors ligne** pour seeds et clés privées crypto, sous Windows, avec une interface graphique.

Les versions actuelles ont des failles graves :
- seeds **en clair** dans la v1.3 ;
- perte de toutes les seeds si le fichier est illisible un instant (v1.1, v1.2) ;
- mot de passe visible pendant la saisie (v0 à v1.2) ;
- blocage après plusieurs essais facile à contourner ;
- labels en clair ;
- pas de code source pour la v1.3.

La v2 est une réécriture complète dont le but est d'être **digne de confiance** :
1. pour Lakay et ses potes d'abord ;
2. puis pour le public, via GitHub.

### Pourquoi maintenant
- Le projet a commencé avec un autre assistant et le résultat n'est pas fiable.
- Il doit l'être avant d'être confié à d'autres personnes.

## 2. Objectifs

- **Confidentialité** : un fichier coffre volé ne révèle rien. Pas une seed, pas un label, pas même le nombre d'entrées.
- **Zéro perte** : aucun scénario (plantage, clé USB débranchée, fichier abîmé, mauvais mot de passe, changement de mot de passe interrompu) ne détruit des seeds en silence.
- **Zéro réseau** : l'application ne se connecte jamais à Internet.
- **Vérifiable** : code source publié pour chaque version, `.exe` accompagné de son empreinte SHA-256, comportement du moteur prouvé par des tests automatiques.
- **Simple** : utilisable par quelqu'un qui n'ouvre jamais de console.

## 3. Non-objectifs (pour cette version)

- Mac et Linux *(décidé : Windows uniquement pour l'instant)*.
- Synchronisation cloud, compte en ligne, mises à jour automatiques.
- Récupération d'un mot de passe oublié : c'est impossible par conception, et c'est dit clairement à l'utilisateur.
- Import des anciens coffres v0 à v1.3 *(décidé : aucune vraie seed à récupérer)*.
- Signer des transactions, dériver des adresses, se connecter à un wallet.
- Champ dédié pour la passphrase BIP39 (« 25e mot ») *(proposé : on peut la stocker comme entrée séparée de type « other »)*.
- Copie dans le presse-papiers *(proposé : écartée, car l'historique Windows Win+V et sa synchronisation peuvent conserver la seed)*.

## 4. Anti-objectifs (ce qui serait un échec, même si « ça marche »)

- Une seed, un label ou le mot de passe écrit en clair **quelque part** sur le disque : fichier coffre, fichier temporaire, log, `.bak`.
- Une action qui écrase un coffre qu'on n'a pas réussi à lire.
- Un message de sécurité mensonger, comme « bloqué 5 minutes » alors que relancer l'app suffit à contourner le blocage.
- Une dépendance ou un module qui ouvre une connexion réseau.

## 5. Contraintes

- Python **3.14** *(proposé : la 3.13 ne reçoit plus que des correctifs de sécurité depuis la 3.13.16 du 30/09/2026)*, PyQt6, bibliothèque `cryptography` (déjà utilisée). `bcrypt` n'est plus nécessaire.
- Livré en `.exe` Windows via PyInstaller, sous forme d'un seul fichier, pour pouvoir le poser sur une clé USB.
- Interface en **anglais** *(décidé)*.
- Le coffre est stocké **à l'emplacement choisi par l'utilisateur** : clé USB ou dossier du PC *(décidé)*.
- Lakay est débutant et sous Windows : chaque étape livrée vient avec les commandes `cmd` exactes, une explication, et la façon de tester.
- L'environnement de travail de Claude n'a pas d'accès réseau pour installer des paquets. `pytest` et `cryptography` y sont disponibles, PyQt6 non. Conséquence : le moteur est testé chez Claude, l'interface est testée par Lakay sur son PC.

## 6. Approches considérées

| | Approche | Verdict |
|---|---|---|
| **A** | Réécriture propre : moteur (chiffrement + stockage) séparé de l'interface, un seul fichier coffre entièrement chiffré, clé dérivée une seule fois avec Argon2id, tests automatiques | **Choisie** par Lakay. Seule approche qui corrige tous les défauts à la racine et permet de prouver le « zéro perte ». |
| B | Réparer la v1.3 en reconstruisant son code depuis le `.exe` | Écartée : les décompilateurs fonctionnent mal pour Python 3.13. Ce serait une réécriture déguisée, qui garderait en plus la structure actuelle où interface et fichiers sont mélangés. |
| C | Repartir de la v1.2 (console) et ajouter une fenêtre | Écartée : on hériterait des labels en clair, de la lenteur (une dérivation de clé par seed) et du blocage contournable. Les corriger revient à faire A. |

## 7. Conception

### 7.1 Architecture

```
src/lakayshelter/
  crypto.py      dérivation de clé (Argon2id) + chiffrement AES-256-GCM
  vault.py       format du coffre, ouverture, enregistrement sûr, sauvegarde
  validation.py  reconnaissance et vérification des formats de seeds/clés
  wordlists/     liste officielle BIP39 (anglais), embarquée dans l'app
  ui/            fenêtres PyQt6 : n'appellent QUE vault.py et validation.py
  app.py         point d'entrée
tests/           tests automatiques (pytest) du moteur
legacy/          anciennes versions v0–v1.2 (lecture seule, pour l'historique)
```

Règle *(proposé)* : l'interface ne touche jamais un fichier ni la cryptographie directement. Tout passe par `vault.py`. C'est ce qui rend le moteur testable sans interface.

### 7.2 Format du fichier coffre *(proposé)*

Un seul fichier, par défaut `shelter.vault`, au format JSON. Il contient :
- **un en-tête lisible** : identifiant de format, version, paramètres Argon2id et sel, nonce ;
- **un bloc chiffré** qui contient toutes les entrées.

```json
{
  "format": "lakayshelter-vault",
  "version": 1,
  "kdf": {"name": "argon2id", "salt": "<base64>", "memory_kib": 262144, "iterations": 3, "lanes": 4},
  "nonce": "<base64, 12 octets>",
  "ciphertext": "<base64 : entrées chiffrées + tag GCM>"
}
```

- **En-tête protégé contre la modification** : il sert de « données associées » AES-GCM. Si quelqu'un modifie un seul octet de l'en-tête, le déchiffrement échoue.
- **Contenu déchiffré** :
  ```json
  {"entries": [{"id", "label", "secret", "kind", "created", "modified"}]}
  ```
  - `kind` : format reconnu, par exemple `bip39-12` ou `wif`.
- **Nonce** : un nouveau nonce aléatoire à chaque enregistrement.
- **Sel** : gardé jusqu'au prochain changement de mot de passe, où un nouveau sel est tiré.
- **Vérification du mot de passe** : pas de fichier `password.hash`. Un mot de passe est correct si et seulement si le bloc se déchiffre. Il n'y a donc plus rien à attaquer à part le coffre lui-même.
- **Paramètres Argon2id** : stockés dans l'en-tête, ce qui permet de les durcir plus tard sans casser les anciens coffres.
  - Cible *(proposé)* : environ 1 s de déverrouillage sur un PC ordinaire.
  - Minimum absolu : 64 Mio de mémoire. Le constructeur ajuste dans cette fourchette après mesure.
  - Source : [documentation `cryptography` Argon2id](https://cryptography.io/en/latest/hazmat/primitives/key-derivation-functions/#argon2id) et [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106).

### 7.3 Enregistrement sans perte *(proposé)*

À chaque enregistrement :
1. Écrire le nouveau contenu dans un fichier temporaire **dans le même dossier** que le coffre, jamais dans `%TEMP%`.
2. Forcer l'écriture sur le disque (`flush` + `os.fsync`).
3. Relire le fichier temporaire et le déchiffrer pour vérifier qu'il est valide.
4. Copier le coffre actuel en `shelter.vault.bak`. Une seule génération de `.bak` est gardée.
5. Remplacer le coffre par le fichier temporaire de façon atomique (`os.replace`), puis forcer l'écriture sur le disque.

Règles associées :
- Si le coffre n'a pas pu être lu et déchiffré à l'ouverture, **toute écriture est interdite**. L'app affiche :
  - « Vault unreadable » ;
  - ce qui a été tenté ;
  - la proposition d'ouvrir le `.bak`.
- Changer le mot de passe se fait **en une seule écriture du même fichier**. Il n'y a plus de fenêtre de risque entre deux fichiers.

### 7.4 Déverrouillage et mot de passe *(proposé)*

**Création d'un coffre** :
- mot de passe saisi deux fois ;
- au moins **12 caractères**, sans règle de « majuscule + chiffre + symbole », comme le recommande le [NIST SP 800-63B](https://pages.nist.gov/800-63-4/sp800-63b.html) ;
- message explicite : « If you forget this password, your seeds are lost forever. »

**Champs mot de passe** : toujours masqués, avec la case « show » de la v1.3.

**Mauvais mot de passe** :
- délai croissant **dans l'app** (1 s, 2 s, 4 s… jusqu'à 30 s), présenté honnêtement comme un simple ralentisseur ;
- la vraie protection, c'est Argon2id, et le README le dit ;
- le faux « blocage 5 minutes » et `login_attempts.json` disparaissent.

**Distinguer les erreurs** :
- « fichier qui n'est pas un coffre / en-tête cassé » → message « damaged file » ;
- « mot de passe incorrect *ou* contenu abîmé » → GCM ne permet pas de séparer ces deux cas, donc l'app propose d'essayer le `.bak`.

### 7.5 Fonctions de l'interface (anglais)

| Écran / action | Comportement |
|---|---|
| **Start** | « Create new vault » (choix du dossier, création du mot de passe) ou « Open vault » (choix du fichier `.vault`). « Create » refuse d'écraser un coffre existant. Le dernier coffre ouvert est proposé, mais seul son chemin est mémorisé. |
| **Main** | Liste des entrées par label et type, avec date. Boutons Add / View / Edit label / Delete / Backup / Change password / Lock. |
| **Add** | Label (optionnel) + seed ou clé. La validation s'affiche avant l'enregistrement. |
| **View** | Affiche les seeds en clair, comme la v1.3 *(décidé : pas de masquage par défaut)*. La fenêtre est vidée quand on la ferme. |
| **Edit label** *(décidé)* | Renommer une entrée. |
| **Delete** | Sélection dans la liste (labels seulement, **sans afficher les seeds**), puis confirmation. |
| **Backup** *(décidé)* | Écrit une copie chiffrée du coffre vers l'emplacement choisi, nommée `shelter-backup-AAAA-MM-JJ.vault`, puis la **relit et la déchiffre** pour confirmer « Backup verified ». Pour restaurer, il suffit d'ouvrir ce fichier avec « Open vault ». |
| **Auto-lock** *(décidé)* | Après **5 minutes** sans activité *(délai proposé)*, l'app oublie la clé et les entrées, ferme les fenêtres ouvertes et revient à l'écran de déverrouillage. Également via le bouton Lock. |

### 7.6 Validation des formats *(proposé)*

| Format | Vérification |
|---|---|
| Phrase BIP39 de 12, 15, 18, 21 ou 24 mots | Chaque mot doit être dans la [liste officielle anglaise](https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt), et la somme de contrôle est vérifiée |
| Clé hex de 64 caractères | Format, et valeur non nulle |
| WIF (compressée ou non) | Somme de contrôle Base58Check |
| xprv | Somme de contrôle Base58Check |
| Clé Solana (base58, 64 octets) | Décodage base58 et longueur de 64 octets |
| BIP38 (6P…) | Somme de contrôle Base58Check |
| Autre | **Refusé par défaut**, avec un message clair. Une case « Save anyway (unrecognized format) » permet de forcer l'enregistrement, et l'entrée est alors marquée `kind: "other"` *(décidé)*. |

La liste BIP39 est **embarquée** dans l'app. Elle est récupérée une seule fois pendant le développement, et son empreinte est vérifiée contre deux sources indépendantes : le dépôt `bitcoin/bips` et le dépôt `trezor/python-mnemonic`.

### 7.7 Hygiène mémoire et réseau *(proposé)*

- **Limite connue de Python** : Python ne permet pas d'effacer de façon fiable une chaîne en mémoire.
  - On limite donc les copies (les secrets restent dans `vault.py`, l'interface les demande à la volée) et on vide les champs à la fermeture et au verrouillage.
  - Le README le dit honnêtement.
- **Aucun log contenant des données** : pas de `shelter.log` dans le dossier courant. En cas d'erreur, seul un message générique est affiché.
- **Zéro réseau** :
  - aucun module réseau importé par le code de l'app ;
  - au moment de la compilation, exclusion des modules Qt inutiles (`QtNetwork`, `QtPdf`, `opengl32sw`…), ce qui réduit aussi la taille du `.exe` ;
  - un test vérifie qu'importer le moteur ne charge pas `socket`.

### 7.8 Dépôt GitHub et publication *(proposé)*

- `v0.py` à `v1.2.py` déplacés dans `legacy/`, avec un README « do not use ».
- Les `.exe` sont **retirés de la branche** et publiés dans les **Releases** GitHub, avec un fichier `SHA256SUMS.txt`. L'historique git n'est pas réécrit : les anciens `.exe` y restent, ce qui est inoffensif puisqu'ils ne contiennent aucun secret (vérifié).
- Ajout de `.gitignore` (exclut `build/`, `dist/`, `*.vault`, `*.bak`).
- Dépendances **figées** (versions exactes) dans `requirements.txt`.
- Script de compilation reproductible.
- `SECURITY.md` : modèle de menace, limites, contact.
- README réécrit en anglais.
- Licence : fichier `LICENSE` GPL-3.0 à la racine (voir §9).

### 7.9 Tests (moteur, avec pytest)

1. **Aller-retour** : créer → ajouter → fermer → rouvrir donne des données identiques.
2. **Mauvais mot de passe** : refus, et aucun fichier n'est modifié.
3. **Fichier coffre abîmé** (tronqué, un octet changé, JSON cassé, vide) : refus d'ouvrir, et **interdiction d'écrire** vérifiée.
4. **Plantage simulé** à chaque étape de l'enregistrement : il reste toujours soit l'ancien coffre complet, soit le nouveau, jamais rien entre les deux.
5. **Changement de mot de passe** : l'ancien mot de passe est refusé, le nouveau accepté, et toutes les entrées sont présentes.
6. **Sauvegarde** : la copie s'ouvre avec le même mot de passe.
7. **Rien en clair** : aucun fichier du dossier coffre (`.vault`, `.bak`, temporaires) ne contient la seed ou le label de test.
8. **Validation** : vecteurs de test officiels BIP39 et WIF, plus des cas invalides comme « hello ×12 » ou une somme de contrôle fausse.
9. **Pas de réseau** : `socket` n'est pas chargé.

L'interface est testée **à la main par Lakay** sur Windows, avec une checklist fournie à chaque étape.

## 8. Phases de travail (aperçu, détaillées dans le plan)

| # | Phase | Résultat livré | Testé par |
|---|---|---|---|
| 0 | Mesure urgente *(décidé : maintenant)* | Avertissement dans le README actuel et retrait du `.exe` v1.3 de la branche principale | Lakay |
| 1 | Ménage du dépôt | Nouvelle structure, `legacy/`, `.gitignore`, dépendances figées, `LICENSE` GPL-3.0 | Claude |
| 2 | Moteur crypto + format coffre | `crypto.py`, `vault.py` (ouvrir, créer, modifier) + tests 1, 2, 5, 7, 9 | Claude (tests auto) |
| 3 | Enregistrement sans perte + sauvegarde | Écriture atomique, `.bak`, refus d'écrire + tests 3, 4, 6 | Claude (tests auto) |
| 4 | Validation des formats | `validation.py` + liste BIP39 + test 8 | Claude (tests auto) |
| 5 | Interface | Écrans du §7.5, verrouillage auto, style v1.3 | Lakay (checklist sur Windows) |
| 6 | Compilation + publication | Script PyInstaller, `.exe` v2.0, `SHA256SUMS.txt`, Release GitHub | Lakay + Claude |
| 7 | Revue finale | Relecture sécurité complète, README, `SECURITY.md` | Claude puis Lakay |

Une phase à la fois. Chaque phase se termine par une démonstration que ça marche avant de passer à la suivante.

## 9. Décisions de Lakay (2026-12-04)

1. **Retrait de la v1.3 : maintenant** *(décidé)*. La phase 0 passe en premier :
   - retirer `LakayShelter v1.3.exe` de la branche principale ;
   - ajouter en tête du README un avertissement clair :
     - la v1.3 stocke les seeds en clair ;
     - ne pas l'utiliser ;
     - toute seed déjà saisie dedans doit être considérée comme exposée.
2. **Licence : GPL-3.0** *(décidé)*.
   - Cohérente avec PyQt6, qui est lui-même sous GPL v3.
   - Garantit que toute version modifiée reste open source et vérifiable.
   - Un fichier `LICENSE` (texte officiel GPL-3.0) est ajouté à la phase 1.
   - Passer un jour à une licence permissive (MIT) imposerait de remplacer PyQt6 par PySide6.
3. **Formats non reconnus : refusés, avec une case « Save anyway »** *(décidé)*, comme décrit au §7.6.

## 10. Laissé au constructeur

- Réglage exact des paramètres Argon2id dans la fourchette du §7.2.
- Disposition visuelle des écrans, en restant dans le style et les couleurs de la v1.3.
- Nommage interne, découpage des fichiers `ui/`, messages d'erreur exacts (en anglais, clairs, sans jargon).
