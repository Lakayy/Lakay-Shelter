# LakayShelter v2 — Plan 1/2 : urgence, ménage et moteur

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal :** retirer la v1.3 dangereuse, restructurer le dépôt, puis construire et prouver par des tests le moteur de la v2. Le moteur comprend :
- le chiffrement ;
- le fichier coffre ;
- l'enregistrement sans perte ;
- la sauvegarde ;
- la validation des formats.

**Architecture :** paquet Python `src/lakayshelter/` sans aucune interface. Fichiers :
- `crypto.py` : Argon2id + AES-256-GCM ;
- `storage.py` : écriture atomique vérifiée + `.bak` ;
- `vault.py` : format du coffre et opérations ;
- `validation.py` : formats de seeds/clés ;
- `errors.py` : exceptions.

L'interface (plan 2) n'appellera que `vault.py` et `validation.py`.

**Tech Stack :** Python 3.14, `cryptography` (AESGCM, Argon2id), pytest. PyQt6 et PyInstaller sont installés mais servent seulement au plan 2.

**Spec :** `docs/superpowers/specs/2026-12-04-lakayshelter-v2-design.md`

**Plan 2/2** (interface, compilation, publication) : écrit après la fin de ce plan, à partir des interfaces réellement livrées.

## Prérequis d'exécution

- **Pousser sur GitHub.** Claude travaille dans un clone cloud.
  - Pour pousser, Lakay connecte GitHub dans claude.ai (Paramètres > Connecteurs).
  - Sinon, Lakay applique lui-même les fichiers livrés et pousse depuis son PC.
- **Pas d'accès réseau pour installer des paquets** dans l'espace de Claude. `pytest` et `cryptography` y sont présents, ce qui suffit pour ce plan. Les étapes qui demandent Internet ou Windows sont marquées **[Lakay]**.

## Global Constraints

- Python **3.14**, Windows uniquement ; textes visibles par l'utilisateur en **anglais**.
- Aucune dépendance au-delà de `cryptography` pour le moteur ; `bcrypt` supprimé.
- **Zéro réseau** : aucun module du paquet n'importe `socket`, `urllib`, `http`, `ssl`.
- Aucun secret, label ou mot de passe écrit en clair sur disque, ni dans un fichier temporaire, ni dans un log. Pas de module `logging` dans le moteur.
- Un seul fichier coffre `shelter.vault` (JSON) :
  - en-tête `{"format": "lakayshelter-vault", "version": 1, "kdf": {...}, "nonce", "ciphertext"}` ;
  - l'en-tête (`format`, `version`, `kdf`) sert de données associées (AAD) AES-GCM ;
  - nouveau nonce de 12 octets à chaque enregistrement.
- Argon2id :
  - défauts `memory_kib=262144`, `iterations=3`, `lanes=4` ;
  - minimum absolu `memory_kib=65536` ;
  - sel de 16 octets, nouveau à chaque changement de mot de passe ;
  - clé de 32 octets.
- Mot de passe : au moins **12 caractères**, sans autre règle de composition.
- Écriture :
  - fichier temporaire **dans le même dossier** ;
  - `fsync` ;
  - relecture et déchiffrement de vérification ;
  - copie en `shelter.vault.bak` (une génération) ;
  - `os.replace`.
- Formats reconnus :
  - BIP39 anglais 12/15/18/21/24 mots avec somme de contrôle ;
  - hex-64 non nul ;
  - WIF et WIF compressée ;
  - xprv ;
  - BIP38 ;
  - Solana base58 de 64 octets.
  - Tout autre format est refusé sauf forçage explicite, avec `kind="other"`.
- Licence **GPL-3.0**.

## Review Focus

1. **Mot de passe avec accents.** Un même mot de passe peut arriver en Unicode composé ou décomposé selon le clavier ou le copier-coller. Il doit ouvrir le coffre dans les deux cas : normaliser en NFC avant Argon2id (Task 3).
2. **Deux fenêtres ouvertes sur le même coffre.** La deuxième qui enregistre ne doit pas effacer en silence ce que la première a ajouté : `VaultConflictError` si le fichier a changé depuis l'ouverture (Task 4).
3. **Seed collée avec des espaces en trop, des retours à la ligne ou des majuscules.** Elle doit être reconnue et stockée sous forme normalisée (Task 5).
4. **Clé USB pleine ou débranchée pendant l'enregistrement** (`OSError` à l'écriture). L'ancien coffre reste intact, le fichier temporaire est supprimé et l'erreur remonte (Task 2).
5. **Sauvegarde vers le chemin même du coffre ou vers un fichier existant.** L'opération est refusée, rien n'est écrasé (Task 4).

---

### Task 0 : Mesure urgente — retirer la v1.3 **[Lakay ou Claude avec accès GitHub]**

**Files :**
- Delete : `LakayShelter v1.3.exe`
- Modify : `README.txt` (en tête de fichier)

- [ ] **Step 1 : Ajouter en première ligne de `README.txt` ce texte exact**

```
!!! SECURITY WARNING — DO NOT USE LakayShelter v1.3 !!!
Version 1.3 stores seed phrases and private keys UNENCRYPTED in seeds.json.
If you entered real seeds in v1.3, consider them exposed: move your funds to new wallets.
A fully rewritten, audited v2 is in progress.
```

- [ ] **Step 2 : Supprimer l'exe et pousser**

```cmd
git rm "LakayShelter v1.3.exe"
git add README.txt
git commit -m "security: remove v1.3 (stores seeds unencrypted) and add warning"
git push
```

Attendu : sur la page GitHub du dépôt, le fichier v1.3 n'apparaît plus et l'avertissement est en haut du README.

---

### Task 1 : Ménage du dépôt et squelette du paquet

**Files :**
- Move : `v0.py`, `v1.0.py`, `v1.1.py`, `v1.2.py`, `build_console.py` → `legacy/`
- Delete (branche seulement) : `Lakay Shelter v1.1.exe`, `LakayShelter v1.2.exe`
- Create :
  - `legacy/README.md` (« Old versions, kept for history only. Do not use. »)
  - `.gitignore` (`build/`, `dist/`, `.venv/`, `__pycache__/`, `*.vault`, `*.vault.bak`, `*.tmp-*`, `*.spec`)
  - `LICENSE` (texte officiel GPL-3.0 **[Lakay]**, voir step 3)
  - `pyproject.toml`
  - `requirements.txt`
  - `src/lakayshelter/__init__.py` (`__version__ = "2.0.0.dev0"`)
  - `tests/test_package.py`

**Interfaces :**
- Produces : paquet importable `lakayshelter` via `pythonpath = ["src"]` dans `pyproject.toml` (`[tool.pytest.ini_options]`, `testpaths = ["tests"]`).

- [ ] **Step 1 : Écrire le test qui échoue**

```python
# tests/test_package.py
def test_package_imports():
    import lakayshelter
    assert lakayshelter.__version__ == "2.0.0.dev0"
```

- [ ] **Step 2 : `python -m pytest tests/test_package.py -v`** → FAIL (`No module named 'lakayshelter'`)
- [ ] **Step 3 : Créer les fichiers listés**
  - `LICENSE` **[Lakay]** :
    ```cmd
    curl -L -o LICENSE https://www.gnu.org/licenses/gpl-3.0.txt
    ```
  - `requirements.txt` : versions **exactes** relevées par **[Lakay]** avec `pip freeze` dans le `.venv`. On ne garde que les lignes `cryptography==`, `cffi==`, `pycparser==`, `PyQt6==`, `PyQt6-Qt6==`, `PyQt6_sip==`, `pyinstaller==`, `pyinstaller-hooks-contrib==`, `pytest==` et leurs dépendances directes.
- [ ] **Step 4 : `python -m pytest -v`** → PASS
- [ ] **Step 5 : Commit** — `chore: restructure repo (legacy/, src layout, GPL-3.0, pinned deps)`

---

### Task 2 : Écriture atomique vérifiée (`storage.py`)

**Files :**
- Create : `src/lakayshelter/errors.py`, `src/lakayshelter/storage.py`
- Test : `tests/test_storage.py`

**Interfaces :**
- Produces (`errors.py`) :
  - `class VaultError(Exception)` ;
  - `class VaultFormatError(VaultError)` : pas un coffre, ou en-tête cassé ;
  - `class VaultAuthError(VaultError)` : mauvais mot de passe ou contenu abîmé ;
  - `class VaultExistsError(VaultError)` ;
  - `class VaultConflictError(VaultError)` ;
  - `class BackupError(VaultError)`.
- Produces (`storage.py`) :
  - `BAK_SUFFIX = ".bak"`
  - `atomic_write(path: Path, data: bytes, verify: Callable[[bytes], None]) -> None`. Étapes, dans l'ordre :
    1. écrire `data` dans un temporaire du même dossier, nommé `"." + path.name + ".tmp-" + secrets.token_hex(4)` ;
    2. `flush` + `os.fsync` ;
    3. relire le temporaire et appeler `verify(bytes_relus)`, qui lève une exception si invalide ;
    4. si `path` existe : copier ses octets vers `path + BAK_SUFFIX` via un second temporaire + `fsync` + `os.replace` ;
    5. `os.replace(tmp, path)`.
    - En cas d'exception à n'importe quelle étape : supprimer le temporaire s'il existe, puis relancer l'exception.
  - `read_bytes(path: Path) -> bytes` (simple lecture, pour la symétrie et les tests).

- [ ] **Step 1 : Écrire les tests qui échouent** (tous avec `tmp_path`)

```python
def test_writes_new_file(tmp_path):
    p = tmp_path / "shelter.vault"
    atomic_write(p, b"new", verify=lambda b: None)
    assert p.read_bytes() == b"new"
    assert not (tmp_path / "shelter.vault.bak").exists()

def test_keeps_previous_as_bak(tmp_path):
    p = tmp_path / "shelter.vault"; p.write_bytes(b"old")
    atomic_write(p, b"new", verify=lambda b: None)
    assert p.read_bytes() == b"new"
    assert (tmp_path / "shelter.vault.bak").read_bytes() == b"old"

def test_verify_failure_leaves_original_and_no_temp(tmp_path):
    p = tmp_path / "shelter.vault"; p.write_bytes(b"old")
    def bad(_): raise ValueError("corrupt")
    with pytest.raises(ValueError):
        atomic_write(p, b"new", verify=bad)
    assert p.read_bytes() == b"old"
    assert sorted(f.name for f in tmp_path.iterdir()) == ["shelter.vault"]

@pytest.mark.parametrize("target", ["os.replace", "os.fsync"])
def test_crash_at_step_leaves_original_intact(tmp_path, monkeypatch, target):
    p = tmp_path / "shelter.vault"; p.write_bytes(b"old")
    monkeypatch.setattr(f"lakayshelter.storage.{target}", Mock(side_effect=OSError("crash")))
    with pytest.raises(OSError):
        atomic_write(p, b"new", verify=lambda b: None)
    assert p.read_bytes() == b"old"
    assert not any(".tmp-" in f.name for f in tmp_path.iterdir())

def test_disk_full_during_write_leaves_original(tmp_path, monkeypatch):   # Review Focus 4
    # simule ENOSPC sur l'écriture du temporaire
    ...  # patch de l'écriture du fichier ouvert : lève OSError(errno.ENOSPC)
    # mêmes assertions que le test précédent

def test_temp_file_is_in_same_directory(tmp_path, monkeypatch):
    # espionne os.replace : la source doit avoir le même parent que path
    ...
```

- [ ] **Step 2 : `python -m pytest tests/test_storage.py -v`** → FAIL (import)
- [ ] **Step 3 : Implémenter `errors.py` et `storage.py`.** Appeler `os.replace` et `os.fsync` via le module `os` (attributs, pas `from os import`) pour que les tests puissent les remplacer. Ne pas faire de `fsync` sur le dossier sous Windows (`os.name == "nt"`).
- [ ] **Step 4 : `python -m pytest tests/test_storage.py -v`** → PASS
- [ ] **Step 5 : Commit** — `feat(storage): verified atomic write with .bak and crash safety`

---

### Task 3 : Chiffrement (`crypto.py`)

**Files :**
- Create : `src/lakayshelter/crypto.py`
- Test : `tests/test_crypto.py`, `tests/conftest.py`

**Interfaces :**
- Produces :
  - `@dataclass(frozen=True) class KdfParams: salt: bytes; memory_kib: int = 262144; iterations: int = 3; lanes: int = 4`
    - `__post_init__` lève `ValueError` si `memory_kib < 65536`, `len(salt) != 16`, `iterations < 1` ou `lanes < 1`.
    - `to_dict() -> dict`, avec `salt` en base64.
    - `@classmethod from_dict(d: dict) -> KdfParams` : lève `VaultFormatError` si une clé manque ou si une valeur est invalide.
  - `new_kdf_params() -> KdfParams` : sel via `os.urandom(16)`, valeurs par défaut.
  - `derive_key(password: str, params: KdfParams) -> bytes` : 32 octets, Argon2id de `cryptography` ; mot de passe `unicodedata.normalize("NFC", password).encode("utf-8")`.
  - `encrypt(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]` : renvoie `(nonce, ciphertext)`, nonce de 12 octets `os.urandom`, AESGCM.
  - `decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes` : lève `VaultAuthError` sur `InvalidTag`.
- Fixture `conftest.py` : `fast_kdf()` → `KdfParams(salt=os.urandom(16), memory_kib=65536, iterations=1, lanes=1)`, pour des tests rapides.

- [ ] **Step 1 : Écrire les tests qui échouent**

```python
def test_roundtrip(fast_kdf):
    k = derive_key("correct horse battery", fast_kdf)
    n, c = encrypt(k, b"secret", b"hdr")
    assert decrypt(k, n, c, b"hdr") == b"secret"

def test_wrong_key_raises_auth_error(fast_kdf):
    n, c = encrypt(derive_key("password-one-1", fast_kdf), b"s", b"h")
    with pytest.raises(VaultAuthError):
        decrypt(derive_key("password-two-2", fast_kdf), n, c, b"h")

def test_tampered_aad_raises(fast_kdf): ...        # même clé, aad b"h2" → VaultAuthError
def test_nonce_is_fresh_each_time(fast_kdf): ...   # deux encrypt → nonces différents, len 12

def test_password_unicode_normalized(fast_kdf):    # Review Focus 1
    composed, decomposed = "Mot-de-passe-é", "Mot-de-passe-é"
    assert derive_key(composed, fast_kdf) == derive_key(decomposed, fast_kdf)

def test_kdf_params_reject_weak_memory():
    with pytest.raises(ValueError):
        KdfParams(salt=bytes(16), memory_kib=32768)

def test_kdf_params_dict_roundtrip(fast_kdf):
    assert KdfParams.from_dict(fast_kdf.to_dict()) == fast_kdf

def test_kdf_from_dict_missing_key_is_format_error():
    with pytest.raises(VaultFormatError):
        KdfParams.from_dict({"salt": "AAAA"})
```

- [ ] **Step 2 : `python -m pytest tests/test_crypto.py -v`** → FAIL
- [ ] **Step 3 : Implémenter `crypto.py`**
- [ ] **Step 4 : `python -m pytest tests/test_crypto.py -v`** → PASS
- [ ] **Step 5 : Commit** — `feat(crypto): Argon2id key derivation and AES-256-GCM`

---

### Task 4 : Le coffre (`vault.py`)

**Files :**
- Create : `src/lakayshelter/vault.py`
- Test : `tests/test_vault.py`

**Interfaces :**
- Consumes : `atomic_write`, `BAK_SUFFIX` (Task 2) ; `KdfParams`, `new_kdf_params`, `derive_key`, `encrypt`, `decrypt` (Task 3) ; erreurs (Task 2).
- Produces :
  - `MIN_PASSWORD_LENGTH = 12`
  - `password_problem(password: str) -> str | None` : renvoie le message anglais exact `"Password must be at least 12 characters."` ou `None`.
  - `@dataclass(frozen=True) class Entry: id: str; label: str; secret: str; kind: str; created: str; modified: str`
    - `id` = `uuid4().hex` ;
    - dates ISO-8601 UTC `datetime.now(timezone.utc).isoformat(timespec="seconds")`.
  - `class Vault` :
    - `@classmethod create(cls, path: Path, password: str, kdf: KdfParams | None = None) -> Vault`
      - `VaultExistsError` si `path` existe ;
      - `ValueError(password_problem(...))` si le mot de passe est trop court ;
      - écrit un coffre vide.
    - `@classmethod open(cls, path: Path, password: str) -> Vault`
      - JSON invalide, `format`/`version` inattendus ou champ manquant → `VaultFormatError` ;
      - déchiffrement impossible → `VaultAuthError`.
    - `path: Path` (propriété) ; `entries -> list[Entry]` (copie, ordre d'ajout) ; `is_locked -> bool`.
    - `add(label: str, secret: str, kind: str) -> Entry`
    - `rename(entry_id: str, new_label: str) -> None`
    - `delete(entry_id: str) -> None`. `KeyError` si l'id est inconnu, pour `rename` comme pour `delete`.
    - `change_password(old: str, new: str) -> None`
      - `VaultAuthError` si `old` est faux ;
      - `ValueError` si `new` est trop court ;
      - nouveau sel ;
      - **une seule** écriture.
    - `backup_to(dest: Path) -> Path`
      - refuse avec `BackupError` si `dest` résout au même fichier que `path`, ou si `dest` existe déjà ;
      - écrit les octets actuels du coffre via `atomic_write` en vérifiant que le résultat se déchiffre avec la clé courante ;
      - renvoie `dest`.
    - `lock() -> None` : oublie la clé et les entrées. Toute méthode appelée ensuite lève `VaultError("Vault is locked")`.
  - Règles de comportement :
    - **Chaque modification enregistre immédiatement** (`add`, `rename`, `delete`, `change_password`).
    - Avant chaque écriture, si le SHA-256 des octets sur disque diffère de celui mémorisé au dernier `open` ou enregistrement → `VaultConflictError`, sans rien écrire (Review Focus 2).
    - AAD = `json.dumps({"format":…, "version":…, "kdf":…}, sort_keys=True, separators=(",", ":")).encode()`.
    - Contenu chiffré : `{"entries": [asdict(e), …]}` en JSON UTF-8.

- [ ] **Step 1 : Écrire les tests qui échouent** (tous avec `fast_kdf`, mot de passe `PW = "correct horse 42"`)

```python
def test_create_open_roundtrip(tmp_path, fast_kdf):
    p = tmp_path / "shelter.vault"
    v = Vault.create(p, PW, kdf=fast_kdf); e = v.add("Main", SEED12, "bip39-12")
    v2 = Vault.open(p, PW)
    assert v2.entries == [e]

def test_create_refuses_existing(tmp_path, fast_kdf): ...     # VaultExistsError, fichier inchangé
def test_short_password_refused(tmp_path, fast_kdf): ...      # "elevenchars" → ValueError, aucun fichier créé
def test_wrong_password(tmp_path, fast_kdf): ...              # VaultAuthError, octets du fichier inchangés

@pytest.mark.parametrize("damage", ["empty", "truncated", "flip_ciphertext_byte", "not_json", "wrong_format", "edit_kdf"])
def test_damaged_vault_refuses_to_open(tmp_path, fast_kdf, damage):
    # empty/not_json/wrong_format → VaultFormatError ; truncated/flip/edit_kdf → VaultFormatError ou VaultAuthError
    # dans tous les cas : aucun objet Vault obtenu, donc aucune écriture possible ; fichier inchangé

def test_rename_and_delete_persist(tmp_path, fast_kdf): ...
def test_unknown_id_raises_keyerror(tmp_path, fast_kdf): ...

def test_change_password(tmp_path, fast_kdf):
    v = Vault.create(p, PW, kdf=fast_kdf); v.add("A", SEED12, "bip39-12")
    v.change_password(PW, "brand new password 7")
    with pytest.raises(VaultAuthError): Vault.open(p, PW)
    assert len(Vault.open(p, "brand new password 7").entries) == 1

def test_change_password_wrong_old(tmp_path, fast_kdf): ...   # VaultAuthError, fichier inchangé

def test_conflict_between_two_instances(tmp_path, fast_kdf):  # Review Focus 2
    a = Vault.create(p, PW, kdf=fast_kdf); b = Vault.open(p, PW)
    a.add("A", SEED12, "bip39-12")
    with pytest.raises(VaultConflictError): b.add("B", SEED12, "bip39-12")
    assert [e.label for e in Vault.open(p, PW).entries] == ["A"]

def test_backup_verified_and_openable(tmp_path, fast_kdf): ... # backup_to(tmp/"b.vault") ; Vault.open(b, PW).entries == v.entries
def test_backup_refuses_same_path_or_existing(tmp_path, fast_kdf): ...  # Review Focus 5 : BackupError, rien d'écrasé
def test_bak_file_is_openable(tmp_path, fast_kdf): ...        # après 2 ajouts, Vault.open(p.with_name(p.name + ".bak"), PW) a 1 entrée
def test_lock_blocks_everything(tmp_path, fast_kdf): ...      # après lock(): entries/add/backup_to lèvent VaultError

def test_nothing_in_clear_on_disk(tmp_path, fast_kdf):
    v = Vault.create(p, PW, kdf=fast_kdf)
    v.add("MyBinanceLabel", SEED12, "bip39-12"); v.rename(v.entries[0].id, "OtherLabel")
    v.backup_to(tmp_path / "b.vault")
    for f in tmp_path.iterdir():
        data = f.read_bytes()
        for needle in [SEED12, "MyBinanceLabel", "OtherLabel", PW, "abandon"]:
            assert needle.encode() not in data and needle.encode("utf-16-le") not in data
```

`SEED12 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"`

- [ ] **Step 2 : `python -m pytest tests/test_vault.py -v`** → FAIL
- [ ] **Step 3 : Implémenter `vault.py`**
- [ ] **Step 4 : `python -m pytest tests/test_vault.py -v`** → PASS
- [ ] **Step 5 : Commit** — `feat(vault): encrypted single-file vault with conflict detection and verified backup`

---

### Task 5 : Validation des formats (`validation.py`)

**Files :**
- Create :
  - `src/lakayshelter/validation.py`
  - `src/lakayshelter/wordlists/english.txt` **[Lakay]**, voir step 0
- Test : `tests/test_validation.py`

**Interfaces :**
- Produces :
  - `@dataclass(frozen=True) class Detection: kind: str | None; normalized: str; message: str`
    - `kind` vaut l'un de : `"bip39-12"`, `"bip39-15"`, `"bip39-18"`, `"bip39-21"`, `"bip39-24"`, `"hex-64"`, `"wif"`, `"wif-compressed"`, `"xprv"`, `"bip38"`, `"solana"`, ou `None` si non reconnu.
  - `detect(secret: str) -> Detection` :
    - commence par `strip()` ;
    - si la valeur ressemble à une phrase (plusieurs mots) : met en minuscules et réduit tous les espaces et retours à la ligne à un seul espace.
  - `base58_decode(s: str) -> bytes` et `base58check_decode(s: str) -> bytes` : lèvent `ValueError` sur un caractère invalide ou une somme de contrôle fausse (double SHA-256, 4 octets).
  - Règles par type :
    - **BIP39** : 11 bits par mot ; entropie = 32 × (mots / 3) bits ; somme de contrôle = `len(entropie) / 32` premiers bits de SHA-256(entropie). Si un mot n'est pas dans la liste : message `"Word 'xxx' is not in the BIP39 English list."`.
    - **WIF** : préfixe 0x80 + 32 octets (+ 0x01 si compressée).
    - **xprv** : 78 octets, version `0488ADE4`.
    - **BIP38** : 39 octets, préfixe `0142` ou `0143`.
    - **Solana** : base58 sans somme de contrôle, décodé à exactement 64 octets.
    - **hex-64** : 64 caractères hexadécimaux, valeur ≠ 0.

- [ ] **Step 0 [Lakay] : récupérer la liste officielle BIP39 et vérifier qu'elle est identique dans 2 sources**

```cmd
curl -L -o english.txt https://raw.githubusercontent.com/bitcoin/bips/master/bip-0039/english.txt
curl -L -o english2.txt https://raw.githubusercontent.com/trezor/python-mnemonic/master/src/mnemonic/wordlist/english.txt
fc /b english.txt english2.txt
certutil -hashfile english.txt SHA256
```

  - Attendu : `fc` affiche « aucune différence trouvée ».
  - Lakay envoie `english.txt` et l'empreinte affichée.
  - L'empreinte est inscrite dans le test `test_wordlist_integrity` (2048 mots, SHA-256 exact).

- [ ] **Step 1 : Écrire les tests qui échouent.** Vecteurs à recopier depuis leur source officielle pendant l'exécution :
  - BIP39 : [vectors.json du dépôt trezor/python-mnemonic](https://github.com/trezor/python-mnemonic/blob/master/vectors.json) ;
  - xprv : vecteur de test 1 de [BIP32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki) ;
  - BIP38 : premier vecteur « no compression, no EC multiply » de [BIP38](https://github.com/bitcoin/bips/blob/master/bip-0038.mediawiki) ;
  - WIF : exemple de la page [Wallet import format du wiki Bitcoin](https://en.bitcoin.it/wiki/Wallet_import_format).

```python
def test_wordlist_integrity(): ...  # 2048 lignes, sha256 == "<empreinte du step 0>"

@pytest.mark.parametrize("phrase,kind", [(SEED12, "bip39-12"), (SEED24_ART, "bip39-24"), ...])  # + 1 vecteur 15/18/21 mots
def test_valid_bip39(phrase, kind): assert detect(phrase).kind == kind

def test_bip39_bad_checksum(): assert detect("abandon " * 11 + "abandon").kind is None
def test_hello_x12_rejected(): assert detect(" ".join(["hello"] * 12)).kind is None
def test_unknown_word_message(): assert "'xyzzy'" in detect("xyzzy " + SEED12[8:]).message

def test_messy_input_normalized():   # Review Focus 3
    d = detect("  ABANDON abandon\nabandon  abandon abandon abandon abandon abandon abandon abandon abandon About \n")
    assert d.kind == "bip39-12" and d.normalized == SEED12

@pytest.mark.parametrize("key,kind", [(WIF_U, "wif"), (WIF_C, "wif-compressed"), (XPRV_V1, "xprv"), (BIP38_V1, "bip38"), ("0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d", "hex-64")])
def test_valid_keys(key, kind): assert detect(key).kind == kind

def test_wif_bad_checksum(): ...      # dernier caractère de WIF_U modifié → None
def test_hex_zero_rejected(): assert detect("0" * 64).kind is None
def test_solana_64_bytes(): ...       # base58 de 64 octets connus → "solana" ; 63 octets → None
def test_garbage(): assert detect("bonjour").kind is None and detect("").kind is None
```

- [ ] **Step 2 : `python -m pytest tests/test_validation.py -v`** → FAIL
- [ ] **Step 3 : Implémenter `validation.py`.** La liste de mots est chargée avec `importlib.resources.files("lakayshelter") / "wordlists" / "english.txt"`, pour que PyInstaller puisse l'embarquer au plan 2.
- [ ] **Step 4 : `python -m pytest tests/test_validation.py -v`** → PASS
- [ ] **Step 5 : Commit** — `feat(validation): BIP39 checksum, Base58Check keys, hex and Solana formats`

---

### Task 6 : Zéro réseau, réglage Argon2id et vérification finale

**Files :**
- Create : `tests/test_no_network.py`, `src/lakayshelter/bench.py`

**Interfaces :**
- Produces : `python -m lakayshelter.bench` affiche le temps de `derive_key` avec les paramètres par défaut, au format `Argon2id default params: 0.84 s`.

- [ ] **Step 1 : Écrire le test qui échoue**

```python
def test_engine_imports_no_network_module():
    code = "import sys, lakayshelter.vault, lakayshelter.validation; print(sorted(m for m in ('socket','ssl','http','urllib') if m in sys.modules))"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env={**os.environ, "PYTHONPATH": "src"}, check=True)
    assert out.stdout.strip() == "[]"
```

- [ ] **Step 2 : `python -m pytest tests/test_no_network.py -v`.** Si le test échoue, identifier l'import fautif. Si c'est une dépendance (`cryptography`) qui charge ce module, s'arrêter et le signaler : ne pas désactiver le test.
- [ ] **Step 3 : Créer `bench.py`.**
  - **[Lakay]** lance `python -m lakayshelter.bench` sur son PC.
  - Si le temps est hors de **0,5 s – 1,5 s** : ajuster `memory_kib` (jamais sous 65536) ou `iterations` dans `KdfParams`, et noter la valeur retenue dans le message de commit.
- [ ] **Step 4 : Lancer toute la suite**
  - Commande : `python -m pytest -v`.
  - Attendu : tous les tests PASS, 0 skip.
  - **[Lakay]** lance aussi la suite sur Windows et envoie la dernière ligne (`N passed`).
- [ ] **Step 5 : Commit** — `test: no-network guarantee; chore: Argon2id calibration`

---

## Fin du plan 1

Ce qui sera prouvé à la fin : chiffrement, format, absence de perte, sauvegarde, validation et absence de réseau, tous couverts par les tests du §7.9 de la conception (1 à 9).

Ce qui reste pour le plan 2 :
- les écrans ;
- le délai progressif après un mauvais mot de passe ;
- le verrouillage automatique ;
- la case « Save anyway » ;
- PyInstaller, avec l'exclusion de `QtNetwork`, `QtPdf` et `opengl32sw` ;
- la Release GitHub avec `SHA256SUMS.txt` ;
- le README en anglais, `SECURITY.md` et la revue de sécurité finale.
