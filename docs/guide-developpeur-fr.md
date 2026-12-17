# Configurer son poste de développement avec WSL2 et pacgate

**Public :** Développeurs utilisant un poste Windows 11 administré sur lequel [WSL2 (Windows Subsystem for Linux, version 2)](https://learn.microsoft.com/fr-fr/windows/wsl/about) et une distribution Ubuntu sont déjà installés.

Ce mode opératoire explique comment installer [pacgate](https://github.com/shangrila-labs/pacgate) en une seule opération. Une fois installé, `pacgate` active l’accès réseau authentifié pour vos outils Linux dans WSL2, pour [Windows PowerShell](https://learn.microsoft.com/fr-fr/powershell/scripting/overview) et pour vos applications de bureau. Aucune élévation de droits administrateur n’est nécessaire.

---

## Comprendre le rôle de pacgate

`pacgate` est un relais HTTP et HTTPS local qui écoute uniquement sur votre poste (`127.0.0.1:3128`).

Il réalise deux tâches à chaque requête réseau :

- Lire automatiquement le fichier PAC (Proxy Auto-Configuration, fichier de règles de routage réseau de l’organisation) configuré dans Windows
- Authentifier vos requêtes auprès du proxy d’entreprise avec votre session Windows grâce au protocole [Kerberos](https://learn.microsoft.com/fr-fr/windows-server/security/kerberos/kerberos-authentication-overview), sans jamais stocker de mot de passe

---

## Vérifier les prérequis avant de commencer

Contrôlez ces trois points avant de lancer l’installation :

- WSL2 et votre distribution Ubuntu sont installés sur votre poste Windows 11
- Votre poste est connecté au réseau interne (câble Ethernet ou VPN d’entreprise)
- Vous avez téléchargé le paquet d’installation (`pacgate-<version>-x86_64-pc-windows-msvc.zip` ou `pacgate-<version>-x86_64.msi`) et le fichier `SHA256SUMS.txt` depuis [la page des versions de pacgate](https://github.com/shangrila-labs/pacgate/releases) ou votre dépôt interne

---

## Installer pacgate en une étape

Choisissez le format adapté à votre poste. Les deux formats installent `pacgate.exe` dans `%LOCALAPPDATA%\Programs\pacgate` et appliquent exactement les mêmes réglages.

### Option A : Installer avec l’archive `.zip` (sans PowerShell)

Sur un poste administré, la stratégie de groupe Windows bloque souvent l’exécution de scripts ou de programmes dans le dossier `Téléchargements`. Déplacez d’abord l’archive dans votre dossier local `%USERPROFILE%\Applications` avant de l’extraire :

1. Déplacez le fichier `pacgate-<version>-x86_64-pc-windows-msvc.zip` depuis `Téléchargements` vers votre dossier `%USERPROFILE%\Applications`.
2. Extrayez l’ensemble de l’archive dans `%USERPROFILE%\Applications`, puis ouvrez le dossier extrait.
3. Double-cliquez sur le fichier `install.cmd` (sans argument).
4. Une fois l’installation terminée, supprimez l’archive `.zip` et le dossier extrait de `%USERPROFILE%\Applications`.

Le script `install.cmd` vérifie d’abord l’empreinte SHA-256 (empreinte cryptographique garantissant l’intégrité du fichier) de `pacgate.exe` avec l’outil système `certutil.exe`. Si la vérification réussit, il installe automatiquement `pacgate.exe` dans `%LOCALAPPDATA%\Programs\pacgate\pacgate.exe`. Aucun dossier `pacgate` ne reste ensuite dans `%USERPROFILE%\Applications`.

**Exceptions :** Si la stratégie de votre poste bloque aussi l’exécution dans `%LOCALAPPDATA%\Programs`, ouvrez une invite de commandes dans le dossier extrait et lancez `install.cmd --install-dir "%USERPROFILE%\Applications\pacgate"`, puis supprimez le dossier temporaire extrait.

### Option B : Installer avec le paquet `.msi`

Double-cliquez sur le fichier `pacgate-<version>-x86_64.msi`, ou lancez une installation silencieuse depuis une invite de commandes :

```cmd
msiexec /i pacgate-<version>-x86_64.msi /qn
```

### Ce que l’installateur configure automatiquement

L’installateur réalise ces cinq actions de façon réversible :

- Copier `pacgate.exe` dans `%LOCALAPPDATA%\Programs\pacgate\pacgate.exe` et ajouter ce dossier à votre variable utilisateur `PATH`
- Créer et démarrer une tâche planifiée Windows propre à votre compte utilisateur (`pacgate-<identifiant>-<empreinte>`) qui lance `pacgate.exe` sans fenêtre à chaque ouverture de session
- Déclarer de façon permanente les variables utilisateur Windows `HTTP_PROXY`, `HTTPS_PROXY` (`http://127.0.0.1:3128`) et `NO_PROXY` (`localhost,127.0.0.1,::1`)
- Mettre à jour `%USERPROFILE%\.wslconfig` sans écraser vos réglages existants (en sélectionnant automatiquement `networkingMode=consomme` si IPv6 est désactivé sur Windows, avec `dnsTunneling=true` et `autoProxy=false`)
- Configurer votre distribution Linux dans WSL2 en ajoutant un bloc géré `# BEGIN pacgate` / `# END pacgate` dans `/etc/environment` (sans modifier la variable `PATH` d’Ubuntu), ainsi que les fichiers dédiés `/etc/profile.d/99-pacgate.sh`, `/etc/apt/apt.conf.d/99pacgate` et `/etc/systemd/system.conf.d/99-pacgate.conf`

**Rôle de la variable `NO_PROXY` :** Certaines applications de bureau ouvrent votre navigateur pour une connexion [OAuth](https://oauth.net/2/) (protocole d’authentification par redirection locale) qui renvoie vers `http://127.0.0.1:<port>`. La variable `NO_PROXY` empêche ce retour local de passer par le proxy.

**Limites :** Après l’installation, redémarrez une fois WSL2 (`wsl --shutdown` dans PowerShell ou acceptez la proposition à la fin de `install.cmd`), puis fermez et rouvrez vos terminaux et vos applications de bureau pour charger les nouvelles variables d’environnement.

---

## Vérifier que tout fonctionne

### 1. Contrôler l’état global sur Windows

Ouvrez une nouvelle fenêtre **Windows PowerShell** et lancez :

```powershell
pacgate status
```

Chaque ligne doit afficher `[OK]` (binaire présent dans `%LOCALAPPDATA%\Programs\pacgate`, tâche planifiée active, port `127.0.0.1:3128` en écoute, variables utilisateur Windows et distribution WSL2 configurées).

Pour tester la lecture du fichier PAC et l’authentification Kerberos en une commande :

```powershell
pacgate --diagnose https://github.com/ https://ghcr.io/ https://mel.finances.gouv.fr/
```

Vous devez voir `OK: mechanism=SPNEGO-Kerberos` en bas du diagnostic.

### 2. Tester l’accès depuis votre terminal Ubuntu dans WSL2

Ouvrez votre terminal Ubuntu et lancez ces quatre commandes avec [curl](https://curl.se/) :

```bash
curl -fsSI https://github.com/
curl -sSI https://ghcr.io/v2/
curl -fsSI http://archive.ubuntu.com/ubuntu/dists/noble/InRelease
curl -fsSI https://mel.finances.gouv.fr/
```

Résultats attendus :

- `github.com` et `archive.ubuntu.com` répondent `200`
- `ghcr.io/v2/` répond `405` (ou `401`) après `HTTP/1.1 200 Connection Established`
- `mel.finances.gouv.fr` répond `302` en accès direct

---

## Mettre à jour ou désinstaller proprement

- **Mettre à jour :** Placez la nouvelle archive `.zip` dans `%USERPROFILE%\Applications`, extrayez-la, lancez `install.cmd` (ou lancez le nouveau fichier `.msi`), puis supprimez le dossier extrait. L’installateur arrête la tâche en cours, remplace `pacgate.exe`, conserve votre sauvegarde d’origine dans `%LOCALAPPDATA%\pacgate\install-state.ini` et redémarre le service.
- **Désinstaller :** Lancez `pacgate uninstall` dans PowerShell, double-cliquez sur `uninstall.cmd`, ou désinstallez `pacgate` depuis *Applications installées* dans Windows (pour le `.msi`). La désinstallation supprime le binaire et la tâche planifiée, puis remet vos variables Windows, `.wslconfig` et fichiers WSL2 dans leur état antérieur.

---

## Dépannage rapide et limites

- **Message « Ce programme est bloqué par une stratégie de groupe » :** Déplacez l’archive `.zip` hors du dossier `Téléchargements` vers `%USERPROFILE%\Applications`, extrayez-la puis lancez `install.cmd` depuis ce dossier.
- **Erreur `407` dans Ubuntu alors que `sudo apt-get update` fonctionne :** D’anciennes lignes `export HTTP_PROXY=...` ou `HTTPS_PROXY=...` dans `~/.bashrc` ou `~/.profile` écrasent probablement `/etc/environment`. Vérifiez avec `env | grep -i proxy`, supprimez ces anciennes lignes dans votre profil utilisateur, puis ouvrez un nouveau terminal Ubuntu.
- **Hors VPN :** Par défaut, `pacgate` bloque les requêtes lorsque le fichier PAC d’entreprise est injoignable (mode sécurisé *fail-closed*). Reconnectez votre VPN pour rétablir l’accès sans redémarrer WSL2 ni `pacgate`.
- **Port 3128 déjà utilisé :** Si un autre programme occupe déjà le port `3128`, `pacgate install` s’arrête avant de modifier votre poste. Arrêtez cet autre programme ou choisissez un autre port avec `install.cmd --port 8118` (si la stratégie d’entreprise ne verrouille pas le port).
- **Consulter les journaux :** Ouvrez `%LOCALAPPDATA%\pacgate\logs\pacgate.log`. Ce journal affiche les routes choisies (`PROXY` ou `DIRECT`) et les codes de réponse, sans jamais enregistrer de jeton Kerberos, de cookie ni de paramètre d’URL.
- **Documentation complète :** Consultez le [dépôt officiel pacgate](https://github.com/shangrila-labs/pacgate), la [matrice de conformité ANSSI](https://github.com/shangrila-labs/pacgate/blob/main/docs/security-anssi.md) et le [guide de déploiement Bercy](https://github.com/shangrila-labs/pacgate/blob/main/docs/bercy-deployment.md).

---

✨ Contenu partiellement généré par une IA et vérifié par un agent.
