# Journal de lab — Module 01 : reconnaissance réseau avec Nmap

**Auteur :** Kofi M. Edi · **Période :** décembre 2026 · **Rapport professionnel (anglais) :** [README.md](README.md)

Ce journal raconte le travail **tel qu'il s'est réellement passé** : les commandes, les résultats, mais aussi les **erreurs et leurs corrections**. Les erreurs font partie de l'apprentissage. Les documenter, c'est ce que fait un analyste rigoureux.

---

## 1. Environnement

| Élément | Configuration |
|---|---|
| Hyperviseur | VirtualBox sur un PC Windows |
| Réseau du lab | Réseau privé hôte (*host-only*) `10.10.10.0/24`, DHCP désactivé, carte de l'hôte en `10.10.10.1` |
| Kali Linux 2026.3 | `eth1` = `10.10.10.5` (connexion « Wired connection 2 »). La carte NAT `eth0` est **déconnectée** pendant les exercices |
| Metasploitable2 | `eth0` = `10.10.10.10` en adresse fixe (`/etc/network/interfaces`) |
| Snapshots | « Lab Prêt », « Réseau OK », « Commande 1 terminée », « 2.8 terminé », « 2.9 terminé » |

**Règles que je me suis fixées :**

- identification **seulement**, aucune exploitation ;
- trafic limité au réseau du lab ;
- Claude reste sur l'hôte Windows et n'est **jamais** ouvert dans la VM Kali ;
- chaque modification de configuration est sauvegardée puis restaurée.

---

## 2. Mise en place : incidents et corrections

| Problème | Cause | Correction |
|---|---|---|
| `setup_labsh` introuvable, script lancé depuis `~` | Faute de frappe, mauvais dossier | `cd ~/Downloads` (avec espace et majuscule), puis `bash setup_lab.sh` |
| Le binaire `suspect` a été supprimé par `rm -f` | Commande tapée trop vite | Relancer `setup_lab.sh`, qui le recrée |
| Port 8080 « Address already in use » | Un serveur Python lancé par le script d'installation tournait encore | Trouvé avec `ss -tlpn`, arrêté avec `sudo kill <PID>` (le script a été corrigé ensuite) |
| `nmcli` ne trouvait pas la connexion | Il faut écrire le nom exact, avec la majuscule : « Wired connection 2 » | Nom exact utilisé |
| Onglet « Adapter 2 » impossible à cliquer | VM allumée ou en état sauvegardé | Éteindre la VM avant de changer le réseau |
| Archive Metasploitable téléchargée dans une VM | Mauvaise machine | Téléchargée de nouveau sur l'hôte Windows |
| `Ctrl+R` dans nano a ouvert « File to insert » | Mauvais raccourci | `Ctrl+C` pour annuler |

---

## 3. Commande 1 : découverte d'hôtes (exercices 1.1 à 1.9)

**Objectif :** trouver qui est vivant sur le réseau, et comprendre **comment** Nmap le sait.

**Commandes principales :**

```
sudo nmap -sn 10.10.10.0/24              # découverte d'hôtes, sans scan de ports
sudo nmap -sn -n 10.10.10.0/24           # sans résolution DNS
sudo nmap -sn -n --reason 10.10.10.0/24  # affiche la raison de chaque détection
nmap -sn --unprivileged 10.10.10.0/24    # comme un utilisateur sans privilèges
sudo nmap -sn -n --disable-arp-ping -PE 10.10.10.10   # ICMP seulement
sudo nmap -sn -n --disable-arp-ping -PS22,80,443 -PA80 10.10.10.10   # sondes TCP
sudo nmap -sn -n -oG - 10.10.10.0/24 | awk '/Up$/{print $2}' > auj.txt   # inventaire du jour
comm -13 hier.txt auj.txt                # hôtes apparus depuis hier
```

**Résultats :**

- **3 hôtes trouvés :**
  - `10.10.10.1` : l'hôte Windows, adresse MAC `0A:00:27:00:00:16`, administrée localement ;
  - `10.10.10.5` : Kali, détectée par `localhost-response` ;
  - `10.10.10.10` : Metasploitable, MAC `08:00:27:BE:A8:A0`, détectée par `arp-response`.
- **`-n` accélère le scan :** 2,04 s au lieu de 3,03 s.
- **Bloquer le ping ne cache pas une machine.** Avec une règle `iptables` qui supprime l'ICMP sur Metasploitable :
  - avec l'ARP (par défaut), l'hôte reste détecté ;
  - en ICMP seul, il apparaît « Host seems down » ;
  - avec des sondes TCP, il est de nouveau détecté (`received syn-ack ttl 64`).
- **Détection de changement :** `comm -13` a bien signalé le nouvel hôte `10.10.10.50`.

**Exercice 1.2, la surprise :** sans `sudo`, Nmap affichait quand même les adresses MAC. Mon enquête :

- `file /usr/bin/nmap` → c'est un **script sh** (un intermédiaire) ;
- `getcap /usr/lib/nmap/nmap` → `cap_net_raw,cap_net_admin,cap_net_bind_service=eip`.

Kali donne donc à Nmap les droits réseau nécessaires même sans `sudo`. Avec `--unprivileged`, seulement 2 hôtes sont trouvés et aucune MAC n'apparaît : le pare-feu Windows cache `10.10.10.1`.

**Erreurs et corrections :**

- `-oG-` sans espace → Nmap s'arrêtait. Correction : `-oG -`.
- L'inventaire de référence avait été enregistré dans `auj.txt` → `mv auj.txt hier.txt`.
- L'adresse de test `10.10.10.50` a été ajoutée **sur Kali** au lieu de Metasploitable (la détection a fonctionné quand même). Retirée ensuite avec `ifconfig eth0:1 down`, puis vérifiée avec `ip route get 10.10.10.10`.
- Le ping ne marchait plus : la règle ICMP avait été ajoutée **deux fois** mais supprimée **une seule fois**. Seconde suppression faite et vérifiée avec `iptables -L INPUT -n` (j'avais d'abord oublié l'espace dans `-L INPUT-n`).

---

## 4. Commande 2 : détection de versions (exercices 2.1 à 2.9)

Toutes les preuves sont dans `~/lab/notes/cmd2`, reproduit ici dans [`evidence/cmd2/`](evidence/cmd2/).

### 2.1 Inventaire des versions

```
sudo nmap -n -sV 10.10.10.10 | tee 2.1-versions.txt
```

- **`-sV`** interroge chaque port ouvert pour identifier le logiciel et sa version.
- **`tee`** affiche le résultat tout en l'enregistrant.

**Résultat :** **23 ports ouverts sur 1 000** en environ 13 s. On y trouve notamment vsftpd 2.3.4, OpenSSH 4.7p1, Apache 2.2.8, Samba 3.X-4.X, ProFTPD 1.3.1, MySQL 5.0.51a, PostgreSQL 8.3, UnrealIRCd, et un **« Metasploitable root shell » sur le port 1524**.

**Erreur :** fichier nommé `2.1-version.txt` → renommé avec `mv` en `2.1-versions.txt`.

📸 `2.1-versions.png`

### 2.2 Limiter les ports

`-p21,22,80` → 6,65 s. Le temps vient surtout des sondes de `-sV`, pas du nombre de ports.

**Erreur :** `tee 2.2 ports.txt` (avec un espace) a créé **deux fichiers**. Correction avec `mv` et `rm`.

📸 `2.2-ports.png`

### 2.3 Rechercher une faille connue

```
searchsploit vsftpd 2.3.4 | tee 2.3-vsftpd.txt
```

**Résultat :** « vsftpd 2.3.4 - Backdoor Command Execution » (entrées 49757 et 17491). C'est CVE-2011-2523 : une porte dérobée insérée dans l'archive officielle en juillet 2011 (attaque de la chaîne d'approvisionnement).

📸 `2.3-vsftpd.png`

### 2.4 Intensité de détection

- `--version-light` : 11,76 s ;
- `--version-all` : 12,07 s.

Le mode léger a **raté la version du port 111** et a **confondu NFS (2049) avec rpcbind**.

**Conclusion :** gagner 0,3 s ne vaut pas une erreur d'identification.

**Note :** sous zsh, `time` affiche deux blocs, un pour `nmap` et un pour `tee`.

📸 `2.4-light-vs-all.png`

### 2.5 Bannière manuelle

`nc` (avec `timeout`) sur le port 22 renvoie `SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1`, identique au résultat de Nmap. Le code de sortie **124** est le code normal de `timeout` quand il arrête la commande.

📸 `2.5-banniere.png`

### 2.6 Le nom d'un port ne prouve rien

- **Avant :** le port 31337 est `closed`, avec l'étiquette « Elite ». Cette étiquette vient seulement de la table `nmap-services`.
- J'ai lancé `python -m SimpleHTTPServer 31337` **sur Metasploitable**.
- **Après :** `open http SimpleHTTPServer 0.6 (Python 2.5.2)`.

Le serveur a été arrêté avec `Ctrl+C`. Le message `KeyboardInterrupt` qui s'affiche est normal.

**Erreur :** nom de fichier incorrect, corrigé en `2.6-port-31337.txt`.

📸 `2.6-port-31337.png`

### 2.7 Exploiter la sortie XML

`xmlstarlet` n'était pas installé, donc j'ai écrit un script Python, [`extract_xml.py`](evidence/cmd2/extract_xml.py). Il lit `2.7-scan.xml` et affiche, pour chaque port, son numéro, le produit et la version.

**Erreurs corrigées, une par une :**

1. `IndentationError` : chaque ligne avait 4 espaces en trop → `sed -i 's/^    //' extract_xml.py`.
2. Virgule manquante dans `service.get('version', '')`.
3. Faute de frappe `'porid'` → `'portid'`.

**Limite :** le champ `extrainfo` (par exemple « (Ubuntu) DAV/2 ») n'est pas encore extrait. C'est une amélioration possible.

📸 `2.7-extraction.png`

![Erreur d'indentation](screenshots/erreurs/2.7-erreur-indentation.png)
![Diagnostic avec cat -n](screenshots/erreurs/2.7-diagnostic-cat.png)

### 2.8 Durcir la bannière Apache, puis restaurer

**Avant :**

```
curl -sI http://10.10.10.10/
```

- `curl -sI` récupère seulement les en-têtes de la réponse.
- **Résultat :**
  - `Server: Apache/2.2.8 (Ubuntu) DAV/2`
  - `X-Powered-By: PHP/5.2.4-2ubuntu5.10`

**Modifications sur Metasploitable,** après avoir fait des sauvegardes `.bak` :

- `/etc/apache2/apache2.conf` :
  - ligne 212 : `ServerTokens Full` → `Prod` ;
  - ligne 222 : `ServerSignature On` → `Off`.
- `/etc/apache2/sites-available/default` :
  - ligne 53 : `ServerSignature On` → `Off`. Le réglage du site **remplace** le réglage global.
- Redémarrage : `sudo /etc/init.d/apache2 restart`.

**Après :**

- le serveur n'annonce plus que `Server: Apache` ;
- la page 404 ne contient plus de signature ;
- **mais** `X-Powered-By` révèle toujours la version de PHP, et Nmap l'affiche aussi. Il faudrait en plus `expose_php = Off`.

**Restauration :**

- les fichiers `.bak` ont été remis en place ;
- Apache a été redémarré ;
- les sauvegardes ont été supprimées (`ls *.bak` → « No such file or directory ») ;
- `curl` confirme de nouveau `Apache/2.2.8 (Ubuntu) DAV/2`.

**Erreurs et corrections :**

- Chemin mal tapé `/etc/apaches2/` → annulé.
- `grep serverTokens` ne trouvait rien à cause de la casse → `grep -i`.
- La sauvegarde de `apache2.conf` avait été oubliée → faite **avant** de modifier.
- Les résultats « après » ont d'abord été écrits dans les mauvais fichiers (`2.8-avant-txt`, `2.8-apres-txt`, avec un tiret à la place du point).
  - `cat x >> x` a échoué avec « input file is output file ».
  - Grâce à `&&`, le `rm` ne s'est pas exécuté : **aucune donnée perdue**.
  - Fusion finale avec `cat 2.8-apres-txt >> 2.8-apres.txt && rm 2.8-apres-txt`.
- **Leçon :** relire chaque commande rappelée avec la flèche du haut avant d'appuyer sur Entrée, et vérifier avec `grep` avant de supprimer une sauvegarde.

**Observation bonus :** l'en-tête `Date` montrait que l'horloge de Metasploitable a du retard (pas de NTP). Au 2.9, le retard atteignait environ 3 jours.

📸 `2.8-avant.png`, `2.8-apres.png`, `2.8-cible-modifications.png`, `2.8-cible-restauration.png`

![Erreur de chemin dans nano](screenshots/erreurs/2.8-erreur-chemin.png)
![Correction des fichiers mal nommés](screenshots/erreurs/2.8-correction-fichiers.png)

### 2.9 Mini-rapport : de la version au risque

**Étape 1 : préciser les versions**

```
sudo nmap -n -sV -p445 --script smb-os-discovery 10.10.10.10 | tee 2.9-samba.txt
sudo nmap -n -sV -p6667 --script irc-info 10.10.10.10 | tee 2.9-irc.txt
```

- **Samba :** `Samba 3.0.20-Debian`. J'ai ajouté `-sV` de moi-même, ce qui a aussi précisé la ligne VERSION.
- **IRC :** le script n'a **rien** renvoyé. Cause probable : le serveur tente de résoudre le nom du client, et le lab n'a pas de DNS.

**Solution :** une conversation IRC manuelle.

```
(echo "NICK edilab"; echo "USER edilab 0 * :lab"; sleep 10; echo "VERSION"; sleep 3; echo "QUIT") | timeout 60 nc -n 10.10.10.10 6667 | tee 2.9-irc-version.txt
```

- Le serveur répond `Couldn't resolve your hostname`, ce qui **confirme le diagnostic**.
- La version `Unreal3.2.8.1` apparaît **deux fois** : dans la réponse 002 (accueil) et dans la réponse 351 (à la commande VERSION).

📸 `2.9-versions-precises.png`, `2.9-irc-version.png`

**Étape 2 : chercher les failles connues**

```
searchsploit samba 3.0.20
searchsploit unrealircd 3.2.8.1
searchsploit proftpd 1.3.1
grep -i "cve" /usr/share/exploitdb/exploits/unix/remote/16320.rb
grep -i "cve" /usr/share/exploitdb/exploits/linux/remote/16922.rb
```

- **Samba :** `3.0.20 < 3.0.25rc3 - 'Username' map script` ✅.
  - **Piège :** `< 3.0.20 - Remote Heap Overflow` ne concerne **pas** la 3.0.20, car `<` veut dire « strictement avant ».
- **UnrealIRCd :** `Backdoor Command Execution` ✅.
- **ProFTPD :** `No Results`. Mais **« aucun résultat » ne veut pas dire « aucune faille »** : searchsploit cherche dans les titres, pas dans les plages de versions.
- Les modules eux-mêmes donnent les CVE : `CVE-2007-2447` (avec le lien vers l'avis officiel de Samba) et `CVE-2010-2075`.

📸 `2.9-searchsploit.png`, `2.9-cve-references.png`

**Étape 3 : vérifier sur NVD (depuis l'hôte Windows)**

| CVE | Ce que dit la source | Conclusion |
|---|---|---|
| CVE-2011-2523 (vsftpd) | 2.3.4 **téléchargée entre le 30/06 et le 03/07/2011**. Porte dérobée sur le port 6200. CVSS 3.1 : **9.8 Critique** | S'applique (la version correspond à la copie piégée) |
| CVE-2007-2447 (Samba) | De 3.0.0 à 3.0.25rc3, **si l'option `username map script` est active**. CVSS 2.0 : **6.0** | S'applique. **Configuration vérifiée** sur la cible |
| CVE-2010-2075 (UnrealIRCd) | 3.2.8.1 **provenant de certains miroirs, de novembre 2009 à juin 2010**. CVSS 2.0 : **7.5** | S'applique (même nuance que vsftpd) |
| CVE-2011-3192 (Apache) | De 2.2.x à 2.2.19. Déni de service par l'en-tête `Range` (« Apache Killer »). CVSS 2.0 : **7.8** | S'applique |
| CVE-2010-4221 (ProFTPD) | NVD : « avant 1.3.3c », CVSS **10.0**. **Debian : introduite dans la 1.3.2rc3** | **Ne s'applique PAS. Faux positif évité** |

**Vérification de la condition Samba,** sur la console Metasploitable :

```
grep -i "username map" /etc/samba/smb.conf
username map script = /etc/samba/scripts/mapusers.sh
```

📸 `2.9-nvd-vsftpd.png`, `2.9-nvd-vsftpd-versions.png`, `2.9-nvd-samba.png`, `2.9-samba-config.png`, `2.9-nvd-unreal.png`, `2.9-nvd-apache.png`, `2.9-nvd-proftpd.png`, `2.9-debian-proftpd.png`

**Classement final (risque réel, pas seulement le score CVSS) :**

1. **1524 bindshell** : shell root sans mot de passe. **Pas de CVE**, mais c'est le pire risque.
2. vsftpd 2.3.4 : porte dérobée.
3. UnrealIRCd 3.2.8.1 : porte dérobée.
4. Samba 3.0.20 : exécution de commandes. Score de 6.0 seulement, mais un exploit public existe et la configuration est confirmée.
5. Apache 2.2.8 : déni de service.
6. telnet et r-services : mots de passe en clair.
7. Bases de données, VNC, X11, NFS, RMI, AJP : services exposés.
8. ProFTPD 1.3.1 : obsolète, mais CVE-2010-4221 non applicable.

---

## 5. Commande 3 : détection du système d'exploitation (exercices 3.1 à 3.9)

Les preuves sont dans [`evidence/cmd3/`](evidence/cmd3/). Les exercices prévus pour `srv-web` (non installé) ont été faits sur Metasploitable2. Sur Kali, l'interface du lab est `eth1`.

### 3.1 Détecter l'OS avec `-O`

```
sudo nmap -n -O 10.10.10.10 | tee 3.1-os.txt
```
- **`-O`** envoie des paquets spéciaux et compare les réponses à une base d'**empreintes** de systèmes.

**Résultat :** **« No exact OS matches for host »**, suivi de l'empreinte brute. Je m'attendais à « Linux 2.6.x ». Mais l'empreinte se lit quand même :

| Indice | Valeur | Interprétation |
|---|---|---|
| `T=40` | 0x40 = **64** | TTL initial de Linux/Unix |
| `W=16A0` | **5792** | fenêtre TCP typique de Linux 2.6 |
| `O=M5B4ST11NW5` | MSS 1460, SACK, horodatage | options TCP classiques de Linux |

**Observation :** sans `-sV`, les noms de services sont des **étiquettes du tableau de Nmap** : 1524 `ingreslock` (en réalité le bindshell root), 2121 `ccproxy-ftp` (ProFTPD), 8180 `unknown` (Tomcat).

📸 `3.1-os-1.png`, `3.1-os-2.png`

### 3.7 Forcer une hypothèse

```
sudo nmap -n -O --osscan-guess 10.10.10.10 | tee 3.7-osscan-guess.txt
```
**Résultat :** `Running (JUST GUESSING): Linux 2.6.X|2.4.X (97%)` et `Aggressive OS guesses: Linux 2.6.9 - 2.6.33 (97%)…`. Nmap précise lui-même : `test conditions non-ideal`.

Des routeurs, caméras et commutateurs (Linksys, AXIS, ExtremeXOS) apparaissent à 93-96 %, parce qu'ils fonctionnent **aussi** sous Linux. `-O` donne la **famille**, pas l'appareil.

📸 `3.7-osscan-guess.png`

### Vérité terrain

Sur la console Metasploitable : `uname -a` → **`Linux metasploitable 2.6.24-16-server … 2008 i686 GNU/Linux`**.

- 2.6.24 est bien dans la plage 2.6.9 - 2.6.33 : l'hypothèse de Nmap était **juste**.
- Nmap ne pouvait savoir ni la version exacte, ni l'architecture **32 bits** (`i686`), ni l'âge du noyau (**2008**, sans correctifs depuis des années).
- Au passage : `sudo power off` a échoué (`command not found`). Sur Metasploitable, on éteint avec **`sudo halt`**.

📸 `3.1-verite-terrain.png`

### 3.3 Le TTL d'un simple ping

```
ping -c 2 10.10.10.10 | tee 3.3-ttl.txt
```
**Résultat :** `ttl=64` → Linux/Unix (Windows part de 128). J'ai tapé `-c 2` au lieu de `-c 1` : sans conséquence.

📸 `3.3-ttl.png`

### 3.4 Combiner `-O` et `-sV`

```
sudo nmap -n -O -sV 10.10.10.10 | tee 3.4-os-sv.txt
```
**Résultat :** `-O` dit Linux 2.6 (97 %), et **`-sV`**, par les bannières, donne `Service Info: … OSs: Unix, Linux`. Deux sources **indépendantes** qui concordent : c'est le **recoupement**. Le scan prend 18,41 s, contre environ 12 s pour `-O` seul.

Cette fois, Nmap a affiché directement ses hypothèses, alors qu'au 3.1 il n'avait donné que l'empreinte brute. Le résultat **varie d'un scan à l'autre** à cause du minutage : il faut lancer le scan plusieurs fois.

📸 `3.4-os-sv-1.png`, `3.4-os-sv-2.png`

### 3.5 `-O` sans `sudo`

**Erreurs, puis corrections :**

| Tentative | Problème | Correction |
|---|---|---|
| test « sans sudo » | lancé **avec** `sudo` (flèche du haut) : le test ne prouvait rien | relancé **sans** `sudo` |
| `--unprivilaged` | faute de frappe → `unrecognized option`, fichier vide créé | `--unprivileged`, fichier vide supprimé avec `rm` |
| `… --unprivileged … \| tee` | fichier **vide** : le message d'erreur part sur **stderr**, que `\|` ne transmet pas | ajout de **`2>&1`** |

**Résultats :**
- `nmap -n -O` **sans `sudo`** → **fonctionne** sur Kali ;
- `nmap -n -O --unprivileged 10.10.10.10 2>&1 | tee 3.5-unprivileged.txt` → `TCP/IP fingerprinting (for OS scan) requires root privileges. QUITTING!`

**Pourquoi :** `cat /usr/bin/nmap` montre le script de Kali. Si l'utilisateur n'est pas root (`id -u` ≠ 0), il ajoute **`--privileged`**. Le vrai binaire a les *capabilities* réseau (vu au 1.2), donc la détection d'OS fonctionne sans `sudo`.

📸 `3.5-sans-sudo.png`, `3.5-script-nmap.png`, `3.5-stderr.png`

![Test lancé par erreur avec sudo](screenshots/erreurs/3.5-sudo-oublie.png)
![Faute de frappe dans l'option](screenshots/erreurs/3.5-faute-frappe.png)

### 3.6 Un pare-feu perturbe la détection

Sur Metasploitable (après un snapshot « avant 3.6 ») :
```
sudo iptables -A INPUT -i lo -j ACCEPT
sudo iptables -A INPUT -p tcp --dport 22 -j ACCEPT
sudo iptables -A INPUT -j DROP
```
**Piège de lecture :** `iptables -L -n` affiche la règle 1 comme `ACCEPT all 0.0.0.0/0`, comme si tout était accepté. **`-v`** montre la colonne `in` = **`lo`** : la règle ne concerne que le trafic interne.

Dans Kali : `sudo nmap -n -O 10.10.10.10 2>&1 | tee 3.6-os-pare-feu.txt`

| | Sans pare-feu | Avec pare-feu |
|---|---|---|
| Ports | 23 ouverts, 977 fermés | 1 ouvert, **999 filtrés** |
| Avertissement | — | `could not find at least 1 open and 1 closed port` |
| Meilleure hypothèse | 97 % | **93 %**, avec des téléphones et des routeurs |
| Durée | ~12 s | 10,31 s |

J'avais prédit un scan plus long : **faux**. Sur un réseau local, la latence est minuscule et Nmap teste les ports filtrés en parallèle.

**Vue du défenseur :** le compteur de la règle DROP affiche **2 078 paquets** pour un seul scan, soit environ deux par port (Nmap renvoie sa sonde quand il n'a pas de réponse). C'est la signature d'un scan.

**Nettoyage :** `sudo iptables -F INPUT`, puis `-L INPUT -n` → aucune règle. Dans Kali, le ping répond et les ports 21, 22 et 80 sont de nouveau `open`.

📸 `3.6-pare-feu.png`, `3.6-os-pare-feu.png`, `3.6-compteurs.png`, `3.6-nettoyage.png`, `3.6-regles-vides.png`

### 3.8 Voir les paquets anormaux avec tcpdump

Terminal 1 : `sudo tcpdump -i eth1 -nn host 10.10.10.10 -w 3.8-os.pcap`. Terminal 2 : `sudo nmap -n -O 10.10.10.10`. Puis **Ctrl + C** dans le terminal 1 → **2 125 paquets capturés, 0 perdu**.

Lecture du fichier avec des filtres :

| Filtre | Résultat | Test de Nmap |
|---|---|---|
| `'tcp[tcpflags] == 0'` | 8 × `Flags [none]` vers le port 21 | **T2** : Linux ne répond pas, Nmap renvoie |
| `'tcp[tcpflags] & (tcp-fin\|tcp-push\|tcp-urg) == …'` | 2 × `[FSPU]` vers 21, 2 × `[FPU]` vers le port 1 (fermé) | **T3** et **T7** |
| `'udp or icmp'` | UDP de 300 octets vers 33357 → `ICMP port unreachable` ; pings de 128 et 158 octets | **U1** et **IE** |

**Observations :**
- tout apparaît **deux fois** : Nmap a relancé ses tests faute de correspondance exacte ;
- les options TCP sont **artificielles** : `mss 265`, `TS val 4294967295` (la valeur maximale sur 32 bits). C'est une **signature de Nmap** ;
- deux paquets UDP/138 à 12:09, après le scan : ce sont des annonces **NetBIOS** de Samba, du **bruit de fond**.

📸 `3.8-capture-1.png`, `3.8-capture-2.png`, `3.8-capture-bilan.png`, `3.8-paquets-anormaux-1.png`, `3.8-paquets-anormaux-2.png`

### 3.9 Écrire et tester des règles Suricata

1. Suricata n'était pas installé. **Reconnexion contrôlée** de la carte NAT (`sudo nmcli device connect eth0`), installation (`sudo apt update && sudo apt install -y suricata`, version **8.0.8**), puis **déconnexion immédiate** (`sudo nmcli device disconnect eth0` et câble virtuel décoché). Après la déconnexion, `eth0` reste `UP` mais **sans adresse IP** ; une fois le câble décoché, elle passe en `DOWN`. Je n'ai **pas** lancé la mise à jour des 1 378 paquets proposés, pour garder le lab stable.
2. Trois règles dans `3.9-nmap-os.rules` : `flags:0` (NULL), `flags:FPU` (exactement FIN+PSH+URG), `flags:+SF` (SYN et FIN, plus d'autres drapeaux possibles). Numéros `sid` à partir de 1 000 000, réservés aux règles personnelles.
3. Test **hors ligne** sur la capture :
   ```
   sudo suricata -r 3.8-os.pcap -S 3.9-nmap-os.rules -k none -l suricata-log
   ```
   `-k none` désactive la vérification des sommes de contrôle, **par précaution** : sur la machine émettrice, elles peuvent paraître fausses. **Correction après vérification :** le journal de Suricata indique `No packets with invalid checksum, assuming checksum offloading is NOT used`. La précaution n'était donc **pas nécessaire** pour cette capture. Le même journal confirme `3 rules successfully loaded, 0 rules failed` et un traitement en 0,071 s.

| Règle | Ma prédiction (d'après tcpdump) | Alertes |
|---|---|---|
| 1000001 NULL | 8 | **8** |
| 1000002 FPU | 2 | **2** |
| 1000003 SYN+FIN | 2 | **2** |

**12 alertes sur 2 125 paquets, exactement comme prévu, sans aucune fausse alerte.**

Note d'affichage : la police du terminal affiche `->` sous forme de flèche `→`. Dans le fichier, ce sont bien deux caractères.

📸 `3.9-nat-connecte.png`, `3.9-suricata-installe-1.png`, `3.9-suricata-installe-2.png`, `3.9-regles.png`, `3.9-nat-deconnecte.png`, `3.9-alertes.png`, `3.9-synthese-isolation.png`

---

## 6. Commandes 4 à 7 : couverture complète, UDP, triage et surveillance

**Changement de stratégie.** Avec 140 commandes au programme, j'ai choisi de **prioriser les domaines utiles à un poste d'analyste SOC** (trafic réseau, journaux, threat hunting) et de faire les autres commandes en version **essentielle** : les 3 ou 4 exercices les plus formateurs, dont un tourné vers la défense. Les commandes 4 à 7 sont les premières faites dans ce format. Preuves : [`evidence/cmd4/`](evidence/cmd4/), [`evidence/cmd5/`](evidence/cmd5/), [`evidence/cmd6-7/`](evidence/cmd6-7/).

### Commande 4 : `nmap -p-`, les 65 535 ports TCP

**4.1.** `time sudo nmap -n -p- 10.10.10.10 | tee 4.1-tous-ports.txt` → **30 ports ouverts** en **18,06 s** (65 505 fermés, aucun filtré). `time` affichait 21,11 s, parce qu'il compte aussi la saisie du mot de passe `sudo`.

**4.2.** Comparaison automatique avec le scan par défaut du 2.1 :
```
grep '/tcp.*open' ~/lab/notes/cmd2/2.1-versions.txt | cut -d/ -f1 | sort > 4.2-defaut.txt
grep '/tcp.*open' 4.1-tous-ports.txt | cut -d/ -f1 | sort > 4.2-tous.txt
comm -13 4.2-defaut.txt 4.2-tous.txt | tee 4.2-nouveaux.txt
```
**Erreur instructive :** une commande mal tapée (`cut -d /-f1`) visait par erreur `> 4.2-defaut.txt`. `cut` a échoué, mais **`>` avait déjà vidé le fichier** : `wc -l` affichait 0, et `comm` déclarait les 30 ports « nouveaux ». Après avoir recréé le fichier : **23, 30 et 7**. Les 7 ports invisibles au scan par défaut sont 3632, 6697, 8787, 39159, 39803, 52959 et 57196.

![Fichier écrasé par >](screenshots/erreurs/4.2-fichier-ecrase-2.png)

**4.9, le scan en deux temps** (la méthode d'audit réelle) :
1. `sudo nmap -n -p- -T4 --min-rate 5000` → les mêmes 30 ports en 15,87 s (gain modeste sur un réseau local) ;
2. `ports=$(grep '/tcp.*open' 4.9-etape1.txt | cut -d/ -f1 | paste -sd,)` → une ligne de 30 ports séparés par des virgules ;
3. `sudo nmap -n -sV -sC -p$ports 10.10.10.10` → 137 s.

| Port | Étiquette | Vrai service |
|---|---|---|
| 3632 | distccd | distccd v1 (GNU 4.2.4, Ubuntu) |
| **6697** | ircs-u | **UnrealIRCd** : le serveur IRC piégé, sur un **second port** |
| 8787 | msgsrvr | **Ruby DRb RMI** (l'étiquette était fausse) |
| 39159, 52959, 57196 | unknown | status, mountd, nlockmgr : services RPC de NFS, ports **dynamiques** (confirmés par `rpcinfo`) |
| 39803 | unknown | java-rmi |

`-sC` a ajouté : **FTP anonyme autorisé**, **SSLv2** avec des chiffrements cassés sur le port 25, certificat **expiré depuis 2010** (nommé `ubuntu804-base`, ce qui confirme Ubuntu 8.04), **signature SMB désactivée**, **`VRFY`** activé, clé SSH **DSA**, version de BIND révélée.

**Correction d'un constat :** l'horloge de Metasploitable était **à l'heure** (`ssl-date: -1s`). Le retard de 3 puis 10 jours observé avant venait **probablement** des restaurations d'état de la VM, pas d'un défaut permanent.

### Commande 5 : `nmap -sU`, l'UDP

| Exercice | Commande | Résultat |
|---|---|---|
| 5.1 | `-sU --top-ports 20` | 53 et 137 `open`, 69 et 138 `open\|filtered`, 16 `closed`, en **22,4 s**, soit plus longtemps que les 65 535 ports TCP |
| 5.4 | `-sU -sV -p53,69,137,138` | 53 = BIND 9.4.2 ; 137 = NetBIOS « Microsoft Windows » ; 69 et 138 restent `open\|filtered` (106,5 s) |
| 5.7 | `-sU -v --top-ports 100` | 107,4 s ; Nmap ralentit jusqu'à 800 ms entre les sondes (`11 out of 11 dropped probes`) |

- **Vérité terrain :** `sudo netstat -ulnp` **sur Metasploitable** montre `xinetd` sur le port 69 et `nmbd` sur le 138. Les deux ports incertains étaient **ouverts**. **Erreur :** j'avais d'abord lancé `netstat` dans **Kali** (liste vide). Il faut toujours vérifier **sur quelle machine** on tape.
- **La contradiction « OS: Windows »** vient de Samba, qui imite Windows. Toutes les autres preuves disent Linux : on l'écarte.
- **La lenteur** s'explique par la limitation ICMP du noyau : `cat /proc/sys/net/ipv4/icmp_ratelimit` → **100**. Je m'attendais à 250 ou 1 000.
- BIND écoute aussi en **IPv6** (`udp6 :::53`), ce qu'un scan IPv4 ne voit pas.

![Erreur : netstat lancé sur la mauvaise machine](screenshots/erreurs/5.4-mauvaise-machine.png)

### Commande 6 : `--top-ports`, le triage

- `sudo nmap -n -F` (top 100) : **18 ports en 0,24 s**, contre 30 en 18 s pour `-p-`. Les **12 ports ratés** comprennent **le 1524** (shell root, risque n°1) et **les 6667 et 6697** (IRC piégé, risque n°3).
- `grep -w -e 1524/tcp … /usr/share/nmap/nmap-services` : fréquence de 0,000276 pour le 1524, contre 0,484 pour le port 80 (environ 1 750 fois plus rare). Le 6697 et le 8787 sont à 0,000000.
- **Stratégie retenue :** `-sn`, puis `--top-ports 100` sur les machines vivantes, puis `-p-` et `-sV -sC` sur les serveurs critiques.

### Commande 7 : `--open`, des rapports lisibles et la surveillance

- `sudo nmap -n --open --reason 10.10.10.0/24` : 3 machines vivantes, mais **seule Metasploitable** apparaît. Mon PC et Kali n'ont aucun port ouvert. REASON = `syn-ack ttl 64`. Rapport de 31 lignes au lieu de 42. J'avais tapé `10.10.10.10/24` : c'est le même réseau que `10.10.10.0/24`, mais la deuxième forme est la forme correcte.
- **`ndiff`** : un scan de référence `-p- --open -oX`, puis `nc -l -p 5555 &` **sur Metasploitable**, puis un nouveau scan. `ndiff` a affiché **`+5555/tcp open personal-agent`**, et rien d'autre. Nettoyage : `kill %1` (netcat quitte avec `Exit 1`), puis `netstat -tlnp | grep 5555` ne renvoie plus rien.

📸 Captures : `4.1-tous-ports-1/2`, `4.2-comparaison`, `4.9-etape1-1/2`, `4.9-variable`, `4.9-etape2-1` à `-4`, `5.1-udp-top20-1/2`, `5.4-udp-sv`, `5.4-verite-terrain`, `5.7-udp-top100`, `5.7-icmp-ratelimit`, `6.A-triage-1/2`, `6.B-frequences`, `7.A-sans-open`, `7.A-open`, `7.B-ndiff-1` à `-3`, `7.B-nettoyage`.

---

## 7. Ce que j'ai appris

1. **Une version n'est pas une preuve.** Il faut vérifier trois choses :
   - la **période de compromission** (vsftpd, UnrealIRCd) ;
   - la **configuration nécessaire** (Samba) ;
   - la version **où le bug est apparu** (ProFTPD).
2. **Lire les symboles :** `<` exclut la version cherchée. « Before X » ne donne que la version corrigée, pas la première version touchée.
3. **Le score CVSS n'est pas le risque.** Il faut aussi regarder l'exploit public, l'authentification nécessaire et l'exposition.
4. **Le pire problème n'avait pas de CVE.** La revue de configuration compte autant que la recherche de failles.
5. **Un outil peut échouer en silence.** Dans ce cas, je parle moi-même le protocole (IRC avec `nc`).
6. **Un durcissement doit être vérifié de bout en bout :** le réglage du site remplace le réglage global, et PHP révèle sa version séparément.
7. **Discipline :**
   - sauvegarder avant de modifier ;
   - vérifier avant de supprimer ;
   - nommer les fichiers de façon cohérente ;
   - relire avant d'appuyer sur Entrée.
8. **Kali en détail :** `/usr/bin/nmap` est un script qui ajoute `--privileged`, et le vrai binaire a des *capabilities* réseau. C'est pour ça que Nmap marche sans `sudo`, même pour `-O`.
9. **La détection d'OS est une hypothèse.** Il faut lire l'empreinte, recouper (TTL, bannières), répéter le scan et vérifier sur la machine quand c'est possible.
10. **Un pare-feu dégrade la détection**, et ses compteurs DROP révèlent le scan au défenseur.
11. **Les erreurs passent par stderr** : `2>&1` pour les garder comme preuve.
12. **Une bonne règle de détection naît de l'observation.** Regarder d'abord le trafic d'attaque, écrire des règles sur ce qu'un trafic légitime ne contient jamais, et **prédire le nombre d'alertes avant de lancer la règle**.
13. **Le scan par défaut ne voit qu'environ 1,5 % des ports TCP.** Les services cachés n'apparaissent qu'avec `-p-`, et le scan en deux temps le rend rapide.
14. **`open|filtered` ne veut pas dire « probablement fermé ».** Les deux ports UDP incertains étaient ouverts : il faut vérifier sur la machine.
15. **Un triage est un outil de vitesse, pas un verdict** : le top 100 a raté deux des trois risques critiques.
16. **`>` vide le fichier avant même que la commande s'exécute.** Relire le nom du fichier après `>`.
17. **Toujours vérifier sur quelle machine on tape.**
18. **`ndiff` entre deux scans XML** détecte toute nouvelle exposition : la base d'une surveillance simple.

## 8. État final du lab

- Toutes les modifications ont été **annulées** :
  - règles `iptables` supprimées ;
  - alias `eth0:1` supprimé ;
  - configuration Apache restaurée ;
  - serveur Python arrêté.
- Après la commande 3 : règles `iptables` de Metasploitable supprimées, Suricata installé sur Kali (non lancé en service), carte NAT de Kali **déconnectée** (`eth0 DOWN`).
- Après la commande 7 : le netcat de test (port 5555) est arrêté et son absence vérifiée ; aucune autre modification de la cible.
- Snapshots pris : « 2.9 terminé », « avant 3.6 », « Commande 3 terminée », « Commande 4 terminée », « Commande 5 terminée », « Commandes 4-7 terminées ».
- **Prochaine étape :** commande 8 (`nmap --traceroute`).
