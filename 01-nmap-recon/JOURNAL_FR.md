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

📸 `2.8-avant.png`, `2.8-apres.png`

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

## 5. Ce que j'ai appris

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
8. **Kali en détail :** `/usr/bin/nmap` est un script, et le vrai binaire a des *capabilities* réseau. C'est pour ça que Nmap marche sans `sudo`.

## 6. État final du lab

- Toutes les modifications ont été **annulées** :
  - règles `iptables` supprimées ;
  - alias `eth0:1` supprimé ;
  - configuration Apache restaurée ;
  - serveur Python arrêté.
- Les snapshots « 2.9 terminé » ont été pris sur Kali et sur Metasploitable.
- **Prochaine étape :** commande 3 et la suite du domaine Reconnaissance.
