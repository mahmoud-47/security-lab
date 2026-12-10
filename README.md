# Chasse aux menaces avec Wazuh : laboratoire, thèmes 1 à 5

**Auteure :** Khady Diouf
**Cours :** 420-SUR-OS Surveillance des réseaux, automne 2026
**Date de réalisation :** 10 décembre 2026

La chasse aux menaces consiste à **rechercher activement un adversaire déjà présent**, plutôt que d'attendre qu'une alerte se déclenche. Ce dépôt présente cinq capacités de chasse de Wazuh. Pour chacune, on trouve la configuration réalisée, les commandes exécutées avec leur sortie réelle, les captures d'écran et l'analyse des résultats.

---

## Table des matières
- [Environnement du laboratoire](#environnement-du-laboratoire)
- [Thème 1 : Visibilité complète](#thème-1--visibilité-complète)
- [Thème 2 : Analyse et conservation des journaux](#thème-2--analyse-et-conservation-des-journaux)
- [Thème 3 : Correspondance avec MITRE ATT&CK](#thème-3--correspondance-avec-mitre-attck)
- [Thème 4 : Renseignement sur les menaces](#thème-4--renseignement-sur-les-menaces)
- [Thème 5 : Jeux de règles sur mesure](#thème-5--jeux-de-règles-sur-mesure)
- [Fichiers de configuration](#fichiers-de-configuration)
- [Références](#références)

---

## Environnement du laboratoire

| Composant | Rôle | Détail |
|---|---|---|
| `wazuh.manager` | Serveur Wazuh tout-en-un | Wazuh 4.14.11 : gestionnaire, indexeur et tableau de bord |
| `khady-diouf` | Agent Linux (cible) | Ubuntu 24.04, agent Wazuh 4.14.11, ID 001, IP 172.22.0.5 ; utilisatrice `khady` |
| `attaquant` | Machine de l'attaquant | Ubuntu 24.04, IP 172.22.0.6, outil `sshpass` |

Toutes les machines sont des conteneurs Docker reliés par un réseau isolé : aucune attaque n'a visé le réseau du collège ni Internet. Sur le serveur, l'invite du shell est `bash-5.2#`, car le conteneur Wazuh ne définit pas d'invite personnalisée.

**Parcours d'un événement dans Wazuh :**
```
Agent khady-diouf                         Serveur Wazuh
 logcollector (auth.log, syslog)  ──1514/TCP──►  remoted ─► analysisd (décodeurs + règles)
 syscheck (intégrité des fichiers)                              │
                                                  alerts.json / archives.json
                                                                │ Filebeat
                                                  wazuh-indexer (OpenSearch) ─► tableau de bord
```

L'agent est bien enregistré et actif :

![Agent khady-diouf actif](captures/00-agents.png)

---

## Thème 1 : Visibilité complète

**Objectif :** montrer comment une activité suspecte sur un poste remonte jusqu'à une alerte, puis identifier les angles morts.

**Hypothèse de chasse :** *Si l'attaquant utilise **T1110.001 (Password Guessing)** puis **T1136.001 (Create Local Account)**, alors nous devrions observer des échecs SSH répétés suivis d'une création de compte, dans `/var/log/auth.log` de l'agent.*

### Étape 1 : Ajouter la source de journaux (configuration centralisée)
**Machine :** serveur Wazuh, fichier `/var/ossec/etc/shared/default/agent.conf`

Par défaut, l'agent Ubuntu 24.04 ne lit que `journald`. On lui ajoute `auth.log` et `syslog`. Ce fichier est **transmis automatiquement** à tous les agents du groupe `default`.
```xml
<agent_config os="Linux">
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/auth.log</location>
  </localfile>
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/syslog</location>
  </localfile>
</agent_config>
```
```
bash-5.2# /var/ossec/bin/verify-agent-conf
verify-agent-conf: Verifying [etc/shared/default/agent.conf]
verify-agent-conf: OK
```
**Explication :** `verify-agent-conf` vérifie la syntaxe avant le déploiement. Environ une minute plus tard, le journal de l'agent confirme que la nouvelle source est lue : `wazuh-logcollector: INFO: (1950): Analyzing file: '/var/log/auth.log'`.

### Étape 2 : Attaque par force brute SSH
**Machine :** `attaquant`
```bash
for i in 1 2 3 4 5 6 7 8; do sshpass -p "mauvais$i" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=3 khady@khady-diouf true; done
```
**Sortie :**
```
Permission denied, please try again.
Permission denied, please try again.
(… 8 fois au total)
```
![Attaque SSH](captures/theme01/01-attaque-ssh.png)

**Explication :** huit mots de passe erronés sont essayés en quelques secondes contre le compte `khady`, ce qui simule la technique T1110.001.

### Étape 3 : Création d'un compte de persistance
**Machine :** `khady-diouf`
```bash
useradd -m support-tmp && echo "support-tmp:P@ss123" | chpasswd && id support-tmp
tail -4 /var/log/auth.log
```
**Sortie :**
```
uid=1002(support-tmp) gid=1002(support-tmp) groups=1002(support-tmp)
2026-12-10T20:38:18.765810+00:00 khady-diouf sshd[7757]: Connection closed by authenticating user khady 172.22.0.6 port 40870 [preauth]
2026-12-10T20:40:36.597257+00:00 khady-diouf useradd[7784]: new group: name=support-tmp, GID=1002
2026-12-10T20:40:36.597498+00:00 khady-diouf useradd[7784]: new user: name=support-tmp, UID=1002, GID=1002, home=/home/support-tmp, shell=/bin/sh, from=/dev/pts/0
2026-12-10T20:40:36.671917+00:00 khady-diouf chpasswd[7793]: pam_unix(chpasswd:chauthtok): password changed for support-tmp
```
![Création de compte](captures/theme01/02-creation-compte.png)

**Explication :** `auth.log` contient à la fois les traces de l'attaque SSH (IP 172.22.0.6) et celles de la création du compte, soit exactement les traces annoncées par l'hypothèse.

### Étape 4 : Vérification dans le tableau de bord
**Où :** *Threat Hunting → Events*, requête `agent.name:khady-diouf and rule.id:(5763 or 5760 or 5902 or 5551)`

![Alertes dans le tableau de bord](captures/theme01/03-alertes-dashboard.png)

**Explication :** l'activité a déclenché quatre types d'alertes.

| Règle | Niveau | Signification | ATT&CK |
|---|---|---|---|
| 5760 | 5 | Échec d'authentification sshd (×7) | T1110.001, T1021.004 |
| 5551 | 10 | Échecs PAM multiples en peu de temps | T1110 |
| 5763 | 10 | Force brute sshd | T1110 |
| 5902 | 8 | Nouvel utilisateur ajouté | T1136 |

**Conclusion :** l'hypothèse est **confirmée**. Sur un poste Windows, la même action déclencherait les règles 60122 / 60204 (échecs de connexion, événement 4625) et 60109 (compte créé, événement 4720). La configuration Windows est dans [`config/agent-windows.md`](config/agent-windows.md).

### Angles morts, et comment les mesurer
| Angle mort | Mesure |
|---|---|
| Source non collectée : sans l'étape 1, **aucun** échec SSH n'aurait été vu | Comparer les `<localfile>` de chaque agent à la liste des journaux attendus |
| Agent arrêté par l'attaquant (règle 506, T1562.001) | Tableau *Endpoints* : agents déconnectés, alerte sur 506 |
| Commandes lancées sans shell interactif (cron, scripts) | Comparer avec auditd (`execve`) |
| Poste Windows non couvert dans ce laboratoire | Couverture = agents actifs / postes du parc |

**Gouvernance :** NIST SP 800-53 SI-4, AU-2, AU-12, RA-10 ; ISO/IEC 27001:2022 A.8.15, A.8.16.

---

## Thème 2 : Analyse et conservation des journaux

**Objectif :** conserver **tous** les événements, même ceux qui ne déclenchent aucune alerte, et définir leur durée de conservation.

**Hypothèse de chasse :** *Si l'attaquant utilise **T1048 (Exfiltration Over Alternative Protocol)** avec un transfert manuel, alors nous devrions observer, dans les **archives**, un journal de transfert qui n'a déclenché aucune alerte.*

### Étape 1 : Activer l'archivage
**Machine :** serveur Wazuh
```bash
sed -n 2,7p /var/ossec/etc/ossec.conf
grep -A1 'archives:' /etc/filebeat/filebeat.yml
```
**Sortie :**
```
  <global>
    <jsonout_output>yes</jsonout_output>
    <alerts_log>yes</alerts_log>
    <logall>yes</logall>
    <logall_json>yes</logall_json>
    <email_notification>no</email_notification>
    archives:
      enabled: true
```
![Configuration de l'archivage](captures/theme02/01-config-archives.png)

**Explication :**
- `logall_json` écrit **chaque** événement reçu dans `/var/ossec/logs/archives/archives.json`.
- `archives: enabled: true` demande à Filebeat de les envoyer à l'indexeur, dans les index `wazuh-archives-4.x-AAAA.MM.JJ`.
- Sans ces réglages, un événement qui ne correspond à aucune règle est **définitivement perdu**.

On crée ensuite le modèle d'index `wazuh-archives-*` (champ de temps `timestamp`) dans *Dashboards Management → Index patterns*.

### Étape 2 : Politique de conservation (ISM)
**Fichier :** [`config/ism-retention.json`](config/ism-retention.json), appliqué via l'API de l'indexeur
```bash
curl -sk -u admin -X PUT "https://localhost:9200/_plugins/_ism/policies/retention-khady-diouf" \
     -H 'Content-Type: application/json' -d @ism-retention.json
```
```
chaud (0 à 90 jours) ──► tiède (lecture seule) ──► suppression (365 jours)
s'applique automatiquement à : wazuh-alerts-*  et  wazuh-archives-*
```
![Politique de rétention](captures/theme02/02-politique-retention.png)

**Explication :** 90 jours en ligne pour la chasse, puis lecture seule, puis suppression à 1 an. C'est conforme à **PCI DSS 4.0, exigence 10.5.1** (12 mois, dont 3 immédiatement disponibles). La suppression automatique respecte la **Loi 25** : pas de conservation illimitée de renseignements personnels (comptes, adresses IP).

### Étape 3 : Événement « silencieux »
**Machine :** `khady-diouf`
```bash
logger -t paie "Export du fichier salaires_2026.csv par l'utilisateur khady vers 172.22.0.6 (transfert manuel)"
```
**Machine :** serveur Wazuh
```bash
grep -c salaires_2026 /var/ossec/logs/alerts/alerts.json
grep -c salaires_2026 /var/ossec/logs/archives/archives.json
```
**Sortie :**
```
0
1
```
**Explication :** l'événement apparaît **0** fois dans les alertes et **1** fois dans les archives. Aucune règle ne lui correspond : sans archivage, cette trace d'exfiltration serait perdue.

### Étape 4 : Retrouver l'événement dans les archives
**Où :** *Discover*, modèle d'index `wazuh-archives-*`, requête `agent.name:khady-diouf and full_log:*salaires_2026*`

![Recherche dans les archives](captures/theme02/03-recherche-archives.png)

**Conclusion :** l'hypothèse est **confirmée**, puisque l'événement est retrouvé avec sa date d'origine. Pour la démonstration devant l'enseignant, il faudra le générer **plusieurs jours à l'avance**, puis le rechercher sur une période de 7 jours.

**Limites :**
- Les archives multiplient le volume stocké : il faut dimensionner le disque.
- La lecture seule ne protège pas contre un administrateur malveillant : il faudrait des instantanés (*snapshots*) vers un stockage immuable.

**Gouvernance :** NIST AU-11 (conservation), AU-6 (revue), RA-10 ; ISO A.8.15.

---

## Thème 3 : Correspondance avec MITRE ATT&CK

**Objectif :** relier les alertes aux techniques ATT&CK, et mesurer la couverture réelle.

**Hypothèse de chasse :** *Si l'attaquant utilise **T1136.001 (Create Local Account)** et **T1548.003 (Sudo and Sudo Caching)**, alors nous devrions observer les règles 5902 et 5403 dans `auth.log`, retrouvables par `rule.mitre.id`.*

### Étape 1 : Comment une règle est liée à une technique
**Machine :** serveur Wazuh
```bash
grep -A7 'id="5902"' /var/ossec/ruleset/rules/0020-syslog_rules.xml
```
**Sortie :**
```xml
  <rule id="5902" level="8">
    <match>^new user|^new account added</match>
    <description>New user added to the system.</description>
    <mitre>
      <id>T1136</id>
    </mitre>
    <group>pci_dss_10.2.7,pci_dss_10.2.5,…,nist_800_53_AC.2,…</group>
  </rule>
```
![Règle vers technique](captures/theme03/05-regle-vers-technique.png)

**Explication :** grâce à la balise `<mitre>`, Wazuh remplit automatiquement les champs `rule.mitre.id`, `rule.mitre.tactic` et `rule.mitre.technique` de chaque alerte produite par la règle.

### Étape 2 : Simulation avec Atomic Red Team (tests Linux)
**Machine :** `khady-diouf`
```bash
# Atomic Red Team T1136.001-1 : Create a user account on a Linux system
useradd -M -N -r -s /bin/bash -c evil_account evil_user && grep evil_user /etc/passwd
# Atomic Red Team T1548.003-1 : Sudo usage (exécuté par l'utilisatrice khady)
su khady -c 'echo Khady2026! | sudo -S -p "" cat /etc/sudoers | grep -v ^# | grep -v ^$'   # mot de passe du compte de laboratoire
```
**Sortie :**
```
evil_user:x:999:100:evil_account:/home/evil_user:/bin/bash
Defaults	env_reset
Defaults	mail_badpass
Defaults	secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin"
Defaults	use_pty
root	ALL=(ALL:ALL) ALL
%admin ALL=(ALL) ALL
%sudo	ALL=(ALL:ALL) ALL
@includedir /etc/sudoers.d
```
![Tests Atomic Red Team](captures/theme03/01-atomic-tests.png)

**Explication :** ce sont les commandes exactes des tests Atomic, exécutées à la main parce que PowerShell n'est pas installé sur l'agent Linux. Les tests Windows (T1112, T1003.002) sont dans [`config/agent-windows.md`](config/agent-windows.md).

### Étape 3 : Retrouver les techniques par leur identifiant
**Où :** *MITRE ATT&CK → Events*, requête `agent.name:khady-diouf and rule.mitre.id:(T1136 or T1548.003)`

![Événements par identifiant ATT&CK](captures/theme03/02-evenements-mitre-id.png)

| Règle | Technique | Tactique |
|---|---|---|
| 5902 New user added | T1136 | Persistence |
| 2947 User added to group sudo | T1136 | Persistence |
| 5403 First time user executed sudo | T1548.003 | Privilege Escalation, Defense Evasion |

### Étape 4 : Couverture de la matrice
![Tableau MITRE](captures/theme03/03-tableau-mitre.png)
![Matrice ATT&CK](captures/theme03/04-matrice-framework.png)

**Explication :** **6 tactiques** ont des alertes : Credential Access, Lateral Movement, Persistence, Defense Evasion, Privilege Escalation et Initial Access. Les techniques **vérifiées** par une attaque simulée sont T1110.001, T1021.004, T1136, T1110, T1078, T1548.003 et T1562.001.

**Conclusion :** l'hypothèse est **confirmée**. Attention toutefois : une technique *associée* à une règle n'est pas forcément *couverte*. Elle ne l'est que si la source de données est collectée **et** si la détection a été testée. Ici, environ 7 techniques sont vérifiées, sur plus de 600 dans ATT&CK Enterprise. La *Discovery* sous Linux (`whoami`, `id`) n'est pas visible sans auditd.

**Gouvernance :** NIST RA-10, PM-16, SI-4 ; ISO A.5.7, A.8.16.

---

## Thème 4 : Renseignement sur les menaces

**Objectif :** transformer un indicateur de compromission (IOC) en détection, et utiliser le renseignement ATT&CK pour orienter la chasse.

**Hypothèse de chasse :** *Si l'attaquant utilise **T1105 (Ingress Tool Transfer)** pour déposer un fichier malveillant connu, alors nous devrions observer, via le module FIM, un fichier dont le hachage figure dans notre liste d'IOC, dans le dossier de téléchargements.*

| Niveau de renseignement | Exemple dans ce laboratoire |
|---|---|
| Stratégique (direction) | Profil du groupe G0018 : il vise la finance et l'économie |
| Tactique (chasseurs) | TTP de G0018, qui orientent les hypothèses |
| Opérationnel (SOC) | Hachage MD5 dans une liste CDB |

### Étape 1 : Liste d'IOC, règle et FIM
**Machine :** serveur Wazuh
```bash
cat /var/ossec/etc/lists/ioc-khady-hashes
grep -n 'ioc-khady' /var/ossec/etc/ossec.conf
```
**Sortie :**
```
44d88612fea8a8f36de82e1278abb02f:EICAR-Test-File (source : eicar.org, fichier de test antivirus)
280:    <list>etc/lists/ioc-khady-hashes</list>
```
**Règle** (`/var/ossec/etc/rules/local_rules.xml`) :
```xml
<rule id="100400" level="13">
  <if_sid>554, 550</if_sid>   <!-- FIM : fichier ajouté / modifié -->
  <list field="md5" lookup="match_key">etc/lists/ioc-khady-hashes</list>
  <description>Thème 4 — IOC : fichier dont le hachage MD5 est connu comme malveillant : $(file)</description>
  <mitre><id>T1105</id></mitre>
</rule>
```
**Surveillance d'intégrité en temps réel** (`agent.conf`) :
```xml
<syscheck>
  <directories realtime="yes" check_all="yes">/home/khady/Telechargements</directories>
</syscheck>
```
![Configuration IOC](captures/theme04/02-config-ioc.png)

**Explication :** on utilise le hachage du **fichier de test EICAR**, un indicateur de test standard et inoffensif. La règle 100400 n'est testée que pour les événements FIM (`if_sid` 554/550). Elle compare le MD5 calculé par l'agent à la liste CDB.

### Étape 2 : Téléchargement du fichier
**Machine :** `khady-diouf`
```bash
su khady -c 'cp /tmp/piece_jointe.bin ~/Telechargements/facture_decembre.exe && ls -l ~/Telechargements && md5sum ~/Telechargements/facture_decembre.exe'
```
**Sortie :**
```
total 4
-rw-rw-r-- 1 khady khady 68 Dec 10 20:49 facture_decembre.exe
44d88612fea8a8f36de82e1278abb02f  /home/khady/Telechargements/facture_decembre.exe
```
![Téléchargement de la pièce jointe](captures/theme04/01-telechargement-ioc.png)

### Étape 3 : L'alerte
**Où :** *Threat Hunting → Events*, requête `agent.name:khady-diouf and rule.id:100400`

![Alerte IOC](captures/theme04/03-alerte-ioc.png)

**Explication :** grâce à la surveillance en temps réel, l'alerte de **niveau 13** se déclenche dès que le fichier est copié.

### Étape 4 : Établir le profil du groupe G0018 (admin@338)
**Où :** *MITRE ATT&CK → Intelligence → Groups → G0018*

![Profil de G0018](captures/theme04/04-intelligence-G0018.png)

**Explication :** G0018 est un groupe basé en Chine qui cible la finance et l'économie. Il utilise PoisonIvy et des outils intégrés à Windows : `netstat`, `ipconfig`, `systeminfo`, `net`. On en tire une **nouvelle hypothèse** : *s'il est présent, ces outils seraient lancés en rafale par un compte utilisateur* (Sysmon, événement 1).

**Limites :**
- Une liste CDB est statique : elle se périme, et il faut redémarrer le gestionnaire après chaque mise à jour.
- Un hachage se situe au bas de la **pyramide de la douleur** : il suffit de modifier un seul octet du fichier pour échapper à la détection.
- Intégrations possibles : VirusTotal (bloc `<integration>`, limité à 4 requêtes/min en version gratuite) et MISP.

**Gouvernance :** NIST PM-16, SI-5, SI-3, RA-10 ; ISO A.5.7, A.8.7.

---

## Thème 5 : Jeux de règles sur mesure

**Objectif :** traduire une hypothèse de chasse en règle de détection, la tester, et gérer les faux positifs.

**Hypothèse de chasse :** *Si l'attaquant utilise **T1110.001 (Password Guessing)** contre le compte `khady`, alors nous devrions observer au moins 5 échecs SSH en 2 minutes depuis la même IP, dans `auth.log`.*

### Étape 1 : Les règles
**Fichier :** [`config/local_rules.xml`](config/local_rules.xml)
```xml
<group name="local,authentication_failed,brute_force,">
  <!-- 1) Échec SSH sur le compte khady (enfant de 5760 : échec sshd) -->
  <rule id="100500" level="5">
    <if_sid>5760</if_sid>
    <user>^khady$</user>
    <description>Thème 5 — Échec d'authentification SSH sur le compte khady depuis $(srcip)</description>
    <mitre><id>T1110.001</id></mitre>
  </rule>

  <!-- 2) Corrélation : 5 échecs en 120 s depuis la même IP -->
  <rule id="100501" level="12" frequency="5" timeframe="120">
    <if_matched_sid>100500</if_matched_sid>
    <same_srcip />
    <description>Thème 5 — Force brute SSH ciblant le compte khady depuis $(srcip) (5 échecs / 2 min)</description>
    <mitre><id>T1110.001</id></mitre>
  </rule>

  <!-- 3) Faux positif connu : serveur de supervision 172.22.0.50 -> niveau abaissé, pas à 0 -->
  <rule id="100502" level="4">
    <if_sid>100501</if_sid>
    <srcip>172.22.0.50</srcip>
    <description>Thème 5 — Échecs SSH répétés du serveur de supervision (faux positif connu, à corriger)</description>
  </rule>
</group>
```
![Règles personnalisées](captures/theme05/01-regles-personnalisees.png)

**Explication de la syntaxe :**

| Élément | Rôle |
|---|---|
| `level` | Gravité de 0 à 16 (≥ 12 = critique) |
| `if_sid` | Règle enfant : testée seulement si le parent correspond |
| `frequency` / `timeframe` / `if_matched_sid` | Corrélation : N événements en T secondes |
| `same_srcip` | Ne compte que les événements de la même IP |
| `<user>`, `<srcip>` | Conditions sur les champs décodés |
| 100000 à 120000 | Plage réservée aux règles locales |

### Étape 2 : Test avec `wazuh-logtest`
**Machine :** serveur Wazuh. On lance `/var/ossec/bin/wazuh-logtest` et on colle 5 lignes `Failed password for khady from 172.22.0.9`.

**Sortie pour la 5e ligne :**
```
**Phase 2: Completed decoding.
	name: 'sshd'
	dstuser: 'khady'
	srcip: '172.22.0.9'
**Phase 3: Completed filtering (rules).
	id: '100501'
	level: '12'
	description: 'Thème 5 — Force brute SSH ciblant le compte khady depuis 172.22.0.9 (5 échecs / 2 min)'
	frequency: '5'
	mitre.id: '['T1110.001']'
	mitre.tactic: '['Credential Access']'
**Alert to be generated.
```
![Test avec wazuh-logtest : 5e ligne, règle 100501](captures/theme05/02-wazuh-logtest-part4.png)

<details><summary>Sortie complète de wazuh-logtest (lignes 1 à 4)</summary>

![Partie 1](captures/theme05/02-wazuh-logtest-part1.png)
![Partie 2](captures/theme05/02-wazuh-logtest-part2.png)
![Partie 3](captures/theme05/02-wazuh-logtest-part3.png)

</details>

**Explication :** les lignes 1 à 4 déclenchent 100500 (niveau 5). La 5e atteint le seuil, ce qui déclenche la corrélation 100501 (niveau 12). La règle est ainsi **validée avant sa mise en production**, sans attaque réelle.

### Étape 3 : Le faux positif
Les mêmes 5 lignes, mais depuis `172.22.0.50` (le serveur de supervision) :
```
**Phase 3: Completed filtering (rules).
	id: '100502'
	level: '4'
	description: 'Thème 5 — Échecs SSH répétés du serveur de supervision (faux positif connu, à corriger)'
**Alert to be generated.
```
![Faux positif : 5e ligne, règle 100502](captures/theme05/03-faux-positif-logtest-part4.png)

<details><summary>Sortie complète de wazuh-logtest (lignes 1 à 4)</summary>

![Partie 1](captures/theme05/03-faux-positif-logtest-part1.png)
![Partie 2](captures/theme05/03-faux-positif-logtest-part2.png)
![Partie 3](captures/theme05/03-faux-positif-logtest-part3.png)

</details>

**Explication :** on **abaisse** le niveau au lieu de le ramener à 0. L'événement reste enregistré, sans pour autant mobiliser l'analyste. Mettre `level="0"` créerait un **angle mort** : un attaquant qui prendrait le contrôle du serveur de supervision deviendrait invisible.

### Étape 4 : Attaque en direct
**Machine :** `attaquant`
```bash
for i in $(seq 1 6); do sshpass -p "Devine$i" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=3 khady@khady-diouf true; done
```
**Sortie :**
```
Permission denied, please try again.
(… 6 fois)
```
![Attaque en direct](captures/theme05/04-attaque-en-direct.png)

### Étape 5 : L'alerte
**Où :** *Threat Hunting → Events*, requête `agent.name:khady-diouf and rule.id:(100500 or 100501)`

![Alerte de force brute](captures/theme05/05-alerte-force-brute.png)

**Explication :**
- échecs 1 à 4 : **4 alertes 100500** (niveau 5) ;
- 5e échec : la corrélation produit **1 alerte 100501** (niveau 12), avec l'IP de l'attaquant (172.22.0.6) ;
- 6e échec : de nouveau 100500, car le compteur repart de zéro.

**Conclusion :** l'hypothèse est **confirmée**.

### Réduire les faux positifs sans créer d'angles morts
- **Préciser** plutôt que désactiver : condition sur l'IP, le compte ou le seuil.
- **Abaisser** plutôt que mettre à 0 (règle 100502).
- **Documenter** chaque exception (qui, pourquoi, date de revue).
- **Retester toutes les règles après chaque ajout.** Wazuh teste les règles enfants **par niveau décroissant**. Une nouvelle règle de niveau plus élevé, enfant du même parent (5760), peut donc « voler » les événements à 100500 et désactiver la corrélation. Nous l'avons constaté dans ce laboratoire en ajoutant une règle d'IOC.

### Tester et versionner
```bash
cd /var/ossec/etc && git init && git add rules/local_rules.xml lists/ && git commit -m "Thème 5 : force brute ciblée"
/var/ossec/bin/wazuh-analysisd -t     # valide la syntaxe avant le redémarrage
/var/ossec/bin/wazuh-logtest          # teste les règles avec de vraies lignes de journal
```

**Gouvernance :** NIST AC-7, SI-4, AU-6, CM-3 ; ISO A.8.16, A.8.32.

---

## Fichiers de configuration

| Fichier | Emplacement sur le serveur ou l'agent | Thèmes |
|---|---|---|
| [`config/agent.conf`](config/agent.conf) | `/var/ossec/etc/shared/default/agent.conf` | 1, 2, 4, 5 |
| [`config/local_rules.xml`](config/local_rules.xml) | `/var/ossec/etc/rules/local_rules.xml` | 4, 5 |
| [`config/ioc-khady-hashes`](config/ioc-khady-hashes) | `/var/ossec/etc/lists/ioc-khady-hashes` | 4 |
| [`config/ism-retention.json`](config/ism-retention.json) | Politique ISM de l'indexeur | 2 |
| [`config/agent-windows.md`](config/agent-windows.md) | Agent Windows (Sysmon, PowerShell, Atomic Red Team) | 1, 3 |
| [`config/conteneur-agent/`](config/conteneur-agent/) | Image Docker de l'agent `khady-diouf` | Tous |

Modifications dans `/var/ossec/etc/ossec.conf` (serveur) :
```xml
<global>
  <logall>yes</logall>                <!-- Thème 2 -->
  <logall_json>yes</logall_json>      <!-- Thème 2 -->
</global>
<ruleset>
  <list>etc/lists/ioc-khady-hashes</list>   <!-- Thème 4 -->
</ruleset>
```
Et dans `/etc/filebeat/filebeat.yml` : `archives: enabled: true` (thème 2).

---

## Références

MITRE Corporation. (2024). *MITRE ATT&CK Enterprise matrix*. https://attack.mitre.org/

National Institute of Standards and Technology. (2020). *Security and privacy controls for information systems and organizations* (NIST Special Publication 800-53, Rev. 5). https://doi.org/10.6028/NIST.SP.800-53r5

International Organization for Standardization. (2022). *Information security, cybersecurity and privacy protection. Information security management systems. Requirements* (ISO/IEC 27001:2022).

PCI Security Standards Council. (2022). *Payment Card Industry Data Security Standard* (version 4.0).

Red Canary. (s.d.). *Atomic Red Team* [Logiciel]. GitHub. https://github.com/redcanaryco/atomic-red-team

Wazuh Inc. (s.d.). *Wazuh documentation*. https://documentation.wazuh.com/current/

> Laboratoire réalisé à des fins pédagogiques, dans un environnement isolé. Les mots de passe et adresses IP sont propres au laboratoire.
