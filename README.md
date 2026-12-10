# Chasse aux menaces avec Wazuh : laboratoire, thèmes 1 à 5

Khady Diouf, 420-SUR-OS Surveillance des réseaux, automne 2026
Laboratoire réalisé le 10 décembre 2026

Faire de la chasse aux menaces, c'est partir du principe qu'un attaquant est peut-être déjà dans le réseau et aller le chercher, au lieu d'attendre qu'une alerte sonne. Dans ce laboratoire, j'ai testé cinq façons de le faire avec Wazuh. Pour chaque thème, je note ce que j'ai configuré, les commandes que j'ai lancées avec ce qu'elles ont affiché, mes captures d'écran et ce que j'en retiens.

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

J'ai travaillé avec trois machines :

| Machine | Rôle | Détails |
|---|---|---|
| `wazuh.manager` | Serveur Wazuh tout-en-un | Wazuh 4.14.11 (gestionnaire, indexeur et tableau de bord) |
| `khady-diouf` | Agent Linux, la cible | Ubuntu 24.04, agent 4.14.11, ID 001, IP 172.22.0.5, avec un compte `khady` |
| `attaquant` | Poste de l'attaquant | Ubuntu 24.04, IP 172.22.0.6, avec `sshpass` |

Ce sont des conteneurs Docker sur un réseau isolé, donc aucune attaque n'est sortie vers le réseau du collège ou vers Internet. Sur le serveur, l'invite affiche simplement `bash-5.2#` parce que le conteneur Wazuh n'en définit pas d'autre.

Voici le chemin que suit un événement, de l'agent jusqu'au tableau de bord :
```
Agent khady-diouf                         Serveur Wazuh
 logcollector (auth.log, syslog)  ──1514/TCP──►  remoted ─► analysisd (décodeurs + règles)
 syscheck (intégrité des fichiers)                              │
                                                  alerts.json / archives.json
                                                                │ Filebeat
                                                  wazuh-indexer (OpenSearch) ─► tableau de bord
```

Avant de commencer, j'ai vérifié que l'agent était bien connecté :

![Agent khady-diouf actif](captures/00-agents.png)

---

## Thème 1 : Visibilité complète

Le but ici est de suivre une activité suspecte depuis le poste jusqu'à l'alerte, et de voir ce que Wazuh ne voit pas.

> **Hypothèse :** si l'attaquant utilise T1110.001 (Password Guessing) puis T1136.001 (Create Local Account), alors nous devrions observer des échecs SSH répétés suivis d'une création de compte dans `/var/log/auth.log` de l'agent.

### Étape 1 : Ajouter la bonne source de journaux

Sur Ubuntu 24.04, l'agent ne lit que `journald` au départ. Il ne voyait donc pas `auth.log`, là où passent les connexions SSH et les créations de comptes. Je l'ai ajouté, avec `syslog`, dans la configuration centralisée du serveur (`/var/ossec/etc/shared/default/agent.conf`). Le serveur envoie ensuite ce fichier tout seul aux agents du groupe `default`.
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
J'ai vérifié la syntaxe avec `verify-agent-conf` avant de l'appliquer. Une minute plus tard, le journal de l'agent indiquait `Analyzing file: '/var/log/auth.log'`, signe que la nouvelle source était prise en compte.

### Étape 2 : L'attaque par force brute

Depuis la machine `attaquant`, j'ai essayé huit mots de passe au hasard sur le compte `khady` :
```bash
for i in 1 2 3 4 5 6 7 8; do sshpass -p "mauvais$i" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=3 khady@khady-diouf true; done
```
```
Permission denied, please try again.
Permission denied, please try again.
(… 8 fois au total)
```
![Attaque SSH](captures/theme01/01-attaque-ssh.png)

### Étape 3 : Un compte pour rester dans la place

Un attaquant qui entre veut souvent garder un accès. Pour simuler ça, j'ai créé un compte `support-tmp` sur l'agent, puis regardé la fin de `auth.log` :
```bash
useradd -m support-tmp && echo "support-tmp:P@ss123" | chpasswd && id support-tmp
tail -4 /var/log/auth.log
```
```
uid=1002(support-tmp) gid=1002(support-tmp) groups=1002(support-tmp)
2026-12-10T20:38:18.765810+00:00 khady-diouf sshd[7757]: Connection closed by authenticating user khady 172.22.0.6 port 40870 [preauth]
2026-12-10T20:40:36.597257+00:00 khady-diouf useradd[7784]: new group: name=support-tmp, GID=1002
2026-12-10T20:40:36.597498+00:00 khady-diouf useradd[7784]: new user: name=support-tmp, UID=1002, GID=1002, home=/home/support-tmp, shell=/bin/sh, from=/dev/pts/0
2026-12-10T20:40:36.671917+00:00 khady-diouf chpasswd[7793]: pam_unix(chpasswd:chauthtok): password changed for support-tmp
```
![Création de compte](captures/theme01/02-creation-compte.png)

On voit dans le même fichier la dernière tentative SSH venue de 172.22.0.6 et la création du compte. Ce sont les traces que mon hypothèse annonçait.

### Étape 4 : Ce que montre le tableau de bord

Dans *Threat Hunting → Events*, j'ai filtré avec `agent.name:khady-diouf and rule.id:(5763 or 5760 or 5902 or 5551)` :

![Alertes dans le tableau de bord](captures/theme01/03-alertes-dashboard.png)

| Règle | Niveau | Ce qu'elle signale | ATT&CK |
|---|---|---|---|
| 5760 | 5 | Échec d'authentification SSH (7 fois) | T1110.001, T1021.004 |
| 5551 | 10 | Plusieurs échecs PAM en peu de temps | T1110 |
| 5763 | 10 | Force brute SSH | T1110 |
| 5902 | 8 | Nouvel utilisateur | T1136 |

L'hypothèse se vérifie. Sur Windows, la même chose aurait donné les règles 60122 et 60204 (événement 4625, connexion refusée) et 60109 (événement 4720, compte créé). Je n'avais pas de machine Windows, mais j'ai préparé sa configuration dans [`config/agent-windows.md`](config/agent-windows.md).

### Les angles morts

Le plus parlant, c'est l'étape 1 : sans elle, Wazuh n'aurait vu aucun des échecs SSH. Voici les angles morts que j'ai relevés et comment on pourrait les mesurer :

| Angle mort | Comment le mesurer |
|---|---|
| Un journal qui n'est pas collecté | Comparer les `<localfile>` de chaque agent avec la liste des journaux qu'on devrait avoir |
| Un agent arrêté par l'attaquant (règle 506, T1562.001) | Suivre les agents déconnectés dans *Endpoints* et alerter sur la règle 506 |
| Des commandes lancées hors d'un shell interactif (cron, scripts) | Les recouper avec auditd (`execve`) |
| Le poste Windows, absent de ce labo | Calculer la part du parc qui a un agent actif |

Contrôles liés : NIST SP 800-53 SI-4, AU-2, AU-12 et RA-10 ; ISO/IEC 27001:2022 A.8.15 et A.8.16.

---

## Thème 2 : Analyse et conservation des journaux

Une chasse remonte souvent plusieurs semaines en arrière. Encore faut-il avoir gardé les journaux, y compris ceux qui n'ont jamais déclenché d'alerte.

> **Hypothèse :** si l'attaquant utilise T1048 (Exfiltration Over Alternative Protocol) avec un transfert manuel, alors nous devrions observer dans les archives une trace de ce transfert, même si aucune alerte n'a été levée.

### Étape 1 : Activer l'archivage

Par défaut, Wazuh ne garde que les événements qui correspondent à une règle. Tout le reste est jeté. J'ai changé deux réglages sur le serveur :
```bash
sed -n 2,7p /var/ossec/etc/ossec.conf
grep -A1 'archives:' /etc/filebeat/filebeat.yml
```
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

Avec `logall_json`, chaque événement reçu est écrit dans `/var/ossec/logs/archives/archives.json`. Le réglage `archives: enabled: true` dit à Filebeat de les envoyer aussi à l'indexeur, dans des index `wazuh-archives-4.x-AAAA.MM.JJ`. J'ai ensuite créé le modèle d'index `wazuh-archives-*` dans *Dashboards Management → Index patterns* pour pouvoir y chercher.

### Étape 2 : Combien de temps garder les journaux

Garder tout pour toujours n'est ni possible ni souhaitable. J'ai donc écrit une politique de cycle de vie pour l'indexeur ([`config/ism-retention.json`](config/ism-retention.json)) :
```bash
curl -sk -u admin -X PUT "https://localhost:9200/_plugins/_ism/policies/retention-khady-diouf" \
     -H 'Content-Type: application/json' -d @ism-retention.json
```
```
chaud (0 à 90 jours) ──► tiède (lecture seule) ──► suppression (365 jours)
s'applique automatiquement à : wazuh-alerts-*  et  wazuh-archives-*
```
![Politique de rétention](captures/theme02/02-politique-retention.png)

Les journaux restent consultables 90 jours pour la chasse, passent ensuite en lecture seule, et sont supprimés au bout d'un an. Ce choix vient de PCI DSS 4.0 (exigence 10.5.1), qui demande 12 mois de conservation dont les 3 derniers immédiatement accessibles. La suppression automatique va aussi dans le sens de la Loi 25 : les journaux contiennent des noms de comptes et des adresses IP, qu'on ne doit pas garder indéfiniment.

### Étape 3 : Un événement qui ne déclenche rien

Sur l'agent, j'ai simulé l'export manuel d'un fichier de paie, le genre d'action qu'aucune règle ne surveille :
```bash
logger -t paie "Export du fichier salaires_2026.csv par l'utilisateur khady vers 172.22.0.6 (transfert manuel)"
```
Puis, sur le serveur, j'ai compté où il apparaissait :
```bash
grep -c salaires_2026 /var/ossec/logs/alerts/alerts.json
grep -c salaires_2026 /var/ossec/logs/archives/archives.json
```
```
0
1
```
Aucune alerte, mais l'événement est dans les archives. Sans l'étape 1, cette trace aurait tout simplement disparu.

### Étape 4 : Le retrouver

Dans *Discover*, sur `wazuh-archives-*`, la requête `agent.name:khady-diouf and full_log:*salaires_2026*` le retrouve avec sa date d'origine :

![Recherche dans les archives](captures/theme02/03-recherche-archives.png)

L'hypothèse se vérifie. Pour la démonstration en classe, il faudra créer l'événement quelques jours à l'avance et le chercher sur une période de 7 jours, puisque l'énoncé demande un événement ancien.

Deux limites à garder en tête. Les archives prennent beaucoup plus de place que les alertes seules, donc il faut prévoir le disque en conséquence. Et la lecture seule n'empêche pas un administrateur malveillant d'effacer des index : pour ça, il faudrait des snapshots envoyés vers un stockage qu'on ne peut pas modifier.

Contrôles liés : NIST AU-11, AU-6 et RA-10 ; ISO A.8.15.

---

## Thème 3 : Correspondance avec MITRE ATT&CK

Wazuh rattache beaucoup de ses alertes à des techniques ATT&CK. Je voulais voir comment ce lien est fait, et ce qu'il vaut vraiment.

> **Hypothèse :** si l'attaquant utilise T1136.001 (Create Local Account) et T1548.003 (Sudo and Sudo Caching), alors nous devrions observer les règles 5902 et 5403 dans `auth.log`, et les retrouver par le champ `rule.mitre.id`.

### Étape 1 : D'où vient le lien entre une règle et une technique

J'ai ouvert la règle 5902 dans les fichiers du serveur :
```bash
grep -A7 'id="5902"' /var/ossec/ruleset/rules/0020-syslog_rules.xml
```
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

C'est simplement la balise `<mitre>` dans la règle. Quand elle se déclenche, Wazuh remplit les champs `rule.mitre.id`, `rule.mitre.tactic` et `rule.mitre.technique` de l'alerte. On peut faire pareil dans ses propres règles, ce que j'ai fait au thème 5.

### Étape 2 : Rejouer deux techniques avec Atomic Red Team

J'ai repris les commandes de deux tests Atomic prévus pour Linux. PowerShell n'est pas installé sur l'agent, alors je les ai tapées directement :
```bash
# Atomic Red Team T1136.001-1 : Create a user account on a Linux system
useradd -M -N -r -s /bin/bash -c evil_account evil_user && grep evil_user /etc/passwd
# Atomic Red Team T1548.003-1 : Sudo usage (exécuté par l'utilisatrice khady)
su khady -c 'echo Khady2026! | sudo -S -p "" cat /etc/sudoers | grep -v ^# | grep -v ^$'   # mot de passe du compte de laboratoire
```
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

Les tests Windows (T1112 pour le registre, T1003.002 pour la base SAM) sont décrits dans [`config/agent-windows.md`](config/agent-windows.md).

### Étape 3 : Les retrouver par leur identifiant

Dans le module *MITRE ATT&CK → Events*, avec `agent.name:khady-diouf and rule.mitre.id:(T1136 or T1548.003)` :

![Événements par identifiant ATT&CK](captures/theme03/02-evenements-mitre-id.png)

| Règle | Technique | Tactique |
|---|---|---|
| 5902 New user added | T1136 | Persistence |
| 2947 User added to group sudo | T1136 | Persistence |
| 5403 First time user executed sudo | T1548.003 | Privilege Escalation, Defense Evasion |

### Étape 4 : La couverture sur la matrice

![Tableau MITRE](captures/theme03/03-tableau-mitre.png)
![Matrice ATT&CK](captures/theme03/04-matrice-framework.png)

Six tactiques ont des alertes : Credential Access, Lateral Movement, Persistence, Defense Evasion, Privilege Escalation et Initial Access. En tout, j'ai pu vérifier sept techniques avec une vraie attaque : T1110.001, T1021.004, T1136, T1110, T1078, T1548.003 et T1562.001.

L'hypothèse se vérifie, mais ce thème m'a surtout appris à me méfier de la matrice. Qu'une technique soit reliée à une règle ne veut pas dire qu'on la détecte. Il faut aussi que le bon journal soit collecté et que quelqu'un ait testé la détection. Sur plus de 600 techniques dans ATT&CK Enterprise, j'en ai vérifié sept. Par exemple, la reconnaissance sous Linux (`whoami`, `id`) passe complètement inaperçue sans auditd.

Contrôles liés : NIST RA-10, PM-16 et SI-4 ; ISO A.5.7 et A.8.16.

---

## Thème 4 : Renseignement sur les menaces

Ce thème consiste à transformer un indicateur de compromission (IOC) en détection, et à se servir de ce qu'on sait sur les groupes d'attaquants pour choisir quoi chercher.

> **Hypothèse :** si l'attaquant utilise T1105 (Ingress Tool Transfer) pour déposer un fichier malveillant connu, alors nous devrions observer, grâce au module FIM, un fichier dont le hachage figure dans notre liste d'IOC dans le dossier de téléchargements.

Le renseignement n'est pas le même selon qui le lit :

| Niveau | Pour qui | Exemple dans ce labo |
|---|---|---|
| Stratégique | La direction | Le groupe G0018 vise surtout la finance et l'économie |
| Tactique | Les chasseurs | Les techniques de G0018, qui donnent des pistes de chasse |
| Opérationnel | Le SOC | Un hachage MD5 dans une liste CDB |

### Étape 1 : La liste d'IOC, la règle et la surveillance du dossier

J'ai mis le hachage dans une liste CDB et déclaré cette liste dans `ossec.conf` :
```bash
cat /var/ossec/etc/lists/ioc-khady-hashes
grep -n 'ioc-khady' /var/ossec/etc/ossec.conf
```
```
44d88612fea8a8f36de82e1278abb02f:EICAR-Test-File (source : eicar.org, fichier de test antivirus)
280:    <list>etc/lists/ioc-khady-hashes</list>
```
J'ai ensuite écrit la règle dans `/var/ossec/etc/rules/local_rules.xml` :
```xml
<rule id="100400" level="13">
  <if_sid>554, 550</if_sid>   <!-- FIM : fichier ajouté / modifié -->
  <list field="md5" lookup="match_key">etc/lists/ioc-khady-hashes</list>
  <description>Thème 4 — IOC : fichier dont le hachage MD5 est connu comme malveillant : $(file)</description>
  <mitre><id>T1105</id></mitre>
</rule>
```
Enfin, j'ai demandé à l'agent de surveiller en temps réel le dossier de téléchargements (`agent.conf`) :
```xml
<syscheck>
  <directories realtime="yes" check_all="yes">/home/khady/Telechargements</directories>
</syscheck>
```
![Configuration IOC](captures/theme04/02-config-ioc.png)

Pour l'IOC, j'ai pris le fichier de test EICAR. Il est inoffensif, mais tous les antivirus le connaissent, ce qui en fait un bon indicateur de test. La règle ne s'applique qu'aux événements FIM (fichier ajouté ou modifié) et compare le MD5 calculé par l'agent avec ceux de la liste.

### Étape 2 : Le « téléchargement »

L'utilisatrice `khady` reçoit une fausse facture en pièce jointe :
```bash
su khady -c 'cp /tmp/piece_jointe.bin ~/Telechargements/facture_decembre.exe && ls -l ~/Telechargements && md5sum ~/Telechargements/facture_decembre.exe'
```
```
total 4
-rw-rw-r-- 1 khady khady 68 Dec 10 20:49 facture_decembre.exe
44d88612fea8a8f36de82e1278abb02f  /home/khady/Telechargements/facture_decembre.exe
```
![Téléchargement de la pièce jointe](captures/theme04/01-telechargement-ioc.png)

### Étape 3 : L'alerte

Avec `agent.name:khady-diouf and rule.id:100400` dans *Threat Hunting → Events* :

![Alerte IOC](captures/theme04/03-alerte-ioc.png)

L'alerte (niveau 13) arrive presque en même temps que la copie du fichier, puisque le dossier est surveillé en temps réel.

### Étape 4 : Le profil du groupe G0018 (admin@338)

Dans *MITRE ATT&CK → Intelligence → Groups*, j'ai ouvert la fiche de G0018 :

![Profil de G0018](captures/theme04/04-intelligence-G0018.png)

C'est un groupe basé en Chine qui s'en prend surtout à la finance et à l'économie. Il utilise le cheval de Troie PoisonIvy, mais aussi des outils déjà présents sur Windows comme `netstat`, `ipconfig`, `systeminfo` et `net`. Ça donne une nouvelle piste : si ce groupe était chez nous, on verrait sans doute ces outils lancés coup sur coup par un compte utilisateur, ce que Sysmon permet de repérer (événement 1).

Cette méthode a ses limites. Une liste CDB ne se met pas à jour toute seule, et il faut redémarrer le gestionnaire à chaque modification. Surtout, un hachage est tout en bas de la pyramide de la douleur : il suffit de changer un octet du fichier pour passer à travers. Pour aller plus loin, on pourrait brancher VirusTotal (limité à 4 requêtes par minute en version gratuite) ou une plateforme comme MISP.

Contrôles liés : NIST PM-16, SI-5, SI-3 et RA-10 ; ISO A.5.7 et A.8.7.

---

## Thème 5 : Jeux de règles sur mesure

Les règles fournies par Wazuh ne connaissent pas notre environnement. Ici, j'ai écrit mes propres règles pour transformer une hypothèse en détection, puis je les ai testées.

> **Hypothèse :** si l'attaquant utilise T1110.001 (Password Guessing) contre le compte `khady`, alors nous devrions observer au moins 5 échecs SSH en 2 minutes depuis la même IP dans `auth.log`.

### Étape 1 : Les règles

Les trois règles sont dans [`config/local_rules.xml`](config/local_rules.xml) :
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

La première règle réagit à chaque échec SSH sur le compte `khady`. Elle est « enfant » de la règle 5760, donc Wazuh ne la teste que si 5760 s'est déjà déclenchée. La deuxième fait la corrélation : avec `frequency="5"` et `timeframe="120"`, elle attend 5 déclenchements de 100500 en deux minutes, venant de la même IP (`same_srcip`). La troisième gère un faux positif que j'ai imaginé : un serveur de supervision qui teste l'accès SSH avec un mot de passe expiré. J'ai utilisé des numéros entre 100000 et 120000, la plage réservée aux règles locales.

### Étape 2 : Tester avant de mettre en production

L'outil `wazuh-logtest` permet d'essayer une règle sans attaque réelle. Je l'ai lancé sur le serveur et j'ai collé cinq lignes `Failed password for khady from 172.22.0.9`. Voici le résultat pour la cinquième :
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

Les quatre premières lignes donnent 100500. À la cinquième, le seuil est atteint et c'est 100501 qui sort, au niveau 12. C'est exactement ce que je voulais.

### Étape 3 : Le faux positif

J'ai recommencé avec les mêmes lignes, mais en provenance de `172.22.0.50`, le serveur de supervision :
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

J'ai choisi de baisser le niveau à 4 plutôt que de le mettre à 0. L'alerte reste dans les journaux, mais elle ne dérange plus l'analyste. Avec un niveau 0, elle disparaîtrait complètement, et si quelqu'un prenait un jour le contrôle de ce serveur, ses tentatives passeraient inaperçues.

### Étape 4 : L'attaque en vrai

Depuis la machine `attaquant` :
```bash
for i in $(seq 1 6); do sshpass -p "Devine$i" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=3 khady@khady-diouf true; done
```
```
Permission denied, please try again.
(… 6 fois)
```
![Attaque en direct](captures/theme05/04-attaque-en-direct.png)

### Étape 5 : L'alerte

Dans *Threat Hunting → Events*, avec `agent.name:khady-diouf and rule.id:(100500 or 100501)` :

![Alerte de force brute](captures/theme05/05-alerte-force-brute.png)

Les quatre premiers échecs donnent chacun une alerte 100500. Au cinquième, la corrélation se déclenche et on obtient une alerte 100501 de niveau 12 avec l'IP de l'attaquant, 172.22.0.6. Le sixième redonne une 100500, car le compteur est reparti à zéro. L'hypothèse se vérifie.

### Ce que j'en retiens sur les faux positifs

Il vaut mieux préciser une règle (une IP, un compte, un seuil) que la désactiver, et baisser un niveau plutôt que le mettre à 0. Chaque exception devrait aussi être notée quelque part, avec la raison et une date pour la revoir.

J'ai aussi appris quelque chose à mes dépens pendant ce labo. Wazuh teste les règles enfants de la plus grave à la moins grave. Quand j'ai ajouté plus tard une règle d'IOC de niveau plus élevé, elle aussi enfant de 5760, elle a « pris » les événements avant 100500, et la corrélation ne se déclenchait plus. Depuis, je reteste toutes mes règles après chaque ajout.

### Tester et versionner

```bash
cd /var/ossec/etc && git init && git add rules/local_rules.xml lists/ && git commit -m "Thème 5 : force brute ciblée"
/var/ossec/bin/wazuh-analysisd -t     # valide la syntaxe avant le redémarrage
/var/ossec/bin/wazuh-logtest          # teste les règles avec de vraies lignes de journal
```
Garder les règles dans Git permet de savoir qui a changé quoi, et de revenir en arrière si une modification casse une détection.

Contrôles liés : NIST AC-7, SI-4, AU-6 et CM-3 ; ISO A.8.16 et A.8.32.

---

## Fichiers de configuration

| Fichier | Où il va | Thèmes |
|---|---|---|
| [`config/agent.conf`](config/agent.conf) | `/var/ossec/etc/shared/default/agent.conf` | 1, 2, 4, 5 |
| [`config/local_rules.xml`](config/local_rules.xml) | `/var/ossec/etc/rules/local_rules.xml` | 4, 5 |
| [`config/ioc-khady-hashes`](config/ioc-khady-hashes) | `/var/ossec/etc/lists/ioc-khady-hashes` | 4 |
| [`config/ism-retention.json`](config/ism-retention.json) | Politique ISM de l'indexeur | 2 |
| [`config/agent-windows.md`](config/agent-windows.md) | Agent Windows (Sysmon, PowerShell, Atomic Red Team) | 1, 3 |
| [`config/conteneur-agent/`](config/conteneur-agent/) | Image Docker de l'agent `khady-diouf` | Tous |

Dans `/var/ossec/etc/ossec.conf`, sur le serveur, j'ai modifié ceci :
```xml
<global>
  <logall>yes</logall>                <!-- Thème 2 -->
  <logall_json>yes</logall_json>      <!-- Thème 2 -->
</global>
<ruleset>
  <list>etc/lists/ioc-khady-hashes</list>   <!-- Thème 4 -->
</ruleset>
```
Et dans `/etc/filebeat/filebeat.yml`, j'ai mis `archives: enabled: true` pour le thème 2.

---

## Références

International Organization for Standardization. (2022). *Information security, cybersecurity and privacy protection. Information security management systems. Requirements* (ISO/IEC 27001:2022).

MITRE Corporation. (2024). *MITRE ATT&CK Enterprise matrix*. https://attack.mitre.org/

National Institute of Standards and Technology. (2020). *Security and privacy controls for information systems and organizations* (NIST Special Publication 800-53, Rev. 5). https://doi.org/10.6028/NIST.SP.800-53r5

PCI Security Standards Council. (2022). *Payment Card Industry Data Security Standard* (version 4.0).

Red Canary. (s.d.). *Atomic Red Team* [Logiciel]. GitHub. https://github.com/redcanaryco/atomic-red-team

Wazuh Inc. (s.d.). *Wazuh documentation*. https://documentation.wazuh.com/current/

> Ce laboratoire a été fait à des fins pédagogiques, dans un environnement isolé. Les mots de passe et les adresses IP n'existent que dans le labo.
