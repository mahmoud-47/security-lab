# Agent Windows : configuration

Je n'avais pas de machine Windows pour ce labo, donc cette partie n'a pas été testée. Ce sont les étapes que j'appliquerais sur l'agent Windows fourni par le cours.

Khady Diouf, 420-SUR-OS

## 1. Installer Sysmon (PowerShell administrateur)
```powershell
Invoke-WebRequest https://download.sysinternals.com/files/Sysmon.zip -OutFile Sysmon.zip
Expand-Archive Sysmon.zip -DestinationPath C:\Sysmon
Invoke-WebRequest https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml -OutFile C:\Sysmon\sysmonconfig.xml
C:\Sysmon\Sysmon64.exe -accepteula -i C:\Sysmon\sysmonconfig.xml
```

## 2. Configuration du groupe Windows

Sur le serveur, dans `/var/ossec/etc/shared/windows/agent.conf` :
```xml
<agent_config os="Windows">
  <!-- Thèmes 1, 3, 6 : Sysmon (création de processus, connexions réseau, registre) -->
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <!-- Thème 6 : journal PowerShell (Script Block Logging, événement 4104) -->
  <localfile>
    <location>Microsoft-Windows-PowerShell/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <!-- Thème 6 : ports en écoute (règle 533 si la sortie change) -->
  <localfile>
    <log_format>full_command</log_format>
    <command>netstat -an | findstr LISTENING</command>
    <alias>netstat listening ports</alias>
    <frequency>60</frequency>
  </localfile>
</agent_config>
```
On crée d'abord le groupe avec `/var/ossec/bin/agent_groups -a -g windows -q`, puis on y met l'agent avec
`/var/ossec/bin/agent_groups -a -i <ID_AGENT> -g windows -q`.
La commande `netstat` ne marchera que si l'agent accepte les commandes envoyées par le serveur : il faut ajouter `logcollector.remote_commands=1` dans
`C:\Program Files (x86)\ossec-agent\local_internal_options.conf`.

## 3. Journaliser les scripts PowerShell

Par GPO ou directement dans le registre :
```powershell
New-Item -Path HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging -Force
Set-ItemProperty -Path HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging -Name EnableScriptBlockLogging -Value 1
```

## 4. Scénarios à rejouer
- Thème 1, pour refaire la même chose que sous Linux : `net user support-tmp P@ss123 /add` devrait donner la règle 60109 (compte créé, T1136). Pour les échecs, lancer cinq fois `runas /user:khady cmd` avec un mauvais mot de passe, ce qui devrait donner les règles 60122 et 60204.
- Thème 3, avec Atomic Red Team :
  ```powershell
  IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
  Install-AtomicRedTeam -getAtomics
  Invoke-AtomicTest T1112 -TestNumbers 1   # Modify Registry
  Invoke-AtomicTest T1003.002 -TestNumbers 1   # vidage de la base SAM (reg save)
  ```
- Thème 6 (hors de ce dépôt, mais la configuration ci-dessus le prépare) : `powershell -EncodedCommand ZQBjAGgAbwAgAEsAaABhAGQAeQAgAEQAaQBvAHUAZgA=`, qui revient à `echo Khady Diouf`, et `nc.exe -l -p 4444` pour ouvrir un nouveau port en écoute.
