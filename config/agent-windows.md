# Agent Windows : configuration (non démontrée sur ce poste, faute de VM Windows)

Khady Diouf, 420-SUR-OS. À appliquer sur l'agent Windows fourni par le laboratoire.

## 1. Installer Sysmon (PowerShell administrateur)
```powershell
Invoke-WebRequest https://download.sysinternals.com/files/Sysmon.zip -OutFile Sysmon.zip
Expand-Archive Sysmon.zip -DestinationPath C:\Sysmon
Invoke-WebRequest https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml -OutFile C:\Sysmon\sysmonconfig.xml
C:\Sysmon\Sysmon64.exe -accepteula -i C:\Sysmon\sysmonconfig.xml
```

## 2. Ajouter au groupe Windows (serveur : /var/ossec/etc/shared/windows/agent.conf)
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
Créer le groupe et y affecter l'agent : `/var/ossec/bin/agent_groups -a -g windows -q` puis
`/var/ossec/bin/agent_groups -a -i <ID_AGENT> -g windows -q`.
Pour les commandes à distance, ajouter `logcollector.remote_commands=1` dans
`C:\Program Files (x86)\ossec-agent\local_internal_options.conf`.

## 3. Activer la journalisation PowerShell (GPO ou registre)
```powershell
New-Item -Path HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging -Force
Set-ItemProperty -Path HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging -Name EnableScriptBlockLogging -Value 1
```

## 4. Scénarios
- Thème 1 (même action des deux côtés) : `net user support-tmp P@ss123 /add` -> règle 60109 (compte créé, T1136).
  Échecs répétés : `runas /user:khady cmd` avec un mauvais mot de passe x5 -> règles 60122 / 60204.
- Thème 3 (Atomic Red Team) :
  ```powershell
  IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
  Install-AtomicRedTeam -getAtomics
  Invoke-AtomicTest T1112 -TestNumbers 1   # Modify Registry
  Invoke-AtomicTest T1003.002 -TestNumbers 1   # vidage de la base SAM (reg save)
  ```
- Thème 6 : `powershell -EncodedCommand ZQBjAGgAbwAgAEsAaABhAGQAeQAgAEQAaQBvAHUAZgA=`
  (= `echo Khady Diouf`) -> règle locale 100602 (voir local_rules.xml), et
  `Test-NetConnection` / `nc.exe -l -p 4444` pour le nouveau port en écoute.
