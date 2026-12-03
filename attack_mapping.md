# ATT&CK mapping

| Rule | Technique | Tactic | Data source |
|---|---|---|---|
| proc_creation_encoded_powershell.yml | T1059.001 PowerShell | Execution | Sysmon event 1 |
| scheduled_task_creation.yml | T1053.005 Scheduled Task | Persistence, Privilege Escalation | Security event 4698 |
| office_spawns_shell.yml | T1059.001 PowerShell, T1204.002 Malicious File | Execution, Defense Evasion | Sysmon event 1 |

## Sample events per rule

| Rule | Should fire | Should not fire |
|---|---|---|
| proc_creation_encoded_powershell.yml | 6 | 6 |
| scheduled_task_creation.yml | 6 | 5 |
| office_spawns_shell.yml | 5 | 5 |
