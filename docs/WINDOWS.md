# Windows commands and operation

[Back to README](../README.md). Run examples in PowerShell 7.2+ from the folder containing the reviewed script.

## Download and verify

Download `whut-net.ps1` and `SHA256SUMS.txt` from [v1.6.0](https://github.com/styayur/wutnet/releases/tag/v1.6.0). Its `whut-net-v1.6.0.ps1` asset is identical. The tracked `whut-net-v1.4.0-fixed.ps1` remains a byte-identical compatibility filename in current source and is not the historical v1.4.0 download; old tags/assets are unchanged. Before running:

```powershell
Get-FileHash ./whut-net.ps1 -Algorithm SHA256
Get-Content ./SHA256SUMS.txt
pwsh -NoProfile -File ./whut-net.ps1 help
```

Compare the complete SHA-256 for the exact filename before execution. Stop on mismatch. Checksums do not provide an independent publisher signature. If using the versioned name, verify it under that name before renaming or substitute it in commands. Review source locally; do not execute a downloaded remote script through a pipeline. If Mark of the Web blocks the reviewed file, use `Unblock-File ./whut-net.ps1` only when local policy permits. The client does not change execution policy.

## Inspection and side effects

`help` is offline and does not create local state. `diagnose` and `status` do not send a password or log in, but they make network probes and can create/append bounded local logs. Commands reading old configuration, including `diagnose` and network listing, can automatically migrate v2 or incomplete v3 metadata on disk. `-Json` changes output format, not these side effects. There is no general Dry Run/WhatIf switch.

## Local inspection

```powershell
./whut-net.ps1 inspect
$view = ./whut-net.ps1 inspect -Json | ConvertFrom-Json
$view.interfaces | Select-Object name, kind, profileName, network, linkSpeed
$view.routes | Select-Object family, preferredDefault, portalRoute, possibleSplit
$view.wlanHistory.events | Select-Object -First 5
```

No setup is required. `inspect` sends no probes or DNS queries and never logs in, reads credentials, opens or migrates WUTNet config, writes logs, or changes tasks, routes, VPNs, permissions or DNS. Exit 0 indicates the report was produced. Inspect the availability fields for gaps. Unsupported options return 50 without logging.

### JSON schemaVersion 1

The report is one JSON object. Collections remain arrays when empty. Its version is independent of config v3.

| Field | Meaning |
| --- | --- |
| `interfaces[]` | Active adapters with index, name, kind, link speed, profile name, and label (`WHUT-WLAN`, `WHUT-1X`, `Other`, `Unknown`). Labels and IPs alone cannot grant trust. IPv4/IPv6 address entries show state and prefix length. IPv4 networks omit host bits and /32 addresses. Gateways and configured DNS servers are local settings. |
| `virtualPresent`, `tunHint` | Active virtual adapter presence and a separate boolean hint from a tunnel-like adapter name or benchmark address. Neither identifies the path of every flow. |
| `routes[]` | IPv4 and IPv6 defaults with route metric, interface metric and their sum (`metric`). `preferredDefault` estimates the lowest total for that family. Equal costs across adapters yield `Ambiguous`. Missing routes, metrics or unidentified owners can yield `Unknown`. |
| `portalRoute` within IPv4 | Local table estimate for the allowlisted portal, by longest matching prefix then metric. More-specific routes on another interface can set `possibleSplit`. Local on-link entries are generally excluded from split hints. No packets are sent to verify these estimates. |
| `dnsCache.suspectedFakeIp` | The cache summary counts IP entries in `addressCount`. A cached address in 198.18.0.0/15 is a clue only. A configured DNS server in that range has its own flag. Cache entries can be stale or unrelated. No names, fresh answers or upstream origin are inferred. A null flag indicates unavailable data. |
| `interfaces[].wlan` | Current security and access for WLAN. Recognizes Open, WPA2/3-Enterprise, AES-CCMP and 802.1X. Unknown data is left unresolved. |
| `wlanHistory` | Up to 16 events per Operational channel over 30 minutes, newest first, with a shared 1.5 s query wait. Sources cover WLAN-AutoConfig, EapHost, EapMethods-RasTls and EapMethods-RasChap. Per-source availability and UTC timestamps are included. Text shows up to ten entries. |
| `unavailable[]` | Local providers that failed. `snapshot` indicates an unexpected provider format or collection failure. Empty arrays from those providers cannot establish absence. |

Windows may show its own [location consent prompt](https://learn.microsoft.com/en-us/windows/win32/nativewifi/wi-fi-access-location-changes) for current WLAN details. `LOCATION_PERMISSION_DENIED` indicates access denied (error 5), which can reflect location permissions or policy. WUTNet never enables location. No WLAN key or profile XML is requested. PEAP and MSCHAPv2 are historical hints when an explicit method is present. This version does not inspect certificate validation settings, compare root and leaf fingerprints or assess server trust.

Historical successes, restarts, failures and timeouts describe past attempts. `previousOutcome` links observations on the same interface within two minutes. Events lacking an interface remain unassigned. A driver disconnect code describes an event. Low RSSI at failure (≤ −80 dBm) is a signal clue. Neither proves a root cause. Generic errors cannot establish a wrong password or RADIUS outage. Review profile and adapter names, gateways and DNS before sharing either command's output.

### Active diagnosis

`diagnose -Json` retains its success fields and adds `inspection` (the same snapshot) and `accountChecked`. `Online` describes Internet reachability. When the portal is skipped, `accountChecked` is false. HTTP proxy settings are ignored by the client, but a TUN can still route traffic. The preflight and discovery budgets remain separate (up to 8 and 16 seconds of probes respectively). Only the diagnostic commands collect the snapshot.

## Commands

| Command | Purpose |
| --- | --- |
| `setup [-Username <student-id>]` | Save credentials, preserve registrations, and add the current network only after protocol verification |
| `run` (default) | Connect when needed; ask before trusting a new verified network |
| `trust-current [-Label <name>]` | Verify and explicitly register the current physical network |
| `networks [-Json]` | List registered fingerprints, labels and IDs |
| `remove-network -NetworkId <id>` | Remove one registration |
| `setup -AddNetwork` | Explicitly append a physical network without changing the account/password |
| `status` | Check Internet and account state; never log in |
| `login` | Authenticate once if needed, then verify account and Internet |
| `auto` | Automatic mode; exit immediately if already online; otherwise require a registered fingerprint |
| `inspect [-Json]` | Read only local interfaces, routes, DNS and WLAN/EAP evidence |
| `diagnose [-Json]` | Show local inspection and check discovery, bootstrap, physical fingerprint, API, CSRF and status without sending the password |
| `install` | Register the per-user scheduled task |
| `uninstall` | Remove task, then delete local config, credential and logs; current source preserves state on task-removal failure |
| `help` | Show usage and exit codes |

### Command/parameter contract

| Command | Accepted options |
| --- | --- |
| `run` (default), `login` | `-Json` or `-Yes` |
| `setup` | `-Username`, `-Label`, `-Json`; `-AddNetwork` is the trust-current alias and excludes `-Username` |
| `status`, `auto`, `inspect`, `diagnose`, `networks` | `-Json` |
| `trust-current` | `-Label`, `-Json` |
| `remove-network` | Required `-NetworkId`, optional `-Json` |
| `install`, `uninstall`, `help` | No command-specific options |

PowerShell common parameters remain available. Unsupported options/combinations return exit 50 before command work. `-Yes` only approves interactive Trust & Connect in run/login; JSON mode requires prior explicit registration, so `-Yes -Json` is rejected. Existing public commands, `setup -AddNetwork`, config fields, JSON shapes and exit codes are retained. Local interface errors use 50; PowerShell's own binding errors retain its normal nonzero exit behavior. The script does not implement `-WhatIf` or `-Confirm`.

## Optional automatic login

`install` creates or updates **WHUT-Net AutoLogin**, using the current interactive user's token and least privilege. It stores no Windows account password. Configuration, a saved DPAPI credential and at least one trusted network must already exist.

```text
Windows Task Scheduler
  → logon / network / unlock / resume / daily two-minute recovery
  → wscript.exe //B //NoLogo "...\WHUT-Net\wutnet-hidden.vbs"
  → resolved pwsh.exe -NoLogo -NoProfile -NonInteractive
  → whut-net.ps1 auto
  → verify or authenticate, then exit
```

The generated UTF-16 launcher is managed under `%LOCALAPPDATA%\WHUT-Net`. It contains only executable/script paths and fixed arguments. `WScript.Shell.Run(commandLine, 0, True)` hides the child console, waits, then `WScript.Quit` propagates the child's actual exit code. Task `Settings.Hidden` only controls Scheduler visibility. Paths with spaces and Unicode are quoted and VBScript quotes are escaped.

| Trigger | Native definition |
| --- | --- |
| User logon | Logon type 9, current user, `PT5S` delay |
| Network connection | Event type 0, `Microsoft-Windows-NetworkProfile/Operational`, EventID 10000, `PT3S` delay |
| Session unlock | Session-state-change type 11, StateChange 8 (`SessionUnlock`), current user, `PT3S` delay |
| Resume | Event type 0, System log, provider `Microsoft-Windows-Power-Troubleshooter`, EventID 1, `PT3S` delay |
| Recovery fallback | Daily type 2, installation day's local midnight StartBoundary, DaysInterval 1, no EndBoundary; repeat `PT2M` for `P1D`, StopAtDurationEnd false |

The daily window restarts every day, including after the first day. It is active throughout the day while the user's interactive token is available; it does not wake the computer. `StartWhenAvailable` permits catch-up. Each process has a `PT2M` execution limit, `IgnoreNew` overlapping-instance policy, a local auto mutex, 30-second success cooldown and failure backoff of 30, 120 then 300 seconds. Healthy Internet causes an early exit; unknown networks are never auto-enrolled. No polling loop runs inside PowerShell.

Installation constructs the full task afresh, asks Windows to validate its XML with `TASK_VALIDATE_ONLY`, writes/readback-checks a temporary launcher and safely probes WSH by running only `pwsh -Command "exit 73"`. The distinctive expected result proves child execution even if a blocked host returns zero. It atomically replaces the managed launcher only after that probe passes, then registers with `TASK_CREATE_OR_UPDATE`. WSH/VBScript unavailability, policy blocking or launcher failure stops installation; no direct visible-console fallback is used. An existing launcher survives generation/probe failure. Registration failure reports its actual error and keeps configuration, credentials and the prepared launcher for retry. Resolve the cause and rerun `install`; do not edit a manual VBS in another directory.

Historical reconnect and supplied hidden-window/unlock observations remain separate from new offline and safe local integration results in [field validation](FIELD_VALIDATION.md). They do not establish universal standby compatibility.

The executable resolver prefers `%LOCALAPPDATA%\Microsoft\WindowsApps\pwsh.exe`, then `$PSHOME\pwsh.exe`, then one unambiguous installed application candidate. The Store alias survives package-version changes. Re-run `install` after moving the script.



## Stop automation, remove trust or uninstall

Each invocation is finite and exits. The client has **no logout command**: ending the script, removing trust or uninstalling does not terminate the campus account session. Use the campus portal for server-side logout.

To suspend automation while retaining saved credentials and registrations, inspect the named task, then explicitly disable it:

```powershell
Get-ScheduledTask -TaskName 'WHUT-Net AutoLogin' -ErrorAction SilentlyContinue
Disable-ScheduledTask -TaskName 'WHUT-Net AutoLogin'
# When wanted again:
Enable-ScheduledTask -TaskName 'WHUT-Net AutoLogin'
```

These are Windows Task Scheduler commands, not client subcommands. Confirm the task's action is your WUTNet script first. Disabling prevents future triggers; inspect any currently running invocation separately.

`remove-network -NetworkId '<listed-id>'` forgets one registration and prevents automatic authentication on it; it does not remove the account/password or log out. Use `networks -Json` to select the exact ID.

**Uninstall is destructive.** v1.6.0 first removes `WHUT-Net AutoLogin`, then deletes `%LOCALAPPDATA%/WHUT-Net` (configuration, DPAPI credential, logs, auto state and generated launcher). Only successful deletion or `ERROR_FILE_NOT_FOUND` from task deletion permits state removal. Access denial, service connection failure and ambiguous errors return 1 and preserve all local state for retry. Offline regressions check the order and each outcome. Historical v1.4.0 assets can clear state and return 0 after task-removal failure; they remain unchanged, and their exit 0 is not proof of removal.

Before uninstall, verify/disable the matching task and preserve any local records you need in a private location. Do not point the state directory through a junction or share. Afterward verify in Task Scheduler that the task is gone; resolve permission/COM errors there if it remains. The script file itself remains and can be removed separately once no task points at it:

```powershell
./whut-net.ps1 uninstall
Get-ScheduledTask -TaskName 'WHUT-Net AutoLogin' -ErrorAction SilentlyContinue
```

There is no automatic backup/undo for credential replacement, registration removal or uninstall. Re-run `setup` and explicitly register networks to recreate state. DPAPI `CurrentUser` credentials are not a portable backup for another Windows account or machine. An encrypted credential plus its associated account/network config remains sensitive; never attach them to an issue.

## Troubleshooting and exit codes

| Symptom | Check |
| --- | --- |
| Empty reply from server | Confirm WHUT connectivity and discover a fresh campus session. The portal may be unreachable or the captured URL stale. Do not reuse an old `/api/r/<nasId>?...` URL. |
| `ProtocolChanged` / exit 13 | WHUT frontend/API shape or redirect path may have changed. Run `diagnose`; do not bypass the allowlist. |
| No physical fingerprint | Check WHUT connectivity, multiple physical uplinks and complete IPv4/gateway data. TUN route ownership is excluded from selection; an unmatched campus `userip` fails closed. |
| Different campus/network refused | Connect there and explicitly run `trust-current -Label "WHUT-DORM"` (or `setup -AddNetwork`). No network is trusted merely because its profile name looks familiar. |
| PowerShell not found / task install fails | Verify PowerShell 7.2+ and its Store App Execution Alias at `%LOCALAPPDATA%\Microsoft\WindowsApps\pwsh.exe`. Multiple ambiguous fallback candidates are refused. |
| Hidden launcher validation fails | Verify Windows Script Host/VBScript is available and allowed by local/application-control policy. The installer does not change policy. Normal manual commands do not need WSH. |
| HTTP warning | Expected: DPAPI protects storage, while WHUT's portal itself uses HTTP. |
| Script execution blocked | Use PowerShell 7.2+ and review the downloaded script. Unblock only that file if local policy permits. |

When `diagnose` shows Internet OK, WHUT account status remains unchecked. Local logs can be inspected with `Get-Content "$env:LOCALAPPDATA\WHUT-Net\whut-net.log" -Tail 50`; review any diagnostic output before sharing.

| Exit | Meaning |
| ---: | --- |
| 0 | Command completed. For `inspect`, check the availability fields. For `auto`, this can also mean the run was skipped. |
| 1 | Uninstall could not remove the scheduled task. Local state is preserved for a retry. |
| 10 | Account offline |
| 11 | Portal not found or session `nasId` missing |
| 12 | Untrusted network/destination or unsafe API path |
| 13 | Unsupported or changed protocol |
| 14 | New verified WHUT network requires explicit registration |
| 20 | Authentication explicitly rejected |
| 21 | Additional verification required |
| 22 | CSRF/bootstrap request failed |
| 30 | Portal/API unavailable |
| 31 | Discovery exhausted after probe timeouts |
| 40 | Network, task registration or post-authentication verification failure |
| 50 | Local config, credential or executable-resolution error |
