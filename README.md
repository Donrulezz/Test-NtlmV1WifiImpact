# Test-NtlmV1WifiImpact

**Find out in seconds whether a Windows PC loses 802.1X Wi-Fi, wired or VPN sign-in after the October 2026 update
(KB5127648 on Windows 11, KB5126646 on Windows Server 2025), and why.**

From the October 2026 update, if `BlockNtlmv1SSO` is not set, Windows switches from Audit to **Enforce** and blocks
NTLMv1-derived single sign-on credentials (Microsoft 365 message center MC1508562). PEAP / EAP-MSCHAPv2 profiles that sign in
with the user's Windows credentials then fail, while typing the password by hand still works. Devices with Credential Guard
running, certificate-based profiles (EAP-TLS / PEAP-TLS), PSK networks and manually typed credentials are not affected.

The script is read-only. It changes nothing.

```powershell
.\Test-NtlmV1WifiImpact.ps1
.\Test-NtlmV1WifiImpact.ps1 -Csv \\server\share\ntlmv1-$env:COMPUTERNAME.csv   # one CSV per PC, e.g. from a startup script
```

```
NTLMv1 SSO check on PC-0142
  October update installed : KB5127648
  BlockNtlmv1SSO           : not set: Enforce after the October update
  Credential Guard running : False
  Event 4025, last 14 days : 37

Kind  Profile   Method              UsesWindowsLogon Verdict
----  -------   ------              ---------------- -------
Wi-Fi CorpWiFi  PEAP + EAP-MSCHAPv2             True AFFECTED: PEAP-MSCHAPv2 with Windows logon credentials, Enforce mode
```

## Run it across a fleet with Intune Remediations

Upload `Test-NtlmV1WifiImpact.ps1` as the **detection script** of a Remediations package in the Intune admin
center. No remediation script is needed: the report then lists every device with an issue. Intune cannot pass
parameters, so the script switches to detection mode by itself when the Intune Management Extension runs it from
`C:\Windows\IMECache\HealthScripts`. On one PC, `-Detection` gives the same output.

- Run this script using the logged-on credentials: **No** (runs as SYSTEM, so the event log and Credential Guard
  checks work). Profiles that exist only for one user may not show when the script runs as SYSTEM.
- Exit code 1 = at least one profile is AFFECTED or AT RISK. Exit code 0 = nothing depends on NTLMv1 SSO.
- One output line (Intune keeps up to 2,048 characters), shown per device in the Remediations report and its CSV export:

```
AFFECTED: 1 of 2 802.1X profiles use PEAP-MSCHAPv2 with Windows logon credentials (Wi-Fi CorpWiFi); update KB5127648; BlockNtlmv1SSO not set; Credential Guard False; event 4025 (14 days) 37
```

Remediations need Windows Enterprise E3/E5 or Education A3/A5 licences (Microsoft's requirement). Without them, use
`-Csv` from a startup script instead.

## What it reads

| Check | Source |
|---|---|
| October update installed | `Get-HotFix` (KB5127648, KB5126646) |
| Enforce or Audit | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0\BlockNtlmv1SSO` (missing = Enforce after the update) |
| Credential Guard | `Win32_DeviceGuard.SecurityServicesRunning` contains 1 |
| 802.1X profiles | `netsh wlan / lan export profile`: EAP types (13 EAP-TLS, 25 PEAP, 26 EAP-MSCHAPv2) and `UseWinLogonCredentials` |
| Blocked sign-ins | `Microsoft-Windows-NTLM/Operational`, event 4025, last 14 days |

## What to do when it says AFFECTED

- **Quick and temporary:** set the DWORD `BlockNtlmv1SSO = 0` under the key above, with Group Policy Preferences or Intune.
  This turns the weaker NTLMv1-derived SSO back on, so treat it as a bridge.
- **Lasting:** move the Wi-Fi, wired and VPN profiles to certificate-based sign-in (EAP-TLS or PEAP-TLS), or turn on
  Credential Guard where the hardware supports it.

Run it as administrator for the event log and Device Guard results. Windows PowerShell 5.1 or PowerShell 7.

MIT licensed. Not affiliated with Microsoft. Check Microsoft's KB5127648 article and MC1508562 before changing production
settings.

## Need it done?
Many PCs, or no time to move Wi-Fi to certificates? The step-by-step fix (stop-gap by Group Policy or Intune, then
EAP-TLS) is at [deadlinefix.com](https://deadlinefix.com/fix/windows-kb5127648-8021x-wifi-vpn-sign-in). The script stays free.
