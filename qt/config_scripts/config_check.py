import subprocess
import os
import re
import json

pshell_path = os.environ["WINDIR"] + "\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"

report = {}

def get_network_visibility():
    res = subprocess.run([pshell_path, 'Get-NetConnectionProfile | Out-String | Select-String -Pattern Public'], capture_output=True, text=True)
    if len(res.stdout) > 0:
        report["network_visibility"] = {
            "result": "Public",
            "status": "OK",
            "comment": None
        }
    else:
        report["network_visibility"] = {
            "result": "Private",
            "status": "Warning",
            "comment": "Your device is visible to others on this network. If this is not your home network, set it to public."
        }


def get_firewall_status():
    res = subprocess.run([pshell_path, 'Get-NetFirewallProfile | Where-Object Enabled -eq "True" | measure | select -expand Count'], capture_output=True, text=True)
    if res.stdout.strip() != "3":
        report["firewall_status"] = {
            "result": "Missing firewall protections",
            "status": "Fail",
            "comment": "Your firewalls are not fully enabled. Enable them in Windows Defender firewall settings."
        }
    else:
        report["firewall_status"] = {
            "result": "Enabled",
            "status": "OK",
            "comment": None
        }
    


def get_remote_desktop_status():
    res = subprocess.run([pshell_path, 'Get-ItemPropertyValue "HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server" fDenyTSConnections'], capture_output=True, text=True)
    if res.stdout.startswith("0"):
        report["remote_desktop"] = {
            "result": "Enabled",
            "status": "Warning",
            "comment": "Remote desktop permissions are enabled. This could result in users gaining access to your computer for malicious purposes."
        }
    else:
        report["remote_desktop"] = {
            "result": "Disabled",
            "status": "OK",
            "comment": None
        }

def check_llmnr():
    res = subprocess.run([pshell_path, '$(Get-ItemProperty -Path "HKLM:\\Software\\Policies\\Microsoft\\Windows NT\\DNSClient" -name EnableMulticast).EnableMulticast'], capture_output=True, text=True)
    if res.stdout.startswith("1"):
        report["LLMNR"] = {
            "result": "Enabled",
            "status": "Fail",
            "comment": "LLMNR is not considered safe anymore and should be disabled."
        }
    else:
        report["LLMNR"] = {
            "result": "Disabled",
            "status": "OK",
            "comment": None
        }


def check_defender():
    res = subprocess.run([pshell_path, 'Get-MpPreference | Select-Object MAPSReporting, DisableRealtimeMonitoring, DisableScriptScanning | Format-Table -HideTableHeaders | Out-String'], capture_output=True, text=True)
    output = res.stdout.replace("\n", "")
    output = re.sub(r"\s+", " ", output.strip()).split(" ")

    if output[0] == "0" or output[0] == "":
        report["Defender_Cloud_Reporting"] = {
            "result": "Disabled",
            "status": "Fail",
            "comment": "Enable cloud-delivered protection in Windows Defender settings. Your computer is potentially at risk."
        }
    else:
        report["Defender_Cloud_Reporting"] = {
            "result": "Enabled",
            "status": "OK",
            "comment": None
        }

    if output[1] == "True":
       report["Defender_Realtime"] = {
            "result": "Disabled",
            "status": "Fail",
            "comment": "Enable real-time protection in Windows Defender settings. Your computer is potentially at risk."
        }
    else:
        report["Defender_Realtime"] = {
            "result": "Enabled",
            "status": "OK",
            "comment": None
        }

    if output[2] == "True":
        report["Defender_Script_Scanning"] = {
            "result": "Disabled",
            "status": "Fail",
            "comment": "Enable automatic script scanning in Windows Defender settings. Your computer is potentially at risk."
        }
    else:
        report["Defender_Script_Scanning"] = {
            "result": "Enabled",
            "status": "OK",
            "comment": None
        }


if __name__ == "__main__":
    get_network_visibility()
    get_firewall_status()
    get_remote_desktop_status()
    check_llmnr()
    check_defender()
    print(json.dumps(report, indent=2))