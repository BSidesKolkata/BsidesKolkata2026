#!/usr/bin/env python3
"""Device-code phishing -> rogue Entra device registration (Huntress, Dec 2026).

Replays the campaign Huntress documented ("M365 Device Code Phishing Campaign
Leads to Hundreds of Rogue Entra ID Registrations", 3 Dec 2026): a victim is
tricked into approving a device-code sign-in for the Microsoft Authentication
Broker; the actor redeems the token from a scripted IP (python-requests),
registers a rogue device (ROADtools default build 10.0.19041.928, MH- + 16
hex name, no hardware ID), obtains a Primary Refresh Token, and keeps access
even after a password reset.

Published indicators used as log content only (Huntress report):
  scripted sign-in IPs: 181.214.147.42, 92.62.251.249, 37.252.11.196,
                       146.103.38.149, 193.109.193.166
  device names:        MH-51FB898341CEA47A (+ DESKTOP- ROADtools default)
  OS build:            10.0.19041.928 (ROADtools default; out of support)
  user-agents:         python-requests/2.32.5, Dsreg/10.0 (Windows 10.0.19041.928)

Nothing here contacts any service: it writes log records describing the chain.
"""
import uuid
from datetime import timedelta, timezone

from lab_common import *  # noqa: F401,F403  (hosts, tokens, event builders)
from generate import http  # noqa: F401  (reuse lab machinery)
from generate_sidecopy import load_append, ensure_data_view

# Victim: the executive-office workstation/user (juicy phishing target)
V = BY_NAME["WS-EXE-01"]
VUSER = V["user"]
UPN = VUSER + "@" + FQDN
OFFICE_NAT = "192.0.2.254"                     # staff egress (matches the ARTEX pack)

# Published scripted sign-in IPs (Huntress table) - lab content only
SCRIPT_IPS = ["181.214.147.42", "92.62.251.249", "37.252.11.196",
              "146.103.38.149", "193.109.193.166"]
MAIN_IP = SCRIPT_IPS[0]                       # the redeeming backend
PROXY_IP = "45.132.248.19"                    # residential proxy (lab-assigned;
                                             # article names the networks, not IPs)
MH_NAME = "MH-51FB898341CEA47A"                # top published device name
DESKTOP_NAME = "DESKTOP-R8K2M4W7"             # ROADtools default pattern
ROAD_BUILD = "10.0.19041.928"                 # ROADtools hardcoded build
UA_PY = "python-requests/2.32.5"
UA_DSREG = f"Dsreg/10.0 (Windows {ROAD_BUILD})"
BROKER = "Microsoft Authentication Broker"
DRS = "Device Registration Service"

# a pool of other users for the scripted spray (like the article's 1186 failures)
SPRAY_USERS = sorted({h["user"] for h in HOSTS if not h["user"].startswith(("svc-", "it-", "ceo-"))})[:12]


def sid():
    return str(uuid.UUID(int=rnd.getrandbits(128), version=4))


def signin_dc(t, upn, ip, ua, code, app, resource=None, interactive=True,
             truth="noise", protocol="none", transfer=None, session=None,
             country="India", city="Kolkata", mfa=True):
    """Entra sign-in record with the device-code fields the hunt pivots on."""
    desc = {0: "Success", 50199: "The user's session token was issued in a "
             "different device code flow than the one currently in progress.",
            50126: "Error validating credentials due to invalid username or password."}[code]
    cat = "SignInLogs" if interactive else "NonInteractiveSignInLogs"
    e = {"event": {"kind": "event", "module": "azure", "dataset": "azure.signinlogs",
                   "category": ["authentication"], "type": ["info"], "action": "Sign-in activity",
                   "outcome": "success" if code == 0 else "failure"},
         "cloud": {"provider": "azure"},
         "source": {"ip": ip},
         "user": {"name": upn.split("@")[0], "domain": FQDN, "email": upn},
         "user_agent": {"original": ua},
         "azure": {"signinlogs": {"category": cat, "result_type": str(code),
                                   "result_description": desc,
                                   "properties": {
                                       "user_principal_name": upn,
                                       "app_display_name": app,
                                       "client_app_used": "Mobile Apps and Desktop clients",
                                       "is_interactive": interactive,
                                       "status": {"error_code": code},
                                       "authentication_requirement":
                                           "multiFactorAuthentication" if mfa else "singleFactorAuthentication",
                                       "authentication_protocol": protocol,
                                       "original_transfer_method": transfer,
                                       "session_id": session or sid(),
                                       "resource_display_name": resource,
                                       "location": {"country": country, "city": city},
                                       "correlation_id": str(uuid.UUID(int=rnd.getrandbits(128), version=4))}}},
         "message": f"Sign-in {upn} from {ip}: {code} {desc[:50]}"}
    emit(t, e, truth)


def audit(t, operation, target_name, os_version=None, hardware_id=None,
          truth="noise", ip=None, ua=None, user=None, result="success"):
    """Entra audit-log record (device registration, password reset, ...)."""
    props = {"device_name": target_name, "device_os_type": "Windows",
             "device_os_version": os_version, "device_hardware_id": hardware_id or "",
             "join_type": "AzureAdJoined" if os_version else None}
    e = {"event": {"kind": "event", "module": "azure", "dataset": "azure.auditlogs",
                   "category": ["iam"], "type": ["creation"] if "Add device" in operation else ["change"],
                   "action": operation, "outcome": result},
         "cloud": {"provider": "azure"},
         "user": {"name": (user or VUSER), "domain": FQDN, "email": (user or VUSER) + "@" + FQDN},
         "source": {"ip": ip or OFFICE_NAT},
         "user_agent": {"original": ua or UA_EDGE},
         "azure": {"auditlogs": {"operation_name": operation, "result": result,
                                  "properties": {k: v for k, v in props.items() if v is not None}}},
         "message": f"Audit {operation}: {target_name}"}
    emit(t, e, truth)


def defender_incident(t, title, user, device, ip, truth="noise"):
    e = {"event": {"kind": "alert", "module": "microsoftdefender", "dataset": "defenderxdr.incidents",
                   "category": ["iam"], "type": ["info"], "action": "attack-disruption",
                   "severity": 70, "outcome": "success"},
         "cloud": {"provider": "azure"},
         "user": {"name": user, "domain": FQDN, "email": user + "@" + FQDN},
         "source": {"ip": ip},
         "defender": {"incident": {"title": title, "alert": "Suspicious Entra device join or registration",
                                    "contained": True, "device_name": device}},
         "message": f"Defender XDR incident: {title} ({user}, {device})"}
    emit(t, e, truth)


def build_noise():
    """A legitimate laptop registration + a legitimate device-code session (FPs)."""
    FP = "false_positive"
    day = (T0 - timedelta(days=1)).replace(hour=9, minute=5, second=0, microsecond=0)
    # IT registers a real laptop: current build, WITH hardware ID, office NAT
    audit(day, "Add device", "LT-FINANCE-4821", os_version="10.0.26100.1742",
          hardware_id="B4F8D2A1-90C3-4E77-8F21-D6A5E2C98810", truth=FP,
          ip=OFFICE_NAT, ua=f"Dsreg/10.0 (Windows 10.0.26100.1742)", user="it-ops")
    signin_dc(day + timedelta(minutes=2), "it-ops@" + FQDN, OFFICE_NAT,
              f"Dsreg/10.0 (Windows 10.0.26100.1742)", 0, BROKER,
              resource=DRS, interactive=False, truth=FP, protocol="none")
    # an admin uses the device-code flow legitimately (CLI tool on a locked-down host)
    day2 = (T0 + timedelta(days=1)).replace(hour=9, minute=40, second=0, microsecond=0)
    signin_dc(day2, "vchen@" + FQDN, OFFICE_NAT, UA_EDGE, 50199, BROKER,
              interactive=True, truth=FP, protocol="deviceCode", transfer="deviceCodeFlow")
    signin_dc(day2 + timedelta(minutes=1), "vchen@" + FQDN, OFFICE_NAT, UA_EDGE, 0,
              "Microsoft Azure CLI", interactive=True, truth=FP,
              protocol="deviceCode", transfer="deviceCodeFlow")


def build_attack():
    A = "attack"
    B = (T0 + timedelta(days=1)).replace(hour=11, minute=20, second=0, microsecond=0)

    def at(m, s=0):
        return B + timedelta(minutes=m, seconds=s, milliseconds=rnd.randint(0, 900))

    # --- Phase 1: the phish. The victim's browser follows the QR/code lure
    t = at(0)
    ev_proxy(t, V, "GET", "https://microsoft.com/link", 302, 415, 0, UA_EDGE, "20.190.160.0", A)
    ev_proxy(at(0, 8), V, "GET", "https://login.microsoftonline.com/common/oauth2/deviceauth", 200,
             690, 21044, UA_EDGE, "20.190.160.0", A)
    ev_proxy(at(0, 35), V, "POST", "https://login.microsoftonline.com/common/oauth2/deviceauth", 200,
             1240, 512, UA_EDGE, "20.190.160.0", A)

    # --- Phase 2: the victim approves the code (from a residential proxy IP)
    sess = sid()
    signin_dc(at(1), UPN, PROXY_IP, UA_EDGE, 50199, BROKER, interactive=True,
              truth=A, protocol="deviceCode", transfer="deviceCodeFlow", session=sess,
              country="United States", city="Austin")
    signin_dc(at(1, 20), UPN, PROXY_IP, UA_EDGE, 0, BROKER, interactive=True,
              truth=A, protocol="deviceCode", transfer="deviceCodeFlow", session=sess,
              country="United States", city="Austin")

    # --- Phase 3: the actor redeems the token (scripted IP, programmatic UA)
    signin_dc(at(2, 30), UPN, MAIN_IP, UA_PY, 0, DRS, resource=DRS,
              interactive=False, truth=A, protocol="none", country="Poland", city="Warsaw")
    # --- Phase 4: rogue device registration (ROADtools defaults)
    audit(at(3), "Add device", MH_NAME, os_version=ROAD_BUILD, hardware_id="",
          truth=A, ip=MAIN_IP, ua=UA_DSREG, user=VUSER)
    # a second ROADtools-default device a minute later (the Operation A overlap)
    audit(at(4), "Add device", DESKTOP_NAME, os_version=ROAD_BUILD, hardware_id="",
          truth=A, ip=MAIN_IP, ua=UA_DSREG, user=VUSER)

    # --- Phase 5: the PRT in use - Azure AD, Office, OneDrive, SharePoint, Exchange
    for i, (app, res) in enumerate((("Microsoft Azure Active Directory", None),
                                    ("Microsoft Office", None),
                                    ("Microsoft Office", "OneDrive"),
                                    ("Microsoft Office", "SharePoint"),
                                    ("Microsoft Office", "Exchange Online"))):
        signin_dc(at(5 + i * 2), UPN, MAIN_IP, UA_PY, 0, app, resource=res,
                  interactive=False, truth=A, protocol="none", country="Poland", city="Warsaw")

    # --- Phase 6: the password reset that doesn't help, then continued access
    reset = (T0 + timedelta(days=1)).replace(hour=14, minute=5, second=0, microsecond=0)
    audit(reset, "Reset user password", VUSER, truth=A, user="it-ops")
    for i in range(2):
        signin_dc(reset + timedelta(minutes=15 + i * 8), UPN, MAIN_IP, UA_PY, 0,
                  "Microsoft Office", resource="Exchange Online", interactive=False,
                  truth=A, protocol="none", country="Poland", city="Warsaw")

    # --- Phase 7: Defender XDR raises the incident (the second source)
    defender_incident((T0 + timedelta(days=1)).replace(hour=16, minute=0, second=7, microsecond=0),
                      "User session compromised by device code phishing (attack disruption)",
                      VUSER, MH_NAME, MAIN_IP, A)

    # --- Phase 8: the scripted backend spraying other accounts (mostly failures)
    t = (T0 + timedelta(days=1)).replace(hour=9, minute=0, second=0, microsecond=0)
    for i, ip in enumerate(SCRIPT_IPS):
        for u in SPRAY_USERS[i::5]:
            t += timedelta(seconds=rnd.randint(20, 90))
            signin_dc(t, u + "@" + FQDN, ip, UA_PY, 50126, "Microsoft Office",
                      interactive=False, truth=A, protocol="none",
                      country="Poland" if i % 2 else "Germany", mfa=False)


HUNTS = """
Suggested hunts (Kibana > Discover, last 7 days):

  KQL  azure.auditlogs.properties.device_name: MH-*
  KQL  azure.auditlogs.properties.device_os_version: "10.0.19041.928"
  KQL  azure.signinlogs.properties.authentication_protocol: deviceCode
  KQL  user_agent.original: "python-requests/2.32.5"
  EQL  sequence by user.name with maxspan=1h [iam where event.action == "Add device"]
         [authentication where event.outcome == "success" and user_agent.original like "*python-requests*"]
"""


def main():
    print(f"Device-code phishing scenario generator  seed={SEED}  T0={iso(T0)}")
    build_noise()
    build_attack()
    cutoff = iso(NOW)
    EVENTS[:] = sorted((e for e in EVENTS if e["@timestamp"] <= cutoff), key=lambda e: e["@timestamp"])
    counts = {}
    for e in EVENTS:
        counts[e["event"]["module"]] = counts.get(e["event"]["module"], 0) + 1
    print(f"built {len(EVENTS)} events: {counts}")
    if DRY_RUN:
        print("DRY_RUN=1: nothing sent")
        return
    load_append()
    ensure_data_view()
    print(HUNTS)
    print("Done. Open Kibana > Discover, pick the BsidesLab data view, set the range to the last 7 days.")


if __name__ == "__main__":
    main()
