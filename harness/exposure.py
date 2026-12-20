"""One catalogue of ports: service name and exposure category.

Every place that describes a finding (cards, tracker rows, text output) reads
from here, so a finding reads the same wherever it is shown.
"""

from __future__ import annotations

# port: (service label, category)
SERVICES = {
    "502": ("Modbus", "Industrial protocol"), "102": ("S7", "Industrial protocol"),
    "20000": ("DNP3", "Industrial protocol"), "44818": ("EtherNet/IP", "Industrial protocol"),
    "47808": ("BACnet", "Industrial protocol"), "1911": ("Niagara Fox", "Industrial protocol"),
    "4911": ("Niagara Fox", "Industrial protocol"), "2404": ("IEC-104", "Industrial protocol"),
    "22": ("SSH", "Remote access"), "23": ("Telnet", "Remote access"), "3389": ("RDP", "Remote access"),
    "5900": ("VNC", "Remote access"), "5985": ("WinRM", "Remote access"), "5986": ("WinRM", "Remote access"),
    "445": ("SMB", "Remote access"), "4172": ("PCoIP", "Remote access"),
    "161": ("SNMP", "Device management"), "623": ("IPMI", "Device management"),
    "1433": ("SQL Server", "Database"), "1521": ("Oracle", "Database"), "3306": ("MySQL", "Database"),
    "5432": ("PostgreSQL", "Database"),
    "21": ("FTP", "File transfer"),
    "25": ("SMTP", "Mail"), "587": ("SMTP", "Mail"),
    "500": ("IKE", "VPN"), "4500": ("IPsec", "VPN"),
    "1720": ("H.323", "Voice and video"), "5060": ("SIP", "Voice and video"), "5061": ("SIP", "Voice and video"),
    "554": ("RTSP", "Voice and video"), "2000": ("SCCP", "Voice and video"),
    "5222": ("XMPP", "Voice and video"), "5269": ("XMPP", "Voice and video"),
    "53": ("DNS", "DNS"),
    "123": ("NTP", "Time service"),
    "80": ("HTTP", "Web"), "443": ("HTTPS", "Web"), "8080": ("HTTP", "Web"), "8443": ("HTTPS", "Web"),
    "8081": ("HTTP", "Web"),
}

# Most concerning first: an IP with SSH and HTTPS is described as "Remote access".
CATEGORY_ORDER = ["Industrial protocol", "Remote access", "Device management", "Database", "File transfer", "Mail",
                  "VPN", "Voice and video", "DNS", "Time service", "Web", "Other"]

# Ports that raise a finding to High when they open.
RISKY_PORTS = {"3389", "22", "23", "5900", "445", "5985", "5986", "502", "102", "20000", "44818",
               "47808", "1911", "4911", "2404", "161", "623"}

SEP = " \u00b7 "   # middle dot between ports


def chips(ports, risky=RISKY_PORTS) -> tuple[str, str, str]:
    """(all ports, risky ports, other ports), each "<port> <service>" joined for display."""
    allp, risk, other = [], [], []
    unique = {str(p).strip() for p in ports if str(p).strip()}
    for p in sorted(unique, key=lambda x: (not x.isdigit(), int(x) if x.isdigit() else 0)):
        label = SERVICES.get(p, ("", ""))[0]
        text = p + (f" {label}" if label else "")
        allp.append(text)
        (risk if p in risky else other).append(text)
    return ", ".join(allp), SEP.join(risk), SEP.join(other)


def category(ports) -> str:
    cats = {SERVICES.get(str(p).strip(), ("", "Other"))[1] for p in ports if str(p).strip()}
    for c in CATEGORY_ORDER:
        if c in cats:
            return c
    return "Other"


# Short plain-language phrase per category, for the cards.
SHORT = {"Industrial protocol": "Industrial protocol reachable", "Remote access": "Remote access open",
         "Device management": "Device management exposed", "Database": "Database port open",
         "File transfer": "File transfer exposed", "Mail": "Mail service exposed", "VPN": "VPN endpoint",
         "Voice and video": "Voice or video service", "DNS": "Public DNS server", "Time service": "NTP time service",
         "Web": "Public web server", "Other": "Other service"}

# Icon name per category (Adaptive Card "Icon" element).
ICONS = {"Industrial protocol": "BuildingFactory", "Remote access": "Desktop", "Device management": "Settings",
         "Database": "Database", "File transfer": "ArrowUpload", "Mail": "Mail", "VPN": "LockClosed",
         "Voice and video": "Call", "DNS": "Link", "Time service": "Clock", "Web": "Globe", "Other": "QuestionCircle"}

# Default passive next step per category. A review step can replace it.
NEXT_STEP = {
    "Industrial protocol": "Confirm with the control system owner whether this protocol should be reachable from the internet.",
    "Remote access": "Confirm with the network team whether public remote access is approved.",
    "Device management": "Check whether this management interface is meant to be public.",
    "Database": "Confirm with the application owner whether this database port should be public.",
    "File transfer": "Check whether this file transfer service is still in use.",
    "Mail": "Confirm this is a known mail gateway.",
    "VPN": "Confirm this is a known VPN endpoint.",
    "Voice and video": "Confirm with the voice team that this service is expected.",
    "DNS": "Confirm this is a known public DNS server.",
    "Time service": "Confirm this time service is meant to be public.",
    "Web": "Confirm the site is known and has an owner on record.",
    "Other": "Look up the owner and confirm the service is expected.",
}
