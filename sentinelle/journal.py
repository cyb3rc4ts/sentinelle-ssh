"""Lecture des journaux OpenSSH, au format syslog classique ou ISO 8601."""
import ipaddress
import re
from datetime import datetime, timedelta, timezone
from typing import NamedTuple

# Attention : le nom de compte est choisi par l'attaquant, il peut très bien contenir
# "from 1.2.3.4 port 22 ssh2". Le ".*" gourmand et le "$" font qu'on garde toujours
# le dernier "from", celui que sshd a écrit lui-même.
#
# Les échecs "publickey" sont volontairement ignorés : un client normal essaie
# souvent plusieurs clés avant de trouver la bonne.
LIGNE = re.compile(
    r"^(?P<date>\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2} +\d+ [\d:]{8}) \S+ "
    r"sshd(?:-session|-auth)?\[\d+\]: "
    r"(?:message repeated (?P<repetitions>\d{1,4}) times: \[ )?"
    r"(?P<etat>Failed (?:password|keyboard-interactive/pam)"
    r"|Accepted (?:password|publickey|keyboard-interactive/pam)) for "
    r"(?:invalid user )?(?P<compte>.*) from (?P<ip>\S+) port \d+ ssh2(?:: .*)?\]?$"
)


class Evenement(NamedTuple):
    date: datetime
    ip: str
    compte: str
    reussi: bool


def lire_date(texte, maintenant):
    if texte[0].isdigit():
        # avant Python 3.11, fromisoformat ne comprend ni "Z" ni "+0100"
        texte = re.sub(r"Z$", "+00:00", texte)
        texte = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", texte)
        return datetime.fromisoformat(texte).astimezone(timezone.utc)

    # syslog ne note pas l'année : on essaie celle-ci, puis la précédente
    for annee in (maintenant.year, maintenant.year - 1):
        try:
            date = datetime.strptime(f"{annee} {texte}", "%Y %b %d %H:%M:%S")
        except ValueError:
            continue  # typiquement un 29 février
        if date <= maintenant + timedelta(days=1):
            # en UTC, sinon le passage à l'heure d'hiver écarte d'une heure deux
            # essais qui se suivent
            return date.astimezone(timezone.utc)
    raise ValueError(f"date illisible : {texte}")


def lire_ip(texte):
    ip = ipaddress.ip_address(texte.split("%")[0])  # fe80::1%eth0
    # ::ffff:10.0.0.1 et 10.0.0.1 désignent la même machine
    return str(getattr(ip, "ipv4_mapped", None) or ip)


def analyser_ligne(ligne, maintenant=None):
    """Retourne les événements d'une ligne (liste vide si elle ne nous concerne pas)."""
    m = LIGNE.match(ligne.rstrip())
    if not m:
        return []
    try:
        ip = lire_ip(m["ip"])
        date = lire_date(m["date"], maintenant or datetime.now())
    except (ValueError, OverflowError):  # date absurde comprise
        return []
    evenement = Evenement(date, ip, m["compte"], m["etat"].startswith("Accepted"))
    return [evenement] * int(m["repetitions"] or 1)
