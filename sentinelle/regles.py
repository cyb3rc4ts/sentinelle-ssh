"""Règles de détection sur des fenêtres de temps glissantes."""
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta
from operator import attrgetter
from typing import NamedTuple

GRAVITES = ["critique", "haute", "moyenne"]
UNE_HEURE = timedelta(hours=1)


class Alerte(NamedTuple):
    gravite: str
    regle: str
    ip: str  # vide quand l'attaque vient de plusieurs adresses
    date: datetime
    nombre: int
    compte: str = ""


class Fenetre:
    """Les échecs récents, et combien de comptes ou d'adresses différents on y trouve."""

    def __init__(self, duree, champ):
        self.duree = duree
        self.cle = attrgetter(champ)
        self.echecs = deque()
        # tenu à jour au fil de l'eau : tout recompter à chaque ligne serait trop lent
        self.distincts = Counter()

    def __len__(self):
        return len(self.echecs)

    def ajouter(self, evenement):
        self.echecs.append(evenement)
        self.distincts[self.cle(evenement)] += 1

    def purger(self, maintenant):
        while self.echecs and maintenant - self.echecs[0].date > self.duree:
            valeur = self.cle(self.echecs.popleft())
            self.distincts[valeur] -= 1
            if not self.distincts[valeur]:
                del self.distincts[valeur]


class Registre:
    """Garde une seule alerte tant qu'une même attaque continue."""

    def __init__(self):
        self.alertes = []
        self.en_cours = {}  # (règle, ip, compte) -> (position, dernier déclenchement)

    def signaler(self, alerte, duree):
        cle = (alerte.regle, alerte.ip, alerte.compte)
        position, dernier = self.en_cours.get(cle, (None, None))

        if position is None or alerte.date - dernier > duree:
            position = len(self.alertes)
            self.alertes.append(alerte)
        elif alerte.nombre > self.alertes[position].nombre:
            self.alertes[position] = self.alertes[position]._replace(nombre=alerte.nombre)

        self.en_cours[cle] = (position, alerte.date)

    def triees(self):
        return sorted(self.alertes, key=lambda a: (GRAVITES.index(a.gravite), a.date))


def detecter(evenements, seuil=5, seuil_comptes=4, fenetre=timedelta(minutes=5),
             seuil_lent=20, seuil_adresses=5):
    par_ip = defaultdict(lambda: Fenetre(fenetre, "compte"))
    par_ip_lent = defaultdict(lambda: Fenetre(UNE_HEURE, "compte"))
    par_compte = defaultdict(lambda: Fenetre(fenetre, "ip"))
    registre = Registre()

    for e in sorted(evenements, key=attrgetter("date")):
        rapide, lente, cible = par_ip[e.ip], par_ip_lent[e.ip], par_compte[e.compte]
        for f in (rapide, lente, cible):
            f.purger(e.date)

        if e.reussi:
            suspecte = (
                len(rapide) >= seuil
                or len(rapide.distincts) >= seuil_comptes
                or len(lente) >= seuil_lent
                # l'adresse faisait partie d'une attaque distribuée sur ce compte
                or (e.ip in cible.distincts and len(cible.distincts) >= seuil_adresses)
            )
            if suspecte:
                registre.signaler(
                    Alerte("critique", "connexion après échecs", e.ip, e.date,
                           max(len(rapide), len(lente)), e.compte),
                    fenetre)
            continue

        for f in (rapide, lente, cible):
            f.ajouter(e)

        if len(rapide) >= seuil:
            registre.signaler(
                Alerte("moyenne", "force brute", e.ip, e.date, len(rapide)), fenetre)
        elif len(lente) >= seuil_lent:
            registre.signaler(
                Alerte("moyenne", "force brute lente", e.ip, e.date, len(lente)), UNE_HEURE)

        if len(rapide.distincts) >= seuil_comptes:
            registre.signaler(
                Alerte("haute", "pulvérisation", e.ip, e.date, len(rapide.distincts)),
                fenetre)

        if len(cible.distincts) >= seuil_adresses:
            registre.signaler(
                Alerte("haute", "attaque distribuée", "", e.date, len(cible.distincts),
                       e.compte),
                fenetre)

    return registre.triees()
