"""Ouverture et lecture des fichiers, en se méfiant de leur contenu."""
import gzip
import sys
from datetime import datetime

from .journal import analyser_ligne

# bien plus long que ce que syslog écrit normalement
TAILLE_MAX = 8192
MAX_EVENEMENTS = 1_000_000


class TropDEvenements(ValueError):
    pass


def lignes_bornees(flux, ecartees):
    """Comme "for ligne in flux", sans jamais charger une ligne géante en mémoire."""
    while True:
        ligne = flux.readline(TAILLE_MAX)
        if not ligne:
            return
        if len(ligne) == TAILLE_MAX and not ligne.endswith("\n"):
            # on jette la suite, sinon la fin serait lue comme une nouvelle ligne
            while ligne and not ligne.endswith("\n"):
                ligne = flux.readline(TAILLE_MAX)
            ecartees.append(1)
            continue
        yield ligne


def ouvrir(chemin):
    # logrotate compresse les anciens journaux
    ouvreur = gzip.open if chemin.endswith(".gz") else open
    # newline="\n" est important : par défaut Python coupe aussi sur "\r", et un nom
    # de compte contenant "\r" permettrait alors de fabriquer une fausse ligne
    return ouvreur(chemin, "rt", encoding="utf-8", errors="replace", newline="\n")


def lire(chemins, maximum=MAX_EVENEMENTS):
    """Retourne les événements et le nombre de lignes trop longues ignorées."""
    maintenant = datetime.now()
    evenements, ecartees = [], []

    def ajouter(flux):
        for ligne in lignes_bornees(flux, ecartees):
            evenements.extend(analyser_ligne(ligne, maintenant))
            # on s'arrête franchement : un résultat partiel serait trompeur
            if len(evenements) > maximum:
                raise TropDEvenements(f"plus de {maximum} événements")

    for chemin in chemins:
        if chemin == "-":
            sys.stdin.reconfigure(encoding="utf-8", errors="replace", newline="\n")
            ajouter(sys.stdin)
        else:
            with ouvrir(chemin) as fichier:
                ajouter(fichier)

    return evenements, len(ecartees)
