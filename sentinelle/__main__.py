import argparse
import ipaddress
import json
import os
import sys
import zlib
from datetime import timedelta

from . import __version__
from .lecture import MAX_EVENEMENTS, TropDEvenements, lire
from .regles import detecter


def entier_positif(texte):
    valeur = int(texte)
    if valeur < 1:
        raise argparse.ArgumentTypeError("doit être au moins égal à 1")
    return valeur


def minutes(texte):
    valeur = entier_positif(texte)
    if valeur > 7 * 24 * 60:
        raise argparse.ArgumentTypeError("une semaine au maximum")
    return valeur


def reseau(texte):
    # strict=False pour accepter 192.168.1.10/24
    return ipaddress.ip_network(texte, strict=False)


def lire_arguments(argv):
    p = argparse.ArgumentParser(prog="sentinelle",
                                description="Détecte des attaques dans un journal SSH.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("journaux", nargs="+", metavar="journal",
                   help="auth.log, fichier .gz, ou - pour l'entrée standard")
    p.add_argument("--seuil", type=entier_positif, default=5, help="échecs avant alerte")
    p.add_argument("--comptes", type=entier_positif, default=4,
                   help="comptes visés avant alerte")
    p.add_argument("--fenetre", type=minutes, default=5, help="durée en minutes")
    p.add_argument("--seuil-lent", type=entier_positif, default=20,
                   help="échecs en une heure avant alerte")
    p.add_argument("--adresses", type=entier_positif, default=5,
                   help="adresses visant un même compte avant alerte")
    p.add_argument("--ignorer", type=reseau, action="append", default=[],
                   metavar="RESEAU", help="réseau de confiance (répétable)")
    p.add_argument("--max-evenements", type=entier_positif, default=MAX_EVENEMENTS,
                   help="limite pour ne pas saturer la mémoire")
    p.add_argument("--json", action="store_true", help="sortie JSON")
    return p.parse_args(argv)


def est_ignoree(ip, reseaux):
    adresse = ipaddress.ip_address(ip)
    return any(adresse in r for r in reseaux)


def afficher(alertes, total):
    for a in alertes:
        # !r neutralise les caractères de contrôle d'un nom de compte hostile
        cible = f" compte={a.compte[:64]!r}" if a.compte else ""
        source = a.ip or "plusieurs IP"
        print(f"[{a.gravite.upper()}] {a.date.astimezone():%d/%m %H:%M:%S} {source} : "
              f"{a.regle} ({a.nombre}){cible}")
    print(f"{len(alertes)} alerte(s), {total} événement(s) analysé(s)")


def main(argv=None):
    args = lire_arguments(argv)
    # la console Windows et Git Bash ne savent pas écrire tous les caractères, et un
    # attaquant choisit les noms de compte : on les échappe au lieu de planter
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")

    try:
        evenements, ecartees = lire(args.journaux, args.max_evenements)
    except (OSError, EOFError, zlib.error) as erreur:  # les deux derniers : .gz abîmé
        print(f"sentinelle : lecture impossible : {erreur}", file=sys.stderr)
        return 2
    except TropDEvenements as erreur:
        print(f"sentinelle : {erreur}, découpe le journal ou augmente "
              "--max-evenements", file=sys.stderr)
        return 2

    if ecartees:
        print(f"Attention : {ecartees} ligne(s) trop longue(s) ignorée(s).",
              file=sys.stderr)
    if not evenements:
        print("Attention : aucune connexion SSH reconnue.", file=sys.stderr)

    surveilles = [e for e in evenements if not est_ignoree(e.ip, args.ignorer)]
    alertes = detecter(surveilles, args.seuil, args.comptes,
                       timedelta(minutes=args.fenetre),
                       seuil_lent=args.seuil_lent, seuil_adresses=args.adresses)

    try:
        if args.json:
            print(json.dumps([a._asdict() for a in alertes],
                             default=lambda d: d.astimezone().isoformat(), indent=2))
        else:
            afficher(alertes, len(evenements))
        sys.stdout.flush()
    except BrokenPipeError:
        # "sentinelle ... | head" : le lecteur est parti, on garde le bon code de sortie
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())

    if any(a.gravite == "critique" for a in alertes):
        return 3
    return 1 if alertes else 0


def cli():
    try:
        sys.exit(main())
    except KeyboardInterrupt:  # Ctrl+C pendant un "journalctl -f | sentinelle -"
        sys.exit(130)


if __name__ == "__main__":
    cli()
