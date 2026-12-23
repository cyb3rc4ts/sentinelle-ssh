# Sentinelle SSH

Un petit outil pour repérer les attaques par mot de passe dans les journaux OpenSSH.
Python 3.9 ou plus récent, aucune dépendance.

## Installation

Avec [pipx](https://pipx.pypa.io), sans cloner le dépôt :

    pipx install git+https://github.com/cyb3rc4ts/sentinelle-ssh

Ou depuis les sources :

    python3 -m venv .venv
    . .venv/bin/activate
    pip install .

## Utilisation

    sentinelle exemples/auth.log
    sudo .venv/bin/sentinelle /var/log/auth.log /var/log/auth.log.2.gz

Avec systemd, on peut lire directement le journal :

    sudo journalctl -o short-iso _UID=0 _COMM=sshd _COMM=sshd-session _COMM=sshd-auth | sentinelle -

`sentinelle --help` liste les options : seuils, fenêtre, réseaux à ignorer (`--ignorer
10.0.0.0/8`), sortie JSON.

## Exemple

    $ sentinelle exemples/auth.log
    [CRITIQUE] 21/12 09:02:48 192.0.2.99 : connexion après échecs (5) compte='deploy'
    [HAUTE] 21/12 09:01:30 198.51.100.7 : pulvérisation (4)
    [MOYENNE] 21/12 09:00:15 203.0.113.50 : force brute (6)
    [MOYENNE] 21/12 09:02:45 192.0.2.99 : force brute (5)
    4 alerte(s), 17 événement(s) analysé(s)

## Règles

| Alerte | Condition | Fenêtre | Gravité |
|---|---|---|---|
| Force brute | 5 échecs depuis une adresse | 5 min | moyenne |
| Force brute lente | 20 échecs depuis une adresse | 1 h | moyenne |
| Pulvérisation | 4 comptes visés par une adresse | 5 min | haute |
| Attaque distribuée | 5 adresses sur un même compte | 5 min | haute |
| Connexion après échecs | une réussite alors qu'un de ces seuils est atteint | | critique |

La fenêtre de 5 minutes est réglable, celle d'une heure est fixe.

Codes de sortie : 0 rien à signaler, 1 alerte, 3 alerte critique, 2 erreur
d'utilisation ou de lecture.

## Sécurité

- N'importe quel utilisateur local peut écrire une fausse ligne « sshd » dans syslog
  avec `logger`. Avec journalctl, filtrer sur `_UID=0` et `_COMM` évite ça ;
  `-t sshd` ne suffit pas.
- Un nom de compte piégé (faux « from », retour chariot) ne fait pas accuser une
  autre adresse.
- Les noms de compte sont échappés et tronqués à l'affichage.
- Les lignes géantes et les répétitions démesurées sont écartées.
- Au-delà d'un million d'événements, l'outil s'arrête avec une erreur.
- L'outil lit seulement, il ne bloque rien.

## Limites

- C'est un petit projet, il ne remplace ni Fail2ban ni un SIEM.
- Les événements sont gardés en mémoire.
- Une attaque qui change à la fois d'adresse et de compte passe sous le radar.
- Les échecs par clé publique ne sont pas comptés.
- Un utilisateur qui se trompe souvent peut déclencher une fausse alerte.

## Surveiller en continu

Cet outil analyse un journal à la demande. Pour surveiller plusieurs serveurs et bloquer
les attaquants, voir [Sentinelle Defense](https://github.com/cyb3rc4ts/sentinelle-defense).

## Licence

MIT, voir `LICENSE`.

## Tests

    python -m unittest discover -s tests
