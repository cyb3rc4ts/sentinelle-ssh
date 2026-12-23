import contextlib
import gzip
import io
import os
import tempfile
import unittest
from datetime import datetime, timedelta

from sentinelle.__main__ import main
from sentinelle.journal import Evenement, analyser_ligne, lire_date, lire_ip
from sentinelle.lecture import TropDEvenements, lignes_bornees, lire
from sentinelle.regles import detecter

EXEMPLE = os.path.join(os.path.dirname(__file__), "..", "exemples", "auth.log")


def ev(seconde, compte="root", reussi=False, ip="203.0.113.1"):
    date = datetime(2026, 12, 21, 10) + timedelta(seconds=seconde)
    return Evenement(date, ip, compte, reussi)


def regles(evenements):
    return [a.regle for a in detecter(evenements)]


class TestJournal(unittest.TestCase):
    def test_formats(self):
        for date in ("2026-12-21T10:00:00+01:00", "Dec  1 10:00:00"):
            [e] = analyser_ligne(f"{date} srv sshd[7]: Failed password for root "
                                 "from 203.0.113.9 port 22 ssh2")
            self.assertEqual((e.ip, e.compte, e.reussi), ("203.0.113.9", "root", False))

    def test_injection_dans_le_nom_de_compte(self):
        [e] = analyser_ligne("Dec 21 10:00:00 srv sshd[7]: Failed password for invalid user "
                             "x from 10.0.0.1 port 1 ssh2 from 203.0.113.9 port 22 ssh2")
        self.assertEqual(e.ip, "203.0.113.9")

    def test_message_repete(self):
        evenements = analyser_ligne("Dec 21 10:00:00 srv sshd[7]: message repeated 5 times: "
                                    "[ Failed password for root from 203.0.113.9 port 22 ssh2]")
        self.assertEqual(regles(evenements), ["force brute"])

    def test_keyboard_interactive(self):
        [e] = analyser_ligne("Dec 21 10:00:00 srv sshd[7]: Failed keyboard-interactive/pam "
                             "for root from 203.0.113.9 port 22 ssh2")
        self.assertFalse(e.reussi)

    def test_dates_particulieres(self):
        maintenant = datetime(2029, 1, 10)
        self.assertEqual(lire_date("Feb 29 10:00:00", maintenant).year, 2028)
        for texte in ("2026-12-21T10:00:00Z", "2026-12-21T10:00:00+0100"):
            self.assertEqual(lire_date(texte, maintenant).year, 2026)

    def test_date_absurde(self):
        self.assertEqual(analyser_ligne("0001-01-01T00:00:00+23:00 srv sshd[7]: Failed password "
                                        "for root from 203.0.113.9 port 22 ssh2"), [])

    def test_ipv4_dans_ipv6(self):
        self.assertEqual(lire_ip("::ffff:10.0.0.1"), "10.0.0.1")

    def test_repetitions_demesurees(self):
        ligne = ("Dec 21 10:00:00 srv sshd[7]: message repeated 999999999 times: "
                 "[ Failed password for root from 203.0.113.9 port 22 ssh2]")
        self.assertEqual(analyser_ligne(ligne), [])

    def test_changement_d_heure(self):
        # 02:59:5x (été) puis 02:00:0x (hiver) : quelques secondes d'écart
        essais = [f"59:5{i}+02:00" for i in range(3)] + [f"00:0{i}+01:00" for i in range(3)]
        evenements = [e for heure in essais for e in analyser_ligne(
            f"2026-10-25T02:{heure} srv sshd[7]: Failed password for root "
            "from 203.0.113.9 port 22 ssh2")]
        self.assertEqual(regles(evenements), ["force brute"])


class TestRegles(unittest.TestCase):
    def test_seuil_et_fenetre(self):
        self.assertEqual(regles([ev(i) for i in range(4)]), [])
        self.assertEqual(regles([ev(i) for i in range(5)]), ["force brute"])
        self.assertEqual(regles([ev(i * 600) for i in range(5)]), [])

    def test_pulverisation(self):
        self.assertEqual(regles([ev(i, f"u{i}") for i in range(4)]), ["pulvérisation"])

    def test_reussite_apres_echecs(self):
        alertes = detecter([ev(i) for i in range(5)] + [ev(9, reussi=True)])
        self.assertEqual(alertes[0].gravite, "critique")

    def test_deux_attaques_separees(self):
        vagues = [ev(i) for i in range(5)] + [ev(86400 + i) for i in range(5)]
        self.assertEqual(regles(vagues), ["force brute", "force brute"])

    def test_force_brute_lente(self):
        # un essai toutes les deux minutes reste sous le seuil rapide
        self.assertEqual(regles([ev(i * 120) for i in range(25)]), ["force brute lente"])

    def test_attaque_distribuee(self):
        essais = [ev(i, ip=f"198.51.100.{i}") for i in range(5)]
        self.assertEqual(regles(essais), ["attaque distribuée"])
        alertes = detecter(essais + [ev(9, reussi=True, ip="198.51.100.2")])
        self.assertEqual(alertes[0].gravite, "critique")


class TestLecture(unittest.TestCase):
    def test_ligne_geante(self):
        flux = io.StringIO("a" * 50000 + "\n" + "suite\n")
        ecartees = []
        self.assertEqual(list(lignes_bornees(flux, ecartees)), ["suite\n"])
        self.assertEqual(len(ecartees), 1)

    def test_fichier_compresse(self):
        with tempfile.TemporaryDirectory() as dossier:
            chemin = os.path.join(dossier, "auth.log.2.gz")
            with open(EXEMPLE, "rb") as source, gzip.open(chemin, "wb") as f:
                f.write(source.read())
            self.assertEqual(len(lire([chemin])[0]), 17)

    def test_retour_chariot_dans_le_nom(self):
        faux = ("Dec 21 10:00:00 srv sshd[1]: Failed password for root "
                "from 8.8.8.8 port 1 ssh2")
        ligne = ("Dec 21 10:00:00 srv sshd[7]: Failed password for invalid user "
                 f"x\r{faux}\r from 203.0.113.9 port 22 ssh2\n")
        with tempfile.TemporaryDirectory() as dossier:
            chemin = os.path.join(dossier, "auth.log")
            with open(chemin, "wb") as f:
                f.write(ligne.encode())
            self.assertEqual([e.ip for e in lire([chemin])[0]], ["203.0.113.9"])

    def test_trop_d_evenements(self):
        with self.assertRaises(TropDEvenements):
            lire([EXEMPLE], maximum=10)


class TestCommande(unittest.TestCase):
    def test_ligne_de_commande(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main([EXEMPLE]), 3)
            self.assertEqual(main([EXEMPLE, "--ignorer", "0.0.0.0/0"]), 0)

    def test_sortie_qui_ne_connait_pas_les_caracteres(self):
        ligne = ("2026-12-21T10:00:00+01:00 srv sshd[7]: Accepted password for \u0430dmin "
                 "from 203.0.113.9 port 22 ssh2\n")
        echec = ligne.replace("Accepted", "Failed")
        with tempfile.TemporaryDirectory() as dossier:
            chemin = os.path.join(dossier, "auth.log")
            with open(chemin, "w", encoding="utf-8") as f:
                f.write(echec * 5 + ligne)
            sortie = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
            with contextlib.redirect_stdout(sortie):
                self.assertEqual(main([chemin]), 3)

    def test_seuil_invalide(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            main([EXEMPLE, "--seuil", "0"])

    def test_fenetre_demesuree(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            main([EXEMPLE, "--fenetre", "9999999999999"])


if __name__ == "__main__":
    unittest.main()
