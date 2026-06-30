#!/usr/bin/env python3
"""
==============================================================
  POINT D'ENTRÉE (main.py)
  Système de surveillance de pare-feu - Architecture MVC
==============================================================
  Modèle      → model.py       (données, détection, métriques)
  Vue         → view.py        (affichage Rich)
  Contrôleur  → controller.py  (orchestration, boucle, minuteur)

Ce fichier ne fait que démarrer l'application. Il ne contient
aucune logique métier ni aucun code d'affichage.
==============================================================
"""

from controller import DashboardController


def main():
    app = DashboardController()
    app.start()


if __name__ == "__main__":
    main()
