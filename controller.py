#!/usr/bin/env python3
"""
==============================================================
  CONTRÔLEUR (Controller)
  Architecture MVC - Système de surveillance de pare-feu
==============================================================
Ce module fait le lien entre le Modèle et la Vue :
  - Demande les données au Modèle (FirewallDetector, NetworkMonitor)
  - Transmet ces données à la Vue pour affichage
  - Gère la boucle principale et le minuteur (compte à rebours)

Le Contrôleur ne connaît PAS les détails d'implémentation
du Modèle (comment psutil fonctionne) ni de la Vue (comment
Rich dessine les panneaux). Il orchestre seulement.
==============================================================
"""

import time

from model import FirewallDetector, NetworkMonitor
from view import DashboardView

# ─────────────────────────────────────────────
#  CONFIGURATION DU CONTRÔLEUR
# ─────────────────────────────────────────────
REFRESH_SEC = 60   # intervalle de rafraîchissement (1 minute)


class DashboardController:
    """
    Contrôleur principal : orchestre le Modèle et la Vue,
    gère le cycle de vie de l'application (boucle infinie,
    minuteur, arrêt propre sur Ctrl+C).
    """

    def __init__(self, refresh_sec: int = REFRESH_SEC):
        self.refresh_sec = refresh_sec
        self.monitor     = NetworkMonitor()      # instance du Modèle réseau
        self.view        = DashboardView()        # instance de la Vue
        self.fw_status   = None                   # dernier statut connu (Modèle)
        self.cycle       = 0

    # ── Récupère les données fraîches depuis le Modèle ──
    def _refresh_data(self):
        """Interroge le Modèle pour obtenir l'état actuel du système."""
        self.fw_status = FirewallDetector.detect()
        metrics        = self.monitor.snapshot()
        return metrics

    # ── Un seul cycle d'affichage ──
    def _run_cycle(self):
        """Exécute un cycle complet : collecte + affichage + attente."""
        metrics = self._refresh_data()

        # Le Contrôleur transmet les données du Modèle à la Vue
        self.view.render_dashboard(
            fw=self.fw_status,
            metrics=metrics,
            history_in=self.monitor.history_in,
            history_out=self.monitor.history_out,
        )

        # Compte à rebours jusqu'au prochain cycle
        for secondes_restantes in range(self.refresh_sec, 0, -1):
            self.view.render_countdown(
                secondes_restantes=secondes_restantes,
                total=self.refresh_sec,
                cycle=self.cycle + 1,
            )
            time.sleep(1)

        self.cycle += 1

    # ── Boucle principale (point d'entrée du Contrôleur) ──
    def start(self):
        """Démarre la surveillance en continu jusqu'à Ctrl+C."""
        self.view.render_init_spinner(duration=1.5)
        try:
            while True:
                self._run_cycle()
        except KeyboardInterrupt:
            self.view.render_stopped()
