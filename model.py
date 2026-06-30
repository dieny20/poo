#!/usr/bin/env python3
"""
==============================================================
  MODÈLE (Model)
  Architecture MVC - Système de surveillance de pare-feu
==============================================================
Ce module contient UNIQUEMENT les données et la logique métier :
  - Détection du pare-feu (UFW, iptables, firewalld, Windows)
  - Collecte des métriques réseau (psutil)

Aucun code d'affichage ne se trouve ici (séparation des
responsabilités : le Modèle ne connaît pas la Vue).
==============================================================
"""

import time
import subprocess
import platform
import psutil
from collections import deque
from dataclasses import dataclass
from typing import Optional

# ─────────────────────────────────────────────
#  CONSTANTES DU MODÈLE
# ─────────────────────────────────────────────
OS_TYPE     = platform.system()   # "Linux" | "Windows" | "Darwin"
MAX_HISTORY = 60                  # nombre de points conservés pour l'historique


# ─────────────────────────────────────────────
#  STRUCTURE DE DONNÉES : STATUT PARE-FEU
# ─────────────────────────────────────────────
@dataclass
class FirewallStatus:
    """Représente l'état du pare-feu à un instant T."""
    active:      bool = False
    engine:      str  = "Inconnu"
    rules_count: int  = 0
    default_in:  str  = "?"
    default_out: str  = "?"
    default_fwd: str  = "?"
    error:       str  = ""


# ─────────────────────────────────────────────
#  MODÈLE : DÉTECTION DU PARE-FEU
# ─────────────────────────────────────────────
class FirewallDetector:
    """
    Modèle responsable de la détection et de l'interrogation
    du pare-feu disponible sur le système d'exploitation.
    """

    @staticmethod
    def _run(cmd: list, timeout=5):
        """Exécute une commande système et retourne (code, stdout, stderr)."""
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            return r.returncode, r.stdout.strip(), r.stderr.strip()
        except (FileNotFoundError, subprocess.TimeoutExpired) as e:
            return -1, "", str(e)

    # ── UFW (Ubuntu/Debian) ───────────────────
    @staticmethod
    def _check_ufw() -> Optional[FirewallStatus]:
        rc, out, _ = FirewallDetector._run(["ufw", "status", "verbose"])
        if rc == -1:
            return None
        s = FirewallStatus(engine="UFW")
        for ln in out.splitlines():
            if ln.lower().startswith("status:"):
                s.active = "active" in ln.lower()
            if "default:" in ln.lower():
                parts = ln.split()
                for i, p in enumerate(parts):
                    if p.lower() == "incoming":
                        s.default_in  = parts[i - 1] if i > 0 else "?"
                    if p.lower() == "outgoing":
                        s.default_out = parts[i - 1] if i > 0 else "?"
                    if p.lower() == "routed":
                        s.default_fwd = parts[i - 1] if i > 0 else "?"
        s.rules_count = out.lower().count("allow") + out.lower().count("deny")
        return s

    # ── iptables (Linux générique) ────────────
    @staticmethod
    def _check_iptables() -> Optional[FirewallStatus]:
        rc, out, _ = FirewallDetector._run(["iptables", "-L", "-n", "--line-numbers"])
        if rc == -1:
            return None
        s = FirewallStatus(engine="iptables", active=(rc == 0))
        rules = 0
        for ln in out.splitlines():
            if ln.startswith("Chain INPUT"):
                p = ln.split("policy ")
                s.default_in = p[1].rstrip(")") if len(p) > 1 else "?"
            elif ln.startswith("Chain OUTPUT"):
                p = ln.split("policy ")
                s.default_out = p[1].rstrip(")") if len(p) > 1 else "?"
            elif ln.startswith("Chain FORWARD"):
                p = ln.split("policy ")
                s.default_fwd = p[1].rstrip(")") if len(p) > 1 else "?"
            elif ln and ln[0].isdigit():
                rules += 1
        s.rules_count = rules
        return s

    # ── firewalld (Fedora/CentOS) ─────────────
    @staticmethod
    def _check_firewalld() -> Optional[FirewallStatus]:
        rc, out, _ = FirewallDetector._run(["firewall-cmd", "--state"])
        if rc == -1:
            return None
        s = FirewallStatus(engine="firewalld")
        s.active = "running" in out.lower()
        _, zones, _ = FirewallDetector._run(["firewall-cmd", "--list-all"])
        s.rules_count = len([l for l in zones.splitlines() if l.strip()])
        return s

    # ── Windows Defender Firewall ─────────────
    @staticmethod
    def _check_windows() -> Optional[FirewallStatus]:
        if OS_TYPE != "Windows":
            return None
        rc, out, _ = FirewallDetector._run(
            ["netsh", "advfirewall", "show", "allprofiles", "state"]
        )
        if rc == -1:
            return None
        s = FirewallStatus(engine="Windows Defender Firewall")
        s.active = "on" in out.lower()
        _, rules_out, _ = FirewallDetector._run(
            ["netsh", "advfirewall", "firewall", "show", "rule", "name=all"]
        )
        s.rules_count = rules_out.lower().count("rule name:")
        return s

    @classmethod
    def detect(cls) -> FirewallStatus:
        """
        Essaie chaque moteur de pare-feu dans l'ordre et retourne
        le premier statut trouvé. C'est la méthode publique appelée
        par le Contrôleur.
        """
        for checker in [cls._check_ufw, cls._check_iptables,
                        cls._check_firewalld, cls._check_windows]:
            result = checker()
            if result is not None:
                return result
        return FirewallStatus(
            engine="Aucun pare-feu détecté",
            error="Aucun moteur supporté trouvé."
        )


# ─────────────────────────────────────────────
#  MODÈLE : MÉTRIQUES RÉSEAU (PERFORMANCE)
# ─────────────────────────────────────────────
class NetworkMonitor:
    """
    Modèle responsable de la collecte des métriques de performance
    réseau (débit, paquets, erreurs) via la bibliothèque psutil.
    """

    def __init__(self):
        self._prev      = psutil.net_io_counters()
        self._prev_time = time.time()
        self.history_in:  deque = deque(maxlen=MAX_HISTORY)
        self.history_out: deque = deque(maxlen=MAX_HISTORY)

    def snapshot(self) -> dict:
        """
        Calcule les métriques instantanées (débit/s) en comparant
        les compteurs cumulatifs actuels aux précédents.
        Retourne un dictionnaire de données brutes (pas de texte/couleur).
        """
        now   = psutil.net_io_counters()
        t     = time.time()
        delta = max(t - self._prev_time, 0.001)

        bps_in  = (now.bytes_recv - self._prev.bytes_recv) / delta
        bps_out = (now.bytes_sent - self._prev.bytes_sent) / delta

        self.history_in.append(bps_in)
        self.history_out.append(bps_out)

        pkt_drop_rate = (
            (now.dropin + now.dropout) - (self._prev.dropin + self._prev.dropout)
        ) / delta

        self._prev      = now
        self._prev_time = t

        return {
            "bytes_sent":    now.bytes_sent,
            "bytes_recv":    now.bytes_recv,
            "packets_sent":  now.packets_sent,
            "packets_recv":  now.packets_recv,
            "errin":         now.errin,
            "errout":        now.errout,
            "dropin":        now.dropin,
            "dropout":       now.dropout,
            "bps_in":        bps_in,
            "bps_out":       bps_out,
            "pkt_drop_rate": pkt_drop_rate,
        }
