#!/usr/bin/env python3
"""
==============================================================
  VUE (View)
  Architecture MVC - Système de surveillance de pare-feu
==============================================================
Ce module contient UNIQUEMENT le code d'affichage (Rich) :
  - Construction des panneaux (statut pare-feu, performance)
  - Mise en forme du texte, couleurs, sparklines

La Vue ne va JAMAIS chercher les données elle-même (pas de
psutil, pas de subprocess ici). Elle reçoit des objets/dicts
déjà préparés par le Modèle, via le Contrôleur.
==============================================================
"""

import socket
import datetime
from collections import deque

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich.columns import Columns
from rich.align import Align
from rich import box

from model import FirewallStatus, OS_TYPE

# ─────────────────────────────────────────────
#  CONSTANTES D'AFFICHAGE
# ─────────────────────────────────────────────
VERSION = "1.0.0"

COLORS = {
    "ok":     "bright_green",
    "warn":   "yellow",
    "danger": "bright_red",
    "info":   "bright_cyan",
    "muted":  "grey62",
}


# ─────────────────────────────────────────────
#  CLASSE VUE PRINCIPALE
# ─────────────────────────────────────────────
class DashboardView:
    """
    Vue responsable de tout l'affichage terminal du dashboard.
    Le Contrôleur appelle ses méthodes en lui fournissant les
    données déjà collectées par le Modèle.
    """

    def __init__(self):
        self.console = Console()

    # ── Utilitaires de formatage (privés à la Vue) ──
    @staticmethod
    def _fmt_bytes(n: float) -> str:
        for unit in ["B", "KB", "MB", "GB"]:
            if abs(n) < 1024.0:
                return f"{n:6.1f} {unit}"
            n /= 1024.0
        return f"{n:.1f} TB"

    @staticmethod
    def _fmt_bps(n: float) -> str:
        return DashboardView._fmt_bytes(n) + "/s"

    @staticmethod
    def _sparkline(data: deque, width=20) -> str:
        bars = "▁▂▃▄▅▆▇█"
        if not data:
            return " " * width
        vals = list(data)[-width:]
        mv = max(vals) or 1
        return "".join(
            bars[int((v / mv) * (len(bars) - 1))] for v in vals
        ).ljust(width)

    @staticmethod
    def _status_badge(active: bool) -> Text:
        if active:
            return Text("  ● ACTIF  ", style="bold white on green")
        return Text("  ● INACTIF  ", style="bold white on red")

    @staticmethod
    def _policy_color(p: str) -> str:
        return COLORS["danger"] if p.upper() in ("DROP", "DENY", "REJECT") else COLORS["ok"]

    # ── PANNEAU : EN-TÊTE ──
    def build_header(self) -> Panel:
        ts       = datetime.datetime.now().strftime("%d/%m/%Y  %H:%M:%S")
        hostname = socket.gethostname()

        title = Text()
        title.append("🛡️  SYSTÈME DE SURVEILLANCE PARE-FEU", style="bold bright_white")
        title.append(f"   v{VERSION}", style="dim")

        subtitle = Text()
        subtitle.append("  Hôte : ", style="dim")
        subtitle.append(hostname, style="bright_cyan")
        subtitle.append("   OS : ", style="dim")
        subtitle.append(OS_TYPE, style="bright_cyan")
        subtitle.append("   Heure : ", style="dim")
        subtitle.append(ts, style="bright_yellow")

        return Panel(
            Align(Text.assemble(title, "\n", subtitle), align="center"),
            style="bold blue", box=box.DOUBLE_EDGE, padding=(0, 1)
        )

    # ── PANNEAU 1 : STATUT DU PARE-FEU ──
    def build_firewall_panel(self, fw: FirewallStatus) -> Panel:
        g = Table.grid(expand=True, padding=(0, 2))
        g.add_column(ratio=1)
        g.add_column(ratio=2)

        g.add_row(Text("Statut", style="dim"), self._status_badge(fw.active))
        g.add_row(Text("Moteur détecté", style="dim"),
                  Text(fw.engine, style=COLORS["info"]))
        g.add_row(Text("Nombre de règles", style="dim"),
                  Text(str(fw.rules_count), style=COLORS["ok"]))
        g.add_row(Text(""), Text(""))
        g.add_row(Text("Politique ENTRÉE", style="dim"),
                  Text(fw.default_in, style=self._policy_color(fw.default_in)))
        g.add_row(Text("Politique SORTIE", style="dim"),
                  Text(fw.default_out, style=self._policy_color(fw.default_out)))
        g.add_row(Text("Politique TRANSIT", style="dim"),
                  Text(fw.default_fwd, style=self._policy_color(fw.default_fwd)))

        if fw.error:
            g.add_row(Text("Erreur", style="bold red"), Text(fw.error, style="red"))

        border = COLORS["ok"] if fw.active else COLORS["danger"]
        return Panel(g, title="[bold]🔒 STATUT DU PARE-FEU[/]",
                     border_style=border, box=box.ROUNDED, padding=(0, 1))

    # ── PANNEAU 2 : PERFORMANCE RÉSEAU ──
    def build_perf_panel(self, m: dict, history_in: deque, history_out: deque) -> Panel:
        g = Table.grid(expand=True, padding=(0, 1))
        g.add_column(ratio=1)
        g.add_column(ratio=2)
        g.add_column(ratio=1)

        drop_color = COLORS["danger"] if m["pkt_drop_rate"] > 10 else COLORS["ok"]

        g.add_row(
            Text("↓ Débit entrant", style="dim"),
            Text(self._sparkline(history_in), style="bright_green"),
            Text(self._fmt_bps(m["bps_in"]), style="bold bright_green"),
        )
        g.add_row(
            Text("↑ Débit sortant", style="dim"),
            Text(self._sparkline(history_out), style="bright_blue"),
            Text(self._fmt_bps(m["bps_out"]), style="bold bright_blue"),
        )
        g.add_row(Text(""), Text(""), Text(""))

        g.add_row(
            Text("Paquets reçus", style="dim"), Text(""),
            Text(str(m["packets_recv"]), style=COLORS["info"]),
        )
        g.add_row(
            Text("Paquets envoyés", style="dim"), Text(""),
            Text(str(m["packets_sent"]), style=COLORS["info"]),
        )
        g.add_row(
            Text("Paquets perdus", style="dim"), Text(""),
            Text(f'{m["pkt_drop_rate"]:.1f}/s', style=drop_color),
        )
        g.add_row(
            Text("Erreurs rx/tx", style="dim"), Text(""),
            Text(f'{m["errin"]} / {m["errout"]}',
                 style=COLORS["warn"] if m["errin"] + m["errout"] > 0 else COLORS["ok"]),
        )
        g.add_row(Text(""), Text(""), Text(""))
        g.add_row(
            Text("Total reçu", style="dim"), Text(""),
            Text(self._fmt_bytes(m["bytes_recv"]), style=COLORS["muted"]),
        )
        g.add_row(
            Text("Total envoyé", style="dim"), Text(""),
            Text(self._fmt_bytes(m["bytes_sent"]), style=COLORS["muted"]),
        )

        return Panel(g, title="[bold]📊 PERFORMANCE RÉSEAU[/]",
                     border_style="bright_blue", box=box.ROUNDED, padding=(0, 1))

    # ── AFFICHAGE COMPLET D'UN CYCLE ──
    def render_dashboard(self, fw: FirewallStatus, metrics: dict,
                         history_in: deque, history_out: deque):
        """Efface l'écran et réaffiche les deux panneaux du dashboard."""
        self.console.clear()
        self.console.print(self.build_header())
        self.console.print(Columns(
            [self.build_firewall_panel(fw),
             self.build_perf_panel(metrics, history_in, history_out)],
            equal=True, expand=True
        ))
        from rich.rule import Rule
        self.console.print(Rule(style="dim"))

    # ── COMPTE À REBOURS ──
    def render_countdown(self, secondes_restantes: int, total: int, cycle: int):
        """Affiche une ligne de compte à rebours avec barre de progression."""
        fait     = total - secondes_restantes
        pct      = fait / total
        bar_full = 30
        rempli   = int(pct * bar_full)
        barre    = "█" * rempli + "░" * (bar_full - rempli)

        msg = (
            f"  Cycle #{cycle}  •  "
            f"Prochain rafraîchissement dans [bold yellow]{secondes_restantes}s[/]  •  "
            f"[bright_blue]{barre}[/]  •  "
            f"Ctrl+C pour quitter"
        )
        self.console.print(Text.from_markup(msg), end="\r")

    # ── MESSAGE DE FIN ──
    def render_stopped(self):
        self.console.print("\n[dim]Surveillance arrêtée.[/]")

    # ── SPINNER D'INITIALISATION ──
    def render_init_spinner(self, duration: float = 1.5):
        from rich.progress import Progress, SpinnerColumn, TextColumn
        import time as _time
        with Progress(SpinnerColumn(), TextColumn("[cyan]Initialisation..."),
                      transient=True, console=self.console) as p:
            p.add_task("init")
            _time.sleep(duration)
