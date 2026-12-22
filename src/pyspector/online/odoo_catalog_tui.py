"""Read-only terminal view of an Odoo app catalog batch.

The batch runner and each PySpector execution own their state.  This view reads
that state through :class:`CatalogReader`; closing it never changes the work.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Optional

from pyspector.online.odoo_catalog_state import CatalogReader, CatalogSnapshot

POLL_SECONDS = 2.0


def _one_line(value: object, limit: int = 96) -> str:
    """Keep untrusted manifest text from taking over a table row."""
    line = " ".join(str(value or "").split())
    return line if len(line) <= limit else line[: limit - 1] + "…"


def _build_app(reader: CatalogReader, batch_dir: Path) -> Any:
    """Build the Textual app separately from its blocking entry point for tests."""
    from textual.app import App, ComposeResult
    from textual.binding import Binding
    from textual.widgets import DataTable, Footer, Static

    class OdooCatalogDashboard(App):
        CSS = """
        Screen { layout: vertical; }
        #heading { height: 1; background: $boost; color: $text; padding: 0 1; }
        #coverage { height: 4; border: round $primary; padding: 0 1; }
        #findings { height: 4; border: round $success; padding: 0 1; }
        #active { height: 6; border: round $secondary; padding: 0 1; }
        #recent { height: 1fr; min-height: 6; border: round $primary; }
        #status { height: 1; padding: 0 1; color: $text-muted; }
        """
        BINDINGS = [Binding("q", "quit", "close view")]

        def __init__(self) -> None:
            super().__init__()
            self.reader = reader
            self.batch_dir = Path(batch_dir)
            self.snapshot: Optional[CatalogSnapshot] = None

        def compose(self) -> ComposeResult:
            yield Static("PySpector · Odoo app catalog", id="heading", markup=False)
            yield Static("", id="coverage", markup=False)
            yield Static("", id="findings", markup=False)
            yield Static("", id="active", markup=False)
            yield DataTable(id="recent", show_cursor=False)
            yield Static("", id="status", markup=False)
            yield Footer()

        def on_mount(self) -> None:
            self.title = "PySpector Odoo catalog"
            self.query_one("#coverage", Static).border_title = "Coverage"
            self.query_one("#findings", Static).border_title = "Findings and AI"
            self.query_one("#active", Static).border_title = "Active module"
            recent = self.query_one("#recent", DataTable)
            recent.border_title = "Recent results"
            recent.add_columns("Odoo", "module", "result", "lane", "AI calls", "F/C/V/fix", "reason")
            self.refresh_view()
            self.set_interval(POLL_SECONDS, self.refresh_view)

        def refresh_view(self) -> None:
            try:
                snapshot = self.reader.read()
            except Exception as exc:  # noqa: BLE001 - keep the last good view during a partial state update
                self.query_one("#status", Static).update("State read failed: %s" % _one_line(exc))
                return
            if snapshot == self.snapshot:
                return
            self.snapshot = snapshot
            self.query_one("#coverage", Static).update(
                "%d total  ·  %d attempted  ·  %d completed\n"
                "%d scanned  ·  %d skipped  ·  %d failed  ·  %d interrupted"
                % (snapshot.total, snapshot.attempted, snapshot.completed, snapshot.scanned,
                   snapshot.skipped, snapshot.failed, snapshot.interrupted)
            )
            self.query_one("#findings", Static).update(
                "%d findings  ·  %d causal  ·  %d verified  ·  %d fixed\n"
                "%d apps assigned AI lane  ·  %d observed AI calls"
                % (snapshot.findings, snapshot.causal, snapshot.verified, snapshot.fixed,
                   snapshot.ai_assigned, snapshot.ai_calls)
            )
            active = snapshot.active
            if active is None:
                active_text = "No module currently active."
            else:
                active_text = (
                    "%s  ·  Odoo %s  ·  %s\n"
                    "Phase: %s  ·  lane: %s  ·  observed AI calls: %d"
                    % (_one_line(active.module), _one_line(active.series), _one_line(active.status),
                       _one_line(active.phase) or "pending", _one_line(active.lane) or "pending",
                       active.ai_calls)
                )
                if active.reason:
                    active_text += "\n" + _one_line(active.reason)
            self.query_one("#active", Static).update(active_text)
            recent = self.query_one("#recent", DataTable)
            recent.clear()
            for app in snapshot.recent:
                recent.add_row(
                    _one_line(app.series, 10),
                    _one_line(app.module, 42),
                    _one_line(app.outcome or app.status, 24),
                    _one_line(app.lane, 15) or "—",
                    str(app.ai_calls),
                    "%d/%d/%d/%d" % (app.findings, app.causal, app.verified, app.fixed),
                    _one_line(app.reason),
                )
            self.query_one("#status", Static).update(
                "%s · %s · q closes this view"
                % ("Batch running" if snapshot.running else "Batch idle", self.batch_dir)
            )

    return OdooCatalogDashboard()


def run_catalog_dashboard(batch_dir: Path, *, online_state_root: Optional[Path] = None) -> int:
    """Watch a catalog batch without starting or controlling its runner."""
    app = _build_app(CatalogReader(Path(batch_dir), online_state_root=online_state_root), Path(batch_dir))
    try:
        result = app.run()
    except KeyboardInterrupt:
        return 0
    return int(result or 0)


__all__ = ["run_catalog_dashboard"]
