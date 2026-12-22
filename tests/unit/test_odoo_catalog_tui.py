"""Headless checks for the read-only Odoo catalog dashboard."""
from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from pyspector.online.odoo_catalog_state import CatalogApp, CatalogSnapshot
from pyspector.online.odoo_catalog_tui import _build_app, _one_line


def catalog_app(**changes):
    values = dict(
        series="19", module="free_chat", status="complete", phase="finished", lane="ai",
        outcome="done", reason="", findings=3, causal=2, verified=1, fixed=1,
        ai_calls=4, satori_exit=0, command_exit=0,
    )
    values.update(changes)
    return CatalogApp(**values)


def snapshot(**changes):
    values = dict(
        total=4, attempted=3, completed=2, scanned=1, skipped=0, failed=1, interrupted=1,
        findings=3, causal=2, verified=1, fixed=1, ai_assigned=2, ai_calls=5,
        active=catalog_app(module="current_module", status="running", phase="verify", ai_calls=1),
        recent=(catalog_app(), catalog_app(module="broken_module", outcome="failed", reason="startup failed",
                                           findings=0, causal=0, verified=0, fixed=0, ai_calls=0)),
        running=True,
    )
    values.update(changes)
    return CatalogSnapshot(**values)


class Reader:
    def __init__(self, value):
        self.value = value
        self.calls = 0

    def read(self):
        self.calls += 1
        return self.value


def test_manifest_text_is_kept_to_one_plain_line():
    assert _one_line("[red]module\nwith a newline[/red]") == "[red]module with a newline[/red]"
    assert _one_line("x" * 100, 10) == "x" * 9 + "…"


def test_catalog_dashboard_shows_coverage_ai_usage_active_work_and_results(tmp_path: Path):
    pytest.importorskip("textual")
    reader = Reader(snapshot())
    app = _build_app(reader, tmp_path)

    async def drive() -> None:
        async with app.run_test(size=(150, 42)) as pilot:
            assert reader.calls == 1
            assert "4 total" in str(app.query_one("#coverage").render())
            assert "1 interrupted" in str(app.query_one("#coverage").render())
            findings = str(app.query_one("#findings").render())
            assert "3 findings" in findings and "1 verified" in findings and "1 fixed" in findings
            assert "2 apps assigned AI lane" in findings and "5 observed AI calls" in findings
            active = str(app.query_one("#active").render())
            assert "current_module" in active and "verify" in active and "lane: ai" in active
            recent = app.query_one("#recent")
            assert recent.row_count == 2
            assert "startup failed" in str(recent.get_row_at(1))

            reader.value = snapshot(active=None, scanned=2, failed=0, completed=3, ai_calls=7,
                                    recent=(catalog_app(module="new_module", ai_calls=2),))
            app.refresh_view()
            assert "No module currently active" in str(app.query_one("#active").render())
            assert "2 scanned" in str(app.query_one("#coverage").render())
            assert "7 observed AI calls" in str(app.query_one("#findings").render())
            assert recent.row_count == 1
            assert "new_module" in str(recent.get_row_at(0))

            await pilot.press("s")
            await pilot.press("plus")
            await pilot.press("q")

    asyncio.run(drive())
    assert list(tmp_path.iterdir()) == []  # closing and unrelated keys never write runner controls


def test_catalog_dashboard_keeps_last_good_snapshot_after_transient_read_error(tmp_path: Path):
    pytest.importorskip("textual")
    reader = Reader(snapshot())
    app = _build_app(reader, tmp_path)

    async def drive() -> None:
        async with app.run_test(size=(120, 36)) as pilot:
            reader.read = lambda: (_ for _ in ()).throw(OSError("partial JSON"))
            app.refresh_view()
            assert "3 findings" in str(app.query_one("#findings").render())
            assert "State read failed: partial JSON" in str(app.query_one("#status").render())
            await pilot.press("q")

    asyncio.run(drive())
