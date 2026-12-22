"""Headless checks for the read-only Odoo catalog dashboard."""
from __future__ import annotations

import asyncio
from pathlib import Path
from xml.etree import ElementTree

import pytest
from pyspector.online.odoo_catalog_state import CatalogApp, CatalogSnapshot
from pyspector.online.odoo_catalog_tui import _build_app, _one_line


def catalog_app(**changes):
    values = dict(
        series="19", module="free_chat", status="complete", phase="finished", lane="ai",
        outcome="done", reason="", findings=3, causal=2, verified=1, fixed=1,
        inconclusive=1, startup_failures=1, ai_calls=4, satori_exit=0, command_exit=0,
        ai_exploit_calls=1, ai_dependency_calls=2, ai_fix_calls=1,
    )
    values.update(changes)
    return CatalogApp(**values)


def snapshot(**changes):
    values = dict(
        total=4, attempted=3, completed=2, scanned=1, skipped=0, failed=1, interrupted=1,
        findings=3, causal=2, verified=1, fixed=1, ai_assigned=2, ai_calls=5,
        inconclusive=1, startup_failures=1,
        ai_exploit_calls=2, ai_dependency_calls=2, ai_fix_calls=1,
        active=catalog_app(module="current_module", status="running", phase="verify", ai_calls=1,
                           ai_exploit_calls=1, ai_dependency_calls=0, ai_fix_calls=0),
        recent=(catalog_app(), catalog_app(module="broken_module", outcome="failed", reason="startup failed",
                                           findings=0, causal=0, verified=0, fixed=0, inconclusive=0,
                                           startup_failures=0, ai_calls=0, ai_exploit_calls=0,
                                           ai_dependency_calls=0, ai_fix_calls=0)),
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
            assert "1 inconclusive finding" in findings and "1 startup failure" in findings
            assert "2 apps assigned AI lane" in findings and "5 logged model calls" in findings
            assert "2 exploit plans" in findings and "2 addon dependencies" in findings
            assert "1 fix attempt" in findings
            active = str(app.query_one("#active").render())
            assert "current_module" in active and "verify" in active and "lane: ai" in active
            assert "1 inconclusive finding" in active and "1 startup failure" in active
            assert "logged model calls: 1" in active and "1 exploit plan" in active
            recent = app.query_one("#recent")
            assert recent.row_count == 2
            assert "1/1" in str(recent.get_row_at(0))
            assert "4 1/2/1" in str(recent.get_row_at(0))
            assert "startup failed" in str(recent.get_row_at(1))

            reader.value = snapshot(active=None, scanned=2, failed=0, completed=3, ai_calls=7,
                                    ai_exploit_calls=3, ai_dependency_calls=3, ai_fix_calls=1,
                                    recent=(catalog_app(module="new_module", ai_calls=2,
                                                        ai_exploit_calls=1, ai_dependency_calls=1,
                                                        ai_fix_calls=0),))
            app.refresh_view()
            assert "No module currently active" in str(app.query_one("#active").render())
            assert "2 scanned" in str(app.query_one("#coverage").render())
            assert "7 logged model calls" in str(app.query_one("#findings").render())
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


def test_catalog_dashboard_scrolls_at_eighty_by_twenty_four(tmp_path: Path):
    pytest.importorskip("textual")
    reader = Reader(snapshot(active=catalog_app(module="long_module_" * 5, status="running",
                                                phase="verifying an installed addon", ai_calls=4),
                             recent=(catalog_app(module="done_with_installation_issue", outcome="done",
                                                 reason="installation remained inconclusive"),)))
    app = _build_app(reader, tmp_path)

    async def drive() -> None:
        async with app.run_test(size=(80, 24)) as pilot:
            body = app.query_one("#body")
            assert body.size.width == 80 and body.max_scroll_y > 0
            assert "1 inconclusive finding" in str(app.query_one("#findings").render())
            assert "1 startup failure" in str(app.query_one("#active").render())
            assert "exploit" in app.export_screenshot()
            body.scroll_end(animate=False)
            await pilot.pause()
            recent = app.query_one("#recent")
            assert recent.region.y < 24 and recent.row_count == 1
            assert "done_with_installation" in str(recent.get_row_at(0))
            assert "4 1/2/1" in str(recent.get_row_at(0))
            assert "1/1" in str(recent.get_row_at(0))
            visible = app.export_screenshot()
            assert "done_with_installation" in visible
            visible_text = "".join(ElementTree.fromstring(visible).itertext()).replace("\xa0", " ")
            assert "AI E/D/F" in visible_text and "I/S" in visible_text
            assert "4 1/2/1" in visible_text and "1/1" in visible_text
            assert recent.max_scroll_x > 0
            recent.focus()
            await pilot.press("end")
            await pilot.pause()
            scrolled_text = "".join(ElementTree.fromstring(app.export_screenshot()).itertext()).replace("\xa0", " ")
            assert "installation remained inconclusive" in scrolled_text
            await pilot.press("q")

    asyncio.run(drive())
