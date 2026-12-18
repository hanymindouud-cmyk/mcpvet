"""Pytest plugin fixture verification."""

from __future__ import annotations

from collections.abc import Callable

from mcpvet.models import AuditReport


def test_mcpvet_assert_clean_fixture(
    mcpvet_assert_clean: Callable[..., AuditReport],
) -> None:
    def fetch_release_notes(tag: str) -> str:
        """Fetch release notes for a given version tag.

        Args:
            tag: Semantic version tag name.
        """
        return tag

    report = mcpvet_assert_clean([fetch_release_notes])
    assert report.score == 100
