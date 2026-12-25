"""The bounded DOM window control of a paginated response checks the console's row-window bound."""

from __future__ import annotations

import unittest

from rapidtriage.api.app.constants import MAX_PAGE_LIMIT
from rapidtriage.api.app.viewer_core.ui_virtualization import (
    browser_e2e_performance_profile,
)


def bounded(visible: int) -> object:
    profile = browser_e2e_performance_profile(
        label="files",
        total=10 * MAX_PAGE_LIMIT,
        visible=visible,
        api_pagination=True,
    )
    return profile["controls"]["bounded_dom_window_contract"]


class BoundedDomWindowContractTests(unittest.TestCase):
    def test_a_window_wider_than_the_page_limit_fails_the_control(self) -> None:
        self.assertIs(bounded(MAX_PAGE_LIMIT), True)
        self.assertIs(bounded(MAX_PAGE_LIMIT + 1), False)


if __name__ == "__main__":
    unittest.main()
