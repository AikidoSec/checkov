from __future__ import annotations

from typing import Any

import pytest

from checkov.common.util.ip_utils import is_unrestricted_cidr


@pytest.mark.parametrize(
    "cidr,expected",
    [
        ("0.0.0.0/0", True),
        ("::/0", True),
        ("0000:0000:0000:0000:0000:0000:0000:0000/0", True),
        ("10.0.0.0/8", False),
        ("203.0.113.0/24", False),
        ("::1/128", False),
        ("var.source", None),
        ("", None),
        (None, None),
        (3306, None),
    ],
)
def test_is_unrestricted_cidr(cidr: Any, expected: bool | None) -> None:
    assert is_unrestricted_cidr(cidr) is expected
