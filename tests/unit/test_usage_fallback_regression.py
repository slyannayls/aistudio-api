"""Targeted usage fallback regressions; all data are synthetic."""

import pytest

from aistudio_api.api.responses import to_gemini_usage_metadata


@pytest.mark.parametrize(
    "details,completion,expected_visible",
    [
        ({"reasoning_tokens": 7}, 12, 5),
        ({"reasoning_tokens": 7, "visible_tokens": None}, 12, 5),
        ({"reasoning_tokens": 7, "visible_tokens": "invalid"}, 12, 5),
        ({"reasoning_tokens": 7, "visible_tokens": 0}, 7, 0),
        ({"reasoning_tokens": 7, "visible_tokens": 5}, 12, 5),
        ({}, 12, 12),
    ],
)
def test_usage_partial_details_preserves_visible_tokens(
    details, completion, expected_visible
):
    out = to_gemini_usage_metadata(
        {
            "prompt_tokens": 3,
            "completion_tokens": completion,
            "completion_tokens_details": details,
        }
    )
    assert out.candidatesTokenCount == expected_visible
    assert out.totalTokenCount == 3 + expected_visible + out.thoughtsTokenCount
