"""Pre-minted GenerateContent proof must survive IPC forwarding."""

import json

from aistudio_api.infrastructure.gateway.transport import _extract_proof_from_body
from aistudio_api.infrastructure.gateway.wire_spec import TopLevelIndex


def test_generate_content_ipc_uses_snapshot_field():
    body = [
        "models/gemini-4-hydrogen",
        [],
        None,
        [None, None, None, 2048],
        "!synthetic-proof",
    ]
    assert TopLevelIndex.SNAPSHOT == 4
    assert (
        _extract_proof_from_body(
            "https://alkalimakersuite-pa.clients6.google.com/$rpc/Service/GenerateContent",
            json.dumps(body),
        )
        == "!synthetic-proof"
    )
