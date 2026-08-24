import os

import pytest

from privacyproof.config.runtime import is_truthy


@pytest.mark.skipif(not is_truthy(os.getenv("PRIVACYPROOF_RUN_LIVE_VLM")), reason="live VLM integration is opt-in")
def test_live_vlm_integration_is_opt_in() -> None:
    pytest.fail("Run the explicit live integration command with PRIVACYPROOF_RUN_LIVE_VLM=1")
