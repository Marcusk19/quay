import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

IMAGE_BUILD_FILES = ["Dockerfile", "Dockerfile.downstream", "Containerfile.art"]


def _final_stage(build_file):
    """Return the text of the stage named "final", up to the next FROM or the end."""
    text = (ROOT / build_file).read_text()
    stages = re.split(r"^FROM ", text, flags=re.MULTILINE)
    final = [
        stage for stage in stages if re.match(r".*\bAS final\b", stage.split("\n", 1)[0], re.I)
    ]
    assert len(final) == 1, f"{build_file} must have exactly one stage named final"
    return final[0]


@pytest.mark.parametrize("build_file", IMAGE_BUILD_FILES)
def test_final_stage_sets_default_pq_crypto_policy(build_file):
    final_stage = _final_stage(build_file)

    install = final_stage.find("install crypto-policies-scripts")
    set_policy = final_stage.find("update-crypto-policies --no-reload --set DEFAULT:PQ")

    assert install != -1, f"{build_file}: final stage must install crypto-policies-scripts"
    assert set_policy != -1, f"{build_file}: final stage must set the DEFAULT:PQ crypto policy"
    assert install < set_policy, f"{build_file}: install crypto-policies-scripts before using it"
