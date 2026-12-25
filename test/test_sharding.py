import random
from collections import namedtuple

import pytest

from test.conftest import ShardPlugin, parse_shard

_Item = namedtuple("_Item", "nodeid")


class _Hook:
    def __init__(self):
        self.deselected = []

    def pytest_deselected(self, items):
        self.deselected.extend(items)


class _Config:
    def __init__(self):
        self.hook = _Hook()


@pytest.mark.parametrize("count", [0, 1, 3, 4, 1655])
@pytest.mark.parametrize("total", [1, 2, 3, 4])
def test_shards_run_every_test_exactly_once(count, total):
    tests = [_Item("test/test_a.py::test_b[%d]" % i) for i in range(count)]
    ran = []

    for shard in range(1, total + 1):
        # Every shard is a separate machine and may collect the tests in its own order.
        config, items = _Config(), random.Random(shard).sample(tests, count)
        collected = list(items)
        ShardPlugin(shard, total).pytest_collection_modifyitems(config, items)
        assert sorted(items + config.hook.deselected) == sorted(tests)
        assert items == [item for item in collected if item in set(items)]
        assert abs(len(items) - count / total) < 1
        ran += items

    assert sorted(ran) == sorted(tests)


@pytest.mark.parametrize("value", ["", "1", "0/4", "5/4", "1/0", "-1/4", "a/b", "1/2/3"])
def test_invalid_shard_is_rejected(value):
    with pytest.raises(pytest.UsageError):
        parse_shard(value)


def test_parse_shard():
    assert parse_shard("2/4") == (2, 4)
