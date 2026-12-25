import sys

import pytest

INTEGRATION_FIXTURES = {"initialized_db", "app", "appconfig", "database_uri", "init_db_path"}

# Module prefixes that indicate a test depends on the app import chain.
# Tests importing (directly or transitively) from these are auto-promoted
# to integration so they don't run in the isolated unit job.
_APP_MODULE_PREFIXES = ("app", "app.", "data.users", "data.users.")

LEGACY_FILES = {
    "test_api_usage.py",
    "test_endpoints.py",
    "test_external_jwt_authn.py",
    "test_external_oidc.py",
    "test_keystone_auth.py",
    "test_ldap.py",
    "test_oauth_login.py",
    "test_registry_jwt.py",
    "test_v1_endpoint_security.py",
    "test_v2_endpoint_security.py",
}


def pytest_addoption(parser):
    parser.addoption(
        "--shard",
        default=None,
        metavar="N/TOTAL",
        help="Run only the Nth of TOTAL slices of the selected tests, e.g. --shard=1/4.",
    )


def parse_shard(value):
    """Parses "N/TOTAL" into a pair of ints, rejecting anything that could skip tests."""
    shard, _, total = value.partition("/")
    if not shard.isdigit() or not total.isdigit() or not 0 < int(shard) <= int(total):
        raise pytest.UsageError("--shard must look like N/TOTAL with 1 <= N <= TOTAL: %r" % value)
    return int(shard), int(total)


class ShardPlugin:
    """
    Keeps one slice of the tests that ``-m`` selected.

    Tests are dealt out round-robin, so a file with thousands of cases (test_security.py) is
    spread over every shard, and the shards together run each selected test exactly once.
    Dealing goes by test ID, because collection order is not the same on every machine: cases
    parametrized from a set follow that process's hash seed.
    """

    def __init__(self, shard, total):
        self.shard = shard
        self.total = total

    # trylast: slice after the built-in marker selection, so the shards stay the same size.
    @pytest.hookimpl(trylast=True)
    def pytest_collection_modifyitems(self, config, items):
        by_id = sorted(range(len(items)), key=lambda i: items[i].nodeid)
        mine = set(by_id[self.shard - 1 :: self.total])
        kept = [item for i, item in enumerate(items) if i in mine]
        dropped = [item for i, item in enumerate(items) if i not in mine]
        config.hook.pytest_deselected(items=dropped)
        items[:] = kept


def pytest_configure(config):
    shard = config.getoption("--shard")
    if shard:
        config.pluginmanager.register(ShardPlugin(*parse_shard(shard)), "quay-shard")


def pytest_collection_modifyitems(config, items):
    """
    Classifies tests and adds shard markers for CI parallelization.

    - ``legacy``: unittest.TestCase tests with SQLite locking issues under xdist
    - ``integration``: tests that use database/Flask fixtures
    - Remaining unmarked tests are true unit tests (no DB)

    Sharding (unchanged from original):
        $ py.test -m shard_1_of_3
        $ py.test -m shard_2_of_3
        $ py.test -m shard_3_of_3

    This code was originally adopted from the MIT-licensed ansible/molecule@9e7b79b:
    Copyright (c) 2015-2018 Cisco Systems, Inc.
    Copyright (c) 2018 Red Hat, Inc.
    """
    for item in items:
        if item.fspath.basename in LEGACY_FILES:
            item.add_marker(pytest.mark.legacy)
        elif INTEGRATION_FIXTURES & set(item.fixturenames):
            item.add_marker(pytest.mark.integration)

    # Auto-promote: catch unclassified tests whose module imports from the app
    # tree. Checks both the __module__ of imported objects and the module's
    # direct dependencies in sys.modules to handle transitive imports.
    _seen_modules = {}
    for item in items:
        if item.get_closest_marker("integration") or item.get_closest_marker("legacy"):
            continue
        module = getattr(item, "module", None)
        if module is None:
            continue
        mod_name = module.__name__
        if mod_name not in _seen_modules:
            has_app = False
            for obj in module.__dict__.values():
                obj_mod = getattr(obj, "__module__", None) or ""
                if obj_mod.startswith(_APP_MODULE_PREFIXES):
                    has_app = True
                    break
            if not has_app:
                # Check if the module caused app-level modules to load by
                # inspecting its direct imports via the module's global names.
                for name, obj in module.__dict__.items():
                    if isinstance(obj, type(sys)) and getattr(obj, "__name__", "").startswith(
                        _APP_MODULE_PREFIXES
                    ):
                        has_app = True
                        break
            _seen_modules[mod_name] = has_app
        if _seen_modules[mod_name]:
            item.add_marker(pytest.mark.integration)

    mark_opt = config.getoption("-m")
    if not mark_opt.startswith("shard_"):
        return

    desired_shard, _, total_shards = mark_opt[len("shard_") :].partition("_of_")
    if not total_shards or not desired_shard:
        return

    desired_shard = int(desired_shard)
    total_shards = int(total_shards)

    if not 0 < desired_shard <= total_shards:
        raise ValueError("desired_shard must be greater than 0 and not bigger than total_shards")

    for test_counter, item in enumerate(items):
        shard = test_counter % total_shards + 1
        marker = getattr(pytest.mark, "shard_{}_of_{}".format(shard, total_shards))
        item.add_marker(marker)

    print("Running sharded test group #{} out of {}".format(desired_shard, total_shards))
