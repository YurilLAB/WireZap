# WireZap packaged-script tests

From the repository root, run `python3 docker/tests/suite.py` in an environment with the Docker scripts’ Python test dependencies. The runner discovers `test_*.py` in this directory, adds the parent directory to the Python import path and returns a failing exit code if a test fails. See the [packaged-scan CI workflow](../../.github/workflows/test-packaged-scans.yml) for the environment used in CI.

To add coverage, match the existing naming convention. For example, `test_spider_polling.py` defines `TestSpiderPolling`. The runner derives that class name from the filename.
