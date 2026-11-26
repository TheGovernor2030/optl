from ..tap import mock_get
TOOL_NAME = "tap.mock_get"
VERSION = "0.6.0"
def run(d): return mock_get(d)
