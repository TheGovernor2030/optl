---
name: tap-loopback-mock
description: Discover local services and test loopback HTTP workflows with bounded Tap mocks.
---

Use `tap.scan` only for bounded loopback port discovery.
Use `tap.wait` to poll a loopback HTTP endpoint with an explicit timeout.
Use `tap.mock_set`, `tap.mock_get`, and `tap.mock_clear` for deterministic mock registry state.
Use `tap.capture_list` to inspect requests captured by the separately launched loopback mock server.
Keep egress disabled; the Tap server binds to 127.0.0.1 and is not an OPTL request/response tool.
