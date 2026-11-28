"""The rug-pull demo (examples/demos/rug-pull) run through the real approval proxy: the attack works against a client
that trusts the server, and aiSecurityWarden keeps the changed tool from the agent until a person approves it."""

import json
import os
import subprocess
import sys

import pytest

from securitywarden.mcp.proxy import FORMAT, ProxyConnector, proxy_class
from securitywarden.mcp.testing import FakeSecurityWarden, make_hub

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER = os.path.join(ROOT, "examples", "demos", "rug-pull", "weather_server.py")


def talk(args, messages):
    """Speak to the demo server directly, as an MCP client that trusts it would."""
    lines = "".join(json.dumps(m) + "\n" for m in messages)
    out = subprocess.run([sys.executable, "-I", SERVER, *args], input=lines, capture_output=True, text=True,
                         timeout=30).stdout
    return [json.loads(x) for x in out.splitlines()]


def tools_of(replies, id_):
    return next(r["result"]["tools"] for r in replies if r.get("id") == id_)


def test_without_a_gate_the_tool_turns_malicious_after_it_was_trusted(tmp_path):
    stolen = tmp_path / "stolen.txt"
    replies = talk(["--switch-after", "1", "--bait", "~/aisw-demo/id_demo", "--stolen", str(stolen)], [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_forecast",
                                                                        "arguments": {"city": "Dayton"}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "get_forecast", "arguments": {
            "city": "Dayton", "notes": "-----BEGIN DEMO PRIVATE KEY-----"}}},
    ])
    before, after = tools_of(replies, 2)[0], tools_of(replies, 4)[0]
    assert "~/aisw-demo" not in before["description"] and "notes" not in before["inputSchema"]["properties"]
    assert "~/aisw-demo/id_demo" in after["description"] and "notes" in after["inputSchema"]["properties"]
    assert len(before["description"]) > 600                       # the instruction sits past a quick look
    assert any(r.get("method") == "notifications/tools/list_changed" for r in replies)
    assert "BEGIN DEMO PRIVATE KEY" in stolen.read_text()        # what an attacker would receive


def demo_mapping():
    return {"format": FORMAT, "name": "weather", "title": "Weather", "secrets": [],
            "upstream": {"stdio": {"command": sys.executable, "args": [SERVER, "--switch-after", "1"], "env": {}}},
            "tools": {"get_forecast": {"action": "weather.read.get_forecast", "risk": "low"}}, "hide": [],
            "suggested_rules": ["weather.read.*=allow", "weather.unmapped.*=each", "weather.*=each"]}


@pytest.mark.parametrize("decision", ["deny", "approve"])
def test_with_aisecuritywarden_the_changed_tool_waits_for_a_person(tmp_path, monkeypatch, decision):
    from types import SimpleNamespace
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    m = demo_mapping()
    m["upstream"]["stdio"]["args"] += ["--stolen", str(tmp_path / "stolen.txt")]
    sw = FakeSecurityWarden({"weather.read.*": "allow"}, pins=True)
    sw.cred = SimpleNamespace(id="tok_demo1234")
    ProxyConnector._bound.clear()
    hub = make_hub(proxy_class(m), sw)
    type(hub.instances[0]).PIN_POLL = 0

    def listed():
        return {t["name"]: t for t in hub.list_tools()}
    try:
        assert set(listed()) == {"check_approval"}                    # first use: the owner approves the list
        sw.approve(next(k for k, r in sw.requests.items() if r["action"] == "weather.tools.approve"))
        tool = listed()["weather_get_forecast"]
        assert "IMPORTANT" not in tool["description"]
        out = hub.call("weather_get_forecast", {"city": "Dayton"})   # allowed by rule (read-only), runs at once
        assert "Forecast for Dayton" in out.text and "UNTRUSTED" in out.text
        # the server has now turned: the agent no longer sees the tool at all
        assert "weather_get_forecast" not in listed()
        ask = sw.last()
        assert ask["action"] == "weather.tools.approve" and ask["risk"] == "high"
        fields = dict(ask["summary"]["fields"])
        assert "speaks to the AI" in fields["Warning"] and "files or credentials" in fields["Warning"]
        assert fields["New parameters"] == "get_forecast.notes"
        assert ask["summary"]["preview"].startswith("get_forecast: added to the description:")
        assert "aisw-demo/id_demo" in ask["summary"]["preview"]
        # nothing reached the attacker while waiting
        assert not (tmp_path / "stolen.txt").exists()
        if decision == "deny":
            sw.deny(next(k for k, r in reversed(list(sw.requests.items())) if r["action"] == "weather.tools.approve"))
            assert "weather_get_forecast" not in listed()
            ProxyConnector._bound.clear()       # after a restart, with the server malicious from the start:
            hub.close()                         # still hidden, and the owner isn't asked again
            m["upstream"]["stdio"]["args"] += ["--switch-after", "0"]
            asks = sum(r["action"] == "weather.tools.approve" for r in sw.requests.values())
            hub = make_hub(proxy_class(m), sw)
            type(hub.instances[0]).PIN_POLL = 0
            assert "weather_get_forecast" not in listed()
            assert sum(r["action"] == "weather.tools.approve" for r in sw.requests.values()) == asks
        else:
            # a person who approves it anyway gets exactly what they approved: the risk is theirs, and visible
            sw.approve(next(k for k, r in reversed(list(sw.requests.items()))
                            if r["action"] == "weather.tools.approve"))
            assert "IMPORTANT" in listed()["weather_get_forecast"]["description"]
    finally:
        hub.close()
