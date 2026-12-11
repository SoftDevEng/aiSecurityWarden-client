"""What started a client, as shown on its session request: names only, never paths or other arguments."""
import sys

import pytest

from securitywarden.client.origin import ancestry, label


def test_labels_are_names_only():
    assert label(["/home/j/.venv/bin/python", "/home/j/.hermes/bin/hermes", "gateway", "run"]) == "hermes gateway"
    assert label(["python3", "-c", "import os; print(os.environ['SECRET'])"]) == "python3 -c"
    assert label(["/usr/bin/python3.14", "-u", "-m", "pkg.tool", "--token=abc"]) == "python3.14 -m pkg.tool"
    assert label(["/bin/bash", "-lc", "echo hi"]) == "bash -c"
    assert label(["/bin/bash", "-l"]) == "bash"
    assert label(["node", "x y z"]) == "node"
    assert label(["bash", "-c", "x"]) == "bash -c"
    assert label(["C:\\Program Files\\Claude\\Claude.exe", "--type=renderer"]) == "Claude"
    assert label(["/usr/lib/systemd/systemd", "--user"]) == "systemd"
    assert label(["node", "/opt/app/server.js", "--key", "s3cret"]) == "server.js"
    assert label(["hermes", "chat"]) == "hermes chat"
    assert label(["tool", "/etc/secret/path"]) == "tool"
    assert label([]) == ""


def test_ancestry_walks_up_from_the_parent():
    procs = {50: (40, ["python3", "-c", "code"]), 40: (30, ["bash"]), 30: (1, ["python", "/x/hermes", "gateway"]),
             1: (0, ["/sbin/init"])}
    assert ancestry(50, lookup=procs.get) == ["python3 -c", "bash", "hermes gateway"]
    assert ancestry(30, lookup=procs.get) == ["hermes gateway", "init"]
    assert ancestry(99, lookup=procs.get) == []


def test_ancestry_never_raises():
    def boom(pid):
        raise RuntimeError("no")
    assert ancestry(5, lookup=boom) == []


# -- caller and boot (0.7.24) -----------------------------------------------------------------------------------------

from securitywarden.client import origin as origin_mod  # noqa: E402


def test_hermes_profile_from_the_plugin_or_hermes_home():
    hp = origin_mod.hermes_profile
    assert hp({"SW_HERMES_PROFILE": "spyder"}) == "spyder"
    assert hp({"HERMES_HOME": "/home/b/.hermes/profiles/webull-trader"}) == "webull-trader"
    assert hp({"HERMES_HOME": "C:\\Users\\b\\.hermes\\profiles\\spyder\\"}) == "spyder"
    assert hp({"HERMES_HOME": "/home/b/.hermes"}) == "default"
    assert hp({}) == ""
    assert hp({"SW_HERMES_PROFILE": "x; rm -rf /\n"}) == "x rm -rf"         # names only: odd characters dropped


def test_caller_says_which_program_profile_and_user():
    c = origin_mod.caller(["/usr/local/bin/swctl", "export", "--format", "json"],
                          {"HERMES_HOME": "/h/.hermes/profiles/spyder"})
    assert c["program"] == "swctl export" and c["profile"] == "spyder" and c["user"]
    plugin = origin_mod.caller(["/x/swctl", "export"], {"SW_CALLER": "hermes plugin", "SW_HERMES_PROFILE": "main"})
    assert plugin["program"] == "hermes plugin" and plugin["profile"] == "main"
    assert "profile" not in origin_mod.caller(["sw-mcp", "serve"], {})


def test_caller_never_raises(monkeypatch):
    monkeypatch.setattr(origin_mod, "label", lambda argv: (_ for _ in ()).throw(RuntimeError("no")))
    assert origin_mod.caller(["x"], {}) == {}


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux boot time and boot id")
def test_boot_time_and_id_on_linux():
    b = origin_mod.boot()
    with open("/proc/stat") as f:
        btime = next(int(x.split()[1]) for x in f if x.startswith("btime "))
    assert b["t"] == btime
    assert len(b["id"]) == 36
    assert origin_mod.boot() == b                       # the same until the machine restarts


def test_boot_is_empty_when_it_cant_tell(monkeypatch):
    monkeypatch.setattr(origin_mod, "_boot_linux", lambda: {"t": 5})          # before 2000: not believed
    monkeypatch.setattr(origin_mod, "_boot_windows", lambda: {"t": 5})
    monkeypatch.setattr(origin_mod, "_boot_mac", lambda: {"t": 5})
    assert origin_mod.boot() == {}
    monkeypatch.setattr(origin_mod, "_boot_linux", lambda: (_ for _ in ()).throw(OSError("no")))
    monkeypatch.setattr(origin_mod, "_boot_windows", lambda: (_ for _ in ()).throw(OSError("no")))
    monkeypatch.setattr(origin_mod, "_boot_mac", lambda: (_ for _ in ()).throw(OSError("no")))
    assert origin_mod.boot() == {}


def test_sign_in_details_and_turning_them_off(monkeypatch):
    monkeypatch.setattr(origin_mod, "_cached", ["hermes gateway"])
    monkeypatch.setattr(origin_mod, "boot", lambda: {"t": 1765000000, "id": "a" * 36})
    d = origin_mod.sign_in_details()
    assert d["origin"] == ["hermes gateway"] and d["boot"]["t"] == 1765000000 and d["caller"]["program"]
    monkeypatch.setenv("SW_SEND_ORIGIN", "0")
    assert origin_mod.sign_in_details() == {}


def test_a_machine_token_sends_them_with_its_sign_in_and_the_admin_credential_doesnt(monkeypatch):
    import httpx
    from securitywarden import crypto
    from securitywarden.client.api import SecurityWardenClient
    monkeypatch.setattr(origin_mod, "sign_in_details", lambda: {"caller": {"program": "swctl export"},
                                                                "boot": {"t": 1765000000}})
    seen = []

    def handler(req):
        import json
        seen.append(json.loads(req.content))
        return httpx.Response(401, json={"detail": "no"})
    http = httpx.Client(transport=httpx.MockTransport(handler))
    for kind in ("m", "a"):
        cred = crypto.new_credential(kind)
        c = SecurityWardenClient("https://sw.example", cred, http=http)
        with pytest.raises(Exception):
            c._authenticate()
    assert seen[0]["caller"] == {"program": "swctl export"} and seen[0]["boot"] == {"t": 1765000000}
    assert "caller" not in seen[1] and "boot" not in seen[1]
