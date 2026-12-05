"""sw-sudo with several agent users (0.7.23): each agent user has its own sw-sudo token, can't use another's waiting
request, and can't get a command approved that names a file another agent could change. Install adds a user to an
existing set-up; uninstall can remove one. Set-ups written before 0.7.23 (one agent) keep working."""

import io
import json
import os
import sys
from types import SimpleNamespace

import pytest

from securitywarden import crypto, sudo
from securitywarden.mcp.sudo_tool import SudoTool

pytestmark = pytest.mark.skipif(sys.platform != "linux" or os.geteuid() != 0,
                                reason="sw-sudo is Linux only; these tests chown files to fake agent users")

TRADER, SCANNER = 4242, 4243          # uids with no account


class FakeServer:
    def __init__(self, decision="pending"):
        self.decision = decision
        self.requests: list[dict] = []
        self.token_files: list[str] = []

    def request_action(self, action, args, summary, *, risk="high", scope=None):
        self.requests.append({"args": args, "summary": summary, "digest": crypto.action_digest(action, args)})
        return {"status": "approved" if self.decision == "allow" else "pending", "request_id": crypto.new_id(),
                "nonce": crypto.new_nonce(), "digest": self.requests[-1]["digest"], "match": "47", "check_after": 1}

    def check_action(self, request_id, nonce, digest):
        return "approved"


AGENTS = [{"user": "trader", "uid": TRADER, "token_file": "/etc/securitywarden/sw-sudo.trader.token"},
          {"user": "scanner", "uid": SCANNER, "token_file": "/etc/securitywarden/sw-sudo.scanner.token"}]


@pytest.fixture
def server():
    return FakeServer()


@pytest.fixture
def ctx(server, tmp_path):
    def make(uid, **kw):
        cfg = {**sudo.DEFAULT_CONFIG, "server": "https://sw.example", "agents": AGENTS, **kw.pop("config", {})}

        def factory(c):
            server.token_files.append(c["token_file"])
            return server
        return sudo.Context(euid=0, sudo_uid=str(uid), config=cfg, client_factory=factory, host="jarvis",
                            out=io.StringIO(), err=io.StringIO(), sleep=lambda s: None,
                            state_dir=str(tmp_path / "state"), **kw)
    return make


# -- running ---------------------------------------------------------------------------------------------------------

def test_each_agent_user_asks_with_its_own_token(ctx, server):
    assert sudo.run(["echo", "a"], ctx(TRADER), wait=False) == sudo.EXIT_PENDING
    assert sudo.run(["echo", "b"], ctx(SCANNER), wait=False) == sudo.EXIT_PENDING
    assert server.token_files == [AGENTS[0]["token_file"], AGENTS[1]["token_file"]]
    # who asked is in what's approved (the digest) and in what the owner sees
    assert [r["args"]["user"] for r in server.requests] == ["4242", "4243"]     # no accounts here: the uid


def test_a_user_that_isnt_an_agent_is_refused(ctx, server):
    assert sudo.run(["echo", "x"], ctx(4244)) == sudo.EXIT_REFUSED
    assert not server.requests


def test_one_agent_cant_run_another_agents_waiting_request(ctx):
    c = ctx(TRADER)
    assert sudo.run(["echo", "mine"], c, wait=False) == sudo.EXIT_PENDING
    rid = c.err.getvalue().split("--status ")[1].split()[0]
    other = ctx(SCANNER)
    assert sudo.status(rid, other) == sudo.EXIT_REFUSED and other.out.getvalue() == ""
    assert os.path.exists(os.path.join(other.state_dir, rid + ".json"))        # still there for the trader
    again = ctx(TRADER)
    assert sudo.status(rid, again) == 0 and again.out.getvalue() == "mine\n"


def test_a_file_another_agent_can_change_is_refused(ctx, server):
    d = "/root" if os.path.isdir("/root") else "/var/lib"
    import tempfile
    folder = tempfile.mkdtemp(dir=d)
    os.chmod(folder, 0o755)
    try:
        prog = os.path.join(folder, "tool")
        with open(prog, "w") as f:
            f.write("#!/bin/true\n")
        os.chmod(prog, 0o755)
        os.chown(prog, SCANNER, SCANNER)         # the scanner bot could rewrite it after the trader's approval
        c = ctx(TRADER)
        assert sudo.run([prog], c) == sudo.EXIT_REFUSED
        assert "can be changed by an agent's user" in c.err.getvalue()
        assert not server.requests
    finally:
        import shutil
        shutil.rmtree(folder)


def test_a_set_up_from_before_0_7_23_still_works(server, tmp_path):
    cfg = {**sudo.DEFAULT_CONFIG, "server": "https://sw.example", "agent_uid": TRADER, "agent_user": "hermes"}
    seen = []
    c = sudo.Context(euid=0, sudo_uid=str(TRADER), config=cfg, client_factory=lambda x: seen.append(x) or server,
                     host="jarvis", out=io.StringIO(), err=io.StringIO(), sleep=lambda s: None,
                     state_dir=str(tmp_path / "state"))
    assert sudo.run(["echo", "x"], c, wait=False) == sudo.EXIT_PENDING
    assert seen[0]["token_file"] == sudo.TOKEN_PATH
    # a request saved by an older sw-sudo (no uid) can still be finished when there's one agent
    rid = c.err.getvalue().split("--status ")[1].split()[0]
    path = os.path.join(c.state_dir, rid + ".json")
    with open(path) as f:
        data = json.load(f)
    del data["uid"]
    with open(path, "w") as f:
        json.dump(data, f)
    c2 = sudo.Context(euid=0, sudo_uid=str(TRADER), config=cfg, client_factory=lambda x: server, host="jarvis",
                      out=io.StringIO(), err=io.StringIO(), sleep=lambda s: None, state_dir=c.state_dir)
    assert sudo.status(rid, c2) == 0


@pytest.mark.parametrize("agents", [
    [{"user": "trader", "uid": TRADER, "token_file": "/home/trader/token"}],              # token outside /etc/...
    [{"user": "trader", "uid": TRADER, "token_file": "/etc/securitywarden/../shadow"}],
    [AGENTS[0], {**AGENTS[1], "uid": TRADER}],                                              # same uid twice
    [{"user": "root", "uid": 0, "token_file": "/etc/securitywarden/sw-sudo.root.token"}],
    [{**AGENTS[0], "extra": 1}],
])
def test_odd_agent_entries_are_refused(agents, tmp_path):
    p = tmp_path / "sw-sudo.json"
    p.write_text(json.dumps({"server": "https://x", "agents": agents}))
    os.chmod(p, 0o644)
    with pytest.raises(sudo.Refused):
        sudo.load_config(str(p))


# -- install / uninstall -----------------------------------------------------------------------------------------------

@pytest.fixture
def machine(tmp_path, monkeypatch):
    """A fake /etc: sw-sudo's paths moved into a root-only folder, two agent accounts, setup codes that store a
    token named after the code."""
    import shutil
    import tempfile
    base = tempfile.mkdtemp(dir="/root" if os.path.isdir("/root") else "/var/lib")
    os.chmod(base, 0o755)
    conf = os.path.join(base, "securitywarden")
    monkeypatch.setattr(sudo, "CONFIG_DIR", conf)
    monkeypatch.setattr(sudo, "CONFIG_PATH", os.path.join(conf, "sw-sudo.json"))
    monkeypatch.setattr(sudo, "TOKEN_PATH", os.path.join(conf, "sw-sudo.token"))
    monkeypatch.setattr(sudo, "SUDOERS_PATH", os.path.join(base, "sudoers-securitywarden"))
    monkeypatch.setattr(sudo, "SHIM_DIR", os.path.join(base, "shim", "bin"))
    users = {"trader": TRADER, "scanner": SCANNER, "root": 0}

    class Pwd:
        @staticmethod
        def getpwnam(n):
            if n not in users:
                raise KeyError(n)
            return SimpleNamespace(pw_name=n, pw_uid=users[n], pw_gid=users[n])

        @staticmethod
        def getpwuid(u):
            for n, v in users.items():
                if v == u:
                    return SimpleNamespace(pw_name=n, pw_uid=u, pw_gid=u)
            raise KeyError(u)
    monkeypatch.setattr(sudo, "pwd", Pwd)
    import securitywarden.client.setup as setup

    def fake_setup(server, code, token_file, replace=False):
        os.makedirs(os.path.dirname(token_file), exist_ok=True)
        with open(token_file, "w") as f:
            f.write(code)
        return SimpleNamespace(id=code), token_file
    monkeypatch.setattr(setup, "setup_from_code", fake_setup)
    yield SimpleNamespace(base=base, conf=conf)
    shutil.rmtree(base)


def _install(user, code, **kw):
    out = io.StringIO()
    rc = sudo.install(user, kw.pop("server", None), read_code=lambda: code, exe="/usr/bin/true",
                      run_visudo=lambda p: True, out=out, **kw)
    return rc, out.getvalue()


def _cfg():
    return sudo.load_config(sudo.CONFIG_PATH)


def test_install_adds_a_second_agent_and_keeps_the_first(machine):
    assert _install("trader", "code-trader")[0] == 0
    rc, out = _install("scanner", "code-scanner")
    assert rc == 0 and "trader, scanner (each with its own token)" in out
    agents = _cfg()["agents"]
    assert [(a["user"], a["uid"]) for a in agents] == [("trader", TRADER), ("scanner", SCANNER)]
    for a in agents:
        st = os.stat(a["token_file"])
        assert st.st_uid == 0 and oct(st.st_mode & 0o777) == "0o600"
        assert os.path.basename(a["token_file"]) == f"sw-sudo.{a['user']}.token"
    with open(sudo.SUDOERS_PATH) as f:
        lines = [x for x in f.read().splitlines() if not x.startswith("#")]
    assert lines == ["trader ALL=(root) NOPASSWD: /usr/bin/true", "scanner ALL=(root) NOPASSWD: /usr/bin/true"]
    with open(sudo.CONFIG_PATH) as f:
        assert "agent_uid" not in json.load(f)


def test_installing_again_for_a_user_replaces_only_its_token(machine):
    _install("trader", "code-1")
    _install("scanner", "code-s")
    assert _install("trader", "code-2")[0] == 0
    agents = {a["user"]: a for a in _cfg()["agents"]}
    assert len(agents) == 2
    with open(agents["trader"]["token_file"]) as f:
        assert f.read() == "code-2"
    with open(agents["scanner"]["token_file"]) as f:
        assert f.read() == "code-s"


def test_a_set_up_from_before_0_7_23_is_kept_when_adding_an_agent(machine):
    os.makedirs(machine.conf, exist_ok=True)
    with open(sudo.TOKEN_PATH, "w") as f:
        f.write("old")
    with open(sudo.CONFIG_PATH, "w") as f:
        json.dump({"server": "https://app.aisecuritywarden.com", "agent_user": "trader", "agent_uid": TRADER,
                   "token_file": sudo.TOKEN_PATH, "exe": "/usr/bin/true", "shim": None}, f)
    assert _install("scanner", "code-s")[0] == 0
    agents = _cfg()["agents"]
    assert agents[0] == {"user": "trader", "uid": TRADER, "token_file": sudo.TOKEN_PATH}
    assert agents[1]["user"] == "scanner"


def test_install_refuses_root_a_bad_name_and_another_server(machine):
    assert _install("root", "c")[0] == sudo.EXIT_REFUSED
    assert _install("trad er", "c")[0] == sudo.EXIT_REFUSED
    assert _install("nobody-here", "c")[0] == sudo.EXIT_REFUSED
    assert _install("trader", "c", server="https://one.example")[0] == 0
    assert _install("scanner", "c", server="https://two.example")[0] == sudo.EXIT_REFUSED
    assert [a["user"] for a in _cfg()["agents"]] == ["trader"]
    assert _install("scanner", "c")[0] == 0 and _cfg()["server"] == "https://one.example"   # its server by default


def test_install_refuses_a_sw_sudo_another_agent_could_change(machine):
    _install("trader", "c")
    exe = os.path.join(machine.base, "sw-sudo")
    with open(exe, "w") as f:
        f.write("#!/bin/true\n")
    os.chown(exe, TRADER, TRADER)              # the trader bot owns it: adding the scanner must be refused
    out = io.StringIO()
    assert sudo.install("scanner", None, read_code=lambda: "c", exe=exe, run_visudo=lambda p: True,
                        out=out) == sudo.EXIT_REFUSED


def test_a_sudoers_line_visudo_refuses_changes_nothing(machine):
    _install("trader", "c")
    with open(sudo.CONFIG_PATH) as f:
        before = f.read()
    out = io.StringIO()
    assert sudo.install("scanner", None, read_code=lambda: "c", exe="/usr/bin/true", run_visudo=lambda p: False,
                        out=out) == sudo.EXIT_REFUSED
    with open(sudo.CONFIG_PATH) as f:
        assert f.read() == before


def test_uninstall_one_agent_keeps_the_others(machine, capsys):
    _install("trader", "c")
    _install("scanner", "c")
    scanner_token = [a for a in _cfg()["agents"] if a["user"] == "scanner"][0]["token_file"]
    assert sudo.uninstall("nobody", run_visudo=lambda p: True) == sudo.EXIT_REFUSED
    assert sudo.uninstall("scanner", run_visudo=lambda p: True) == 0
    assert [a["user"] for a in _cfg()["agents"]] == ["trader"] and not os.path.exists(scanner_token)
    with open(sudo.SUDOERS_PATH) as f:
        assert "scanner" not in f.read()
    assert sudo.uninstall("trader", run_visudo=lambda p: True) == 0          # the last one: everything goes
    assert not os.path.exists(sudo.CONFIG_PATH) and not os.path.exists(sudo.SUDOERS_PATH)
    assert not [n for n in os.listdir(machine.conf) if n.endswith(".token")]


def test_list_shows_each_agent(machine):
    _install("trader", "c")
    _install("scanner", "c")
    out = io.StringIO()
    assert sudo.list_agents(out) == 0
    assert "trader (uid 4242)" in out.getvalue() and "scanner (uid 4243)" in out.getvalue()


# -- sw-mcp's system_run tool ------------------------------------------------------------------------------------------

def test_system_run_is_offered_to_every_agent_user(tmp_path):
    p = tmp_path / "sw-sudo.json"
    p.write_text(json.dumps({"server": "https://x", "exe": "/usr/local/bin/sw-sudo", "agents": AGENTS}))
    assert SudoTool(config_path=str(p), uid=lambda: TRADER).available()
    assert SudoTool(config_path=str(p), uid=lambda: SCANNER).available()
    assert not SudoTool(config_path=str(p), uid=lambda: 4244).available()
