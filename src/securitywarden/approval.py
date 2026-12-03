"""Human-approval policies for machine tokens. Standard library only; shared by server and client.

A policy is a small JSON object stored on the token row (NULL = no approval needed)::

    {"mode": "session", "session_ttl": 28800, "channels": ["admin_ui", "push:ntfy"],
     "timeout": 120, "max_pending": 1, "max_per_hour": 6}

Parsing is strict, like :mod:`securitywarden.ipallow`: unknown keys, unknown channels and
out-of-range numbers are rejected rather than ignored or clamped.

``timeout`` and ``max_per_hour`` may be ``null``: **no limit** (the owner unticked the limit). An unanswered request
then stays open until a person answers, up to the server's housekeeping limit (:data:`OPEN_REQUEST_MAX`), and the
hourly count isn't checked. ``max_pending`` is always a number: it is what keeps a looping agent from flooding the
person with prompts.
"""

from __future__ import annotations

import re
from typing import Any, Mapping

MODES = ("session", "every_fetch")
CHANNELS = ("admin_ui", "push:ntfy", "push:telegram", "push:discord")
PUSH_CHANNELS = tuple(c for c in CHANNELS if c.startswith("push:"))
# "agent_app": the person answers in the agent's own app (its terminal or chat), asked by sw-mcp through MCP
# elicitation. Action policies only (a secret fetch has no agent app to ask in), never on its own, and only for
# actions up to agent_app_max_risk ("low" or "medium"; high-risk ones always go to the other channels). It stops
# the AI and prompt injection (the model can't answer the prompt), not someone who controls the agent's machine.
AGENT_APP = "agent_app"
ACTION_CHANNELS = CHANNELS + (AGENT_APP,)
AGENT_APP_RISKS = ("low", "medium")

MAX_SESSION_TTL = 7 * 86400  # hard ceiling; servers may lower it (SW_MAX_SESSION_TTL)
NO_LIMIT_FIELDS = ("timeout", "max_per_hour")   # null = no limit
OPEN_REQUEST_MAX = 30 * 86400  # a request with no time limit is closed after this long unanswered (housekeeping)


def request_timeout(policy: Mapping[str, Any]) -> int:
    """How long a request waits for a person, in seconds (no limit: :data:`OPEN_REQUEST_MAX`)."""
    t = policy.get("timeout")
    return OPEN_REQUEST_MAX if t is None else int(t)


def over_hourly_limit(policy: Mapping[str, Any], count: int) -> bool:
    limit = policy.get("max_per_hour")
    return limit is not None and count >= limit


def _check_numbers(out: dict[str, Any], ranges: Mapping[str, tuple[int, int]]) -> None:
    for key, (lo, hi) in ranges.items():
        v = out[key]
        if v is None and key in NO_LIMIT_FIELDS:
            continue
        if isinstance(v, bool) or not isinstance(v, int):
            raise ValueError(f"{key} must be a whole number")
        if not lo <= v <= hi:
            raise ValueError(f"{key} must be between {lo} and {hi}")
    if out["max_per_hour"] is not None and out["max_pending"] > out["max_per_hour"]:
        raise ValueError("max_pending cannot exceed max_per_hour")

DEFAULTS: dict[str, Any] = {
    "mode": "session",
    "session_ttl": 8 * 3600,
    "channels": ["admin_ui"],
    "timeout": 120,
    "max_pending": 1,
    "max_per_hour": 6,
}

# (minimum, maximum) for every numeric field
RANGES: dict[str, tuple[int, int]] = {
    "session_ttl": (60, MAX_SESSION_TTL),
    "timeout": (15, 600),
    "max_pending": (1, 5),
    "max_per_hour": (1, 120),
}

_DURATION_RE = re.compile(r"^\s*(\d+)\s*([smhd]?)\s*$", re.IGNORECASE)
_UNITS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}


def parse_duration(text: str | int) -> int:
    """``90`` / ``"90"`` / ``"90s"`` / ``"30m"`` / ``"8h"`` / ``"2d"`` -> seconds."""
    if isinstance(text, bool):
        raise ValueError("invalid duration")
    if isinstance(text, int):
        return text
    m = _DURATION_RE.match(text or "")
    if not m:
        raise ValueError(f"invalid duration: {text!r} (use e.g. 90s, 30m, 8h, 2d)")
    return int(m.group(1)) * _UNITS[m.group(2).lower()]


def normalize_policy(value: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """Validate a policy and return it with every field filled in, or None for 'no approval'.

    Raises ValueError with a message suitable for the user.
    """
    if value is None:
        return None
    if not isinstance(value, Mapping):
        raise ValueError("approval policy must be an object")
    unknown = set(value) - set(DEFAULTS)
    if "approvers" in unknown:
        raise ValueError("device approvers are not supported yet (planned for a later release)")
    if unknown:
        raise ValueError(f"unknown approval policy field(s): {', '.join(sorted(unknown))}")

    out = {**DEFAULTS, **value}
    if out["mode"] not in MODES:
        raise ValueError(f"approval mode must be one of: {', '.join(MODES)}")

    channels = out["channels"]
    if not isinstance(channels, (list, tuple)) or not channels:
        raise ValueError("at least one approval channel is required")
    seen: list[str] = []
    for ch in channels:
        if ch not in CHANNELS:
            raise ValueError(f"unknown approval channel {ch!r} (use: {', '.join(CHANNELS)})")
        if ch not in seen:
            seen.append(ch)
    out["channels"] = seen

    _check_numbers(out, RANGES)
    return out


def describe(policy: Mapping[str, Any] | None) -> str:
    """One-line summary for lists and audit entries."""
    if not policy:
        return "none"
    mode = "every fetch" if policy["mode"] == "every_fetch" else f"session {_fmt(policy['session_ttl'])}"
    return f"{mode} via {', '.join(policy['channels'])}"


def _fmt(seconds: int) -> str:
    for unit, n in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds % n == 0:
            return f"{seconds // n}{unit}"
    return f"{seconds}s"


# ---------------------------------------------------------------------------
# action approval: what an AI agent's tools may do (see DESIGN.md "Action approval")
# ---------------------------------------------------------------------------
#
# A token's action policy (NULL = defaults: ask a person for every action, on the website):
#
#     {"channels": ["admin_ui", "push:telegram"], "timeout": 3600, "max_pending": 5, "max_per_hour": 60,
#      "rules": [{"match": "gmail.send", "mode": "each"},
#                {"match": "gmail.label", "mode": "window", "window": 1800},
#                {"match": "gmail.read.*", "mode": "allow"},
#                {"match": "*", "mode": "each"}]}
#
# Rules are tried in order; the first match decides. Nothing matched: "each".

ACTION_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}(\.[a-z][a-z0-9_]{0,31}){1,5}$")
ACTION_MATCH_RE = re.compile(r"^(\*|[a-z][a-z0-9_]{0,31}(\.[a-z][a-z0-9_]{0,31}){0,5}(\.\*)?)$")
ACTION_MODES = ("allow", "each", "window", "deny")
RISKS = ("low", "medium", "high")
MAX_RULES = 50
SCOPE_KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
SCOPE_MAC_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")          # crypto.scope_mac: base64url of HMAC-SHA-256
WHERE_ENC_RE = re.compile(r"^v1\.[A-Za-z0-9_-]{20,4000}$")
MAX_SCOPE_KEYS, MAX_SCOPE_VALUES = 4, 8

ACTION_DEFAULTS: dict[str, Any] = {
    "channels": ["admin_ui"],
    "timeout": 3600,
    "max_pending": 5,
    "max_per_hour": 60,
    "rules": [],
}

ACTION_RANGES: dict[str, tuple[int, int]] = {
    "timeout": (60, 86400),          # the agent checks back, so a person may take hours
    "max_pending": (1, 50),
    "max_per_hour": (1, 1000),
}
WINDOW_RANGE = (60, 86400)


def normalize_action_policy(value: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """Validate a token's action policy; None means the defaults. Raises ValueError for the user."""
    if value is None:
        return None
    if not isinstance(value, Mapping):
        raise ValueError("action policy must be an object")
    unknown = set(value) - set(ACTION_DEFAULTS) - {"agent_app_max_risk"}
    if unknown:
        raise ValueError(f"unknown action policy field(s): {', '.join(sorted(unknown))}")
    out = {**ACTION_DEFAULTS, **value}

    channels = out["channels"]
    if not isinstance(channels, (list, tuple)) or not channels:
        raise ValueError("at least one approval channel is required")
    seen: list[str] = []
    for ch in channels:
        if ch not in ACTION_CHANNELS:
            raise ValueError(f"unknown approval channel {ch!r} (use: {', '.join(ACTION_CHANNELS)})")
        if ch not in seen:
            seen.append(ch)
    out["channels"] = seen
    if AGENT_APP in seen:
        if len(seen) == 1:
            raise ValueError("agent_app needs another channel too: high-risk actions, and prompts nobody answers in "
                             "the agent app, go there")
        ceiling = out.get("agent_app_max_risk", "medium")
        if ceiling not in AGENT_APP_RISKS:
            raise ValueError(f"agent_app_max_risk must be one of: {', '.join(AGENT_APP_RISKS)} (high-risk actions "
                             "are never answered in the agent app)")
        out["agent_app_max_risk"] = ceiling
    elif "agent_app_max_risk" in out:
        raise ValueError("agent_app_max_risk only applies with the agent_app channel")

    _check_numbers(out, ACTION_RANGES)

    rules = out["rules"]
    if not isinstance(rules, (list, tuple)):
        raise ValueError("rules must be a list")
    if len(rules) > MAX_RULES:
        raise ValueError(f"at most {MAX_RULES} rules")
    clean = []
    for r in rules:
        if not isinstance(r, Mapping):
            raise ValueError("each rule must be an object")
        if "where_text" in r:
            raise ValueError("a rule with a [scope] must be sealed with the project key first; set it on the website")
        if set(r) - {"match", "mode", "window", "where", "where_enc"}:
            raise ValueError(f"unknown rule field(s): "
                             f"{', '.join(sorted(set(r) - {'match', 'mode', 'window', 'where', 'where_enc'}))}")
        match, mode = r.get("match"), r.get("mode")
        if not isinstance(match, str) or not ACTION_MATCH_RE.match(match):
            raise ValueError(f"invalid action pattern {match!r} (e.g. gmail.send, gmail.read.*, *)")
        if mode not in ACTION_MODES:
            raise ValueError(f"rule mode must be one of: {', '.join(ACTION_MODES)}")
        rule: dict[str, Any] = {"match": match, "mode": mode}
        if mode == "window":
            w = r.get("window")
            if isinstance(w, bool) or not isinstance(w, int) or not WINDOW_RANGE[0] <= w <= WINDOW_RANGE[1]:
                raise ValueError(f"window must be a whole number of seconds between {WINDOW_RANGE[0]} and "
                                 f"{WINDOW_RANGE[1]}")
            rule["window"] = w
        elif "window" in r:
            raise ValueError("window only applies to mode 'window'")
        if "where" in r or "where_enc" in r:
            rule["where"], rule["where_enc"] = normalize_where(r.get("where"), r.get("where_enc"))
        clean.append(rule)
    out["rules"] = clean
    return out


def normalize_where(where: Any, where_enc: Any) -> tuple[dict[str, list[str]], str]:
    """A rule's scope condition: {"repo": [keyed hashes]} plus the readable text, encrypted under the project
    key (``where_enc``) so the website can show it again. The server only ever sees the hashes."""
    if not isinstance(where, Mapping) or not 1 <= len(where) <= MAX_SCOPE_KEYS:
        raise ValueError(f"where: 1 to {MAX_SCOPE_KEYS} scope names")
    out: dict[str, list[str]] = {}
    for k, v in where.items():
        if not isinstance(k, str) or not SCOPE_KEY_RE.match(k):
            raise ValueError(f"where: invalid scope name {k!r}")
        if not isinstance(v, (list, tuple)) or not 1 <= len(v) <= MAX_SCOPE_VALUES or \
                not all(isinstance(x, str) and SCOPE_MAC_RE.match(x) for x in v):
            raise ValueError(f"where.{k}: 1 to {MAX_SCOPE_VALUES} hashed values")
        out[k] = sorted(set(v))
    if not isinstance(where_enc, str) or not WHERE_ENC_RE.match(where_enc):
        raise ValueError("where_enc: the rule's scope text, encrypted")
    return out, where_enc


def scope_matches(where: Mapping[str, list[str]] | None, scope: Mapping[str, Any] | None) -> bool:
    """Every scope name in the rule has a value the request also has (the request sends each value's hash and
    those of its "/" prefixes, so "SoftDevEng/*" in a rule matches "SoftDevEng/sandbox")."""
    if not where:
        return True
    scope = scope or {}
    return all(set(vals) & set(scope.get(k) or []) for k, vals in where.items())


def normalize_scope(value: Any) -> dict[str, list[str]]:
    """An action request's scope: {"repo": [keyed hashes]} (see crypto.scope_macs)."""
    if value is None:
        return {}
    if not isinstance(value, Mapping) or len(value) > MAX_SCOPE_KEYS:
        raise ValueError(f"scope: at most {MAX_SCOPE_KEYS} names")
    out = {}
    for k, v in value.items():
        if not isinstance(k, str) or not SCOPE_KEY_RE.match(k) or not isinstance(v, (list, tuple)) or \
                not 1 <= len(v) <= MAX_SCOPE_VALUES or not all(isinstance(x, str) and SCOPE_MAC_RE.match(x) for x in v):
            raise ValueError("scope: names map to lists of hashed values")
        out[k] = list(v)
    return out


def effective_action_policy(value: Mapping[str, Any] | None) -> dict[str, Any]:
    """The policy in force: the token's, or the defaults when it has none."""
    return normalize_action_policy(value) or dict(ACTION_DEFAULTS, rules=[])


def rule_matches(pattern: str, action: str) -> bool:
    if pattern == "*":
        return True
    if pattern.endswith(".*"):
        prefix = pattern[:-2]
        return action == prefix or action.startswith(prefix + ".")
    return action == pattern


def matching_rule(policy: Mapping[str, Any] | None, action: str,
                  scope: Mapping[str, Any] | None = None) -> dict[str, Any] | None:
    """The first rule that applies to this action (and its scope), or None."""
    for r in effective_action_policy(policy)["rules"]:
        if rule_matches(r["match"], action) and scope_matches(r.get("where"), scope):
            return r
    return None


def window_key(action: str, rule: Mapping[str, Any] | None) -> str:
    """What an approved 'window' rule opens: the action, and for a rule with a scope, only that rule's scope
    (approving a merge in one repo must not open merges in another)."""
    if rule and rule.get("where_enc"):
        import hashlib
        return f"{action}#{hashlib.sha256(rule['where_enc'].encode()).hexdigest()[:16]}"
    return action


def agent_app_allows(policy: Mapping[str, Any] | None, action: str, risk: str) -> bool:
    """May a person answer this action request in the agent's own app? Only if the token's action policy lists
    agent_app, the action's risk is within its ceiling, and the action isn't one the agent's machine must never
    settle itself: a proxy's tool list (always_asks) or aiSecurityWarden's own actions (updates, setup)."""
    p = effective_action_policy(policy)
    if AGENT_APP not in p["channels"] or risk not in AGENT_APP_RISKS:
        return False
    if always_asks(action) or action.startswith("securitywarden."):
        return False
    return RISKS.index(risk) <= RISKS.index(p.get("agent_app_max_risk", "medium"))


def always_asks(action: str) -> bool:
    """Approving an approval proxy's changed tool list ("<name>.tools.approve") is a check on the rules
    themselves, not an action in an app: no rule can allow it or open a window for it."""
    return action.endswith(".tools.approve")


def action_decision(policy: Mapping[str, Any] | None, action: str, risk: str,
                    scope: Mapping[str, Any] | None = None) -> tuple[str, int | None]:
    """(mode, window seconds) for an action: the token's rules decide (0.6.0.dev24: whatever the action's risk;
    the connectors' suggested rules ask for every high-risk action). Nothing matched: "each". A rule with a
    ``where`` condition only matches requests whose ``scope`` satisfies it. Approving a proxy's tool list always
    asks (always_asks); a deny rule still denies it."""
    if not ACTION_RE.match(action or ""):
        raise ValueError("invalid action name (e.g. gmail.send: lowercase words joined by dots)")
    if risk not in RISKS:
        raise ValueError(f"risk must be one of: {', '.join(RISKS)}")
    r = matching_rule(policy, action, scope)
    mode, window = (r["mode"], r.get("window")) if r else ("each", None)
    if always_asks(action) and mode in ("allow", "window"):
        return "each", None
    return mode, window


def describe_actions(policy: Mapping[str, Any] | None) -> str:
    """One-line summary for lists and audit entries."""
    p = effective_action_policy(policy)
    parts = []
    for r in p["rules"]:
        parts.append(f"{r['match']}" + ("[…]" if r.get("where") else "") + f"={r['mode']}"
                     + (f":{_fmt(r['window'])}" if r["mode"] == "window" else ""))
    rules = ", ".join(parts) if parts else "ask for every action"
    return f"{rules} via {', '.join(p['channels'])}" + ("" if policy else " (default)")


RULE_SCOPE_RE = re.compile(r"^\s*([^\[\]=\s]+)\s*\[([^\[\]]*)\]\s*=(.*)$")


def parse_where_text(text: str) -> dict[str, str]:
    """``repo=SoftDevEng/sandbox, branch=SoftDevEng/sandbox/test/*`` -> {"repo": ..., "branch": ...}."""
    out: dict[str, str] = {}
    for part in [p for p in text.split(",") if p.strip()]:
        k, sep, v = part.partition("=")
        k, v = k.strip(), v.strip()
        if not sep or not SCOPE_KEY_RE.match(k) or not v or len(v) > 300 or k in out:
            raise ValueError(f"invalid scope {part.strip()!r} (use name=value, e.g. repo=SoftDevEng/sandbox)")
        if "*" in v and not (v.endswith("/*") and "*" not in v[:-2]):
            raise ValueError(f"{k}: a * only works as a whole last part, e.g. SoftDevEng/*")
        out[k] = v
    if not 1 <= len(out) <= MAX_SCOPE_KEYS:
        raise ValueError(f"a rule's scope has 1 to {MAX_SCOPE_KEYS} names")
    return out


def parse_action_rule(text: str) -> dict[str, Any]:
    """``gmail.send=each``, ``gmail.read.*=allow``, ``gmail.label=window:30m``, ``*=deny`` -> a rule.
    With a scope, ``github.pr.merge[repo=SoftDevEng/sandbox]=allow``, the rule gets ``where_text``: it must be
    sealed with the project key (crypto.seal_rule_scope) before the server sees it."""
    where_text = None
    m = RULE_SCOPE_RE.match(text or "")
    if m:
        text = f"{m.group(1)}={m.group(3)}"
        where_text = m.group(2).strip()
        parse_where_text(where_text)
    match, sep, mode = (text or "").partition("=")
    if not sep:
        raise ValueError(f"invalid rule {text!r} (use ACTION=allow|each|deny or ACTION=window:30m)")
    mode, _, dur = mode.strip().partition(":")
    rule: dict[str, Any] = {"match": match.strip(), "mode": mode}
    if where_text is not None:
        rule["where_text"] = where_text
    if mode == "window":
        rule["window"] = parse_duration(dur or "")
    return rule


# -- the summary a person sees ---------------------------------------------------------------

SUMMARY_LIMITS = {"title": 100, "label": 40, "value": 300, "preview": 500, "fields": 10}


def normalize_action_summary(value: Any) -> dict[str, Any]:
    """{"title": str, "fields": [[label, value], ...], "preview": str?, "count": int?} -> checked copy."""
    if not isinstance(value, Mapping):
        raise ValueError("summary must be an object")
    if set(value) - {"title", "fields", "preview", "count"}:
        raise ValueError("unknown summary field(s)")
    title = value.get("title")
    if not isinstance(title, str) or not title.strip() or len(title) > SUMMARY_LIMITS["title"]:
        raise ValueError(f"summary title is required (max {SUMMARY_LIMITS['title']} characters)")
    fields = value.get("fields", [])
    if not isinstance(fields, (list, tuple)) or len(fields) > SUMMARY_LIMITS["fields"]:
        raise ValueError(f"summary fields: a list of at most {SUMMARY_LIMITS['fields']} [label, value] pairs")
    clean_fields = []
    for f in fields:
        if (not isinstance(f, (list, tuple)) or len(f) != 2 or not all(isinstance(x, str) for x in f)
                or len(f[0]) > SUMMARY_LIMITS["label"] or len(f[1]) > SUMMARY_LIMITS["value"]):
            raise ValueError("each summary field is [label, value]: short strings")
        clean_fields.append([f[0], f[1]])
    out: dict[str, Any] = {"title": title.strip(), "fields": clean_fields}
    preview = value.get("preview")
    if preview is not None:
        if not isinstance(preview, str) or len(preview) > SUMMARY_LIMITS["preview"]:
            raise ValueError(f"summary preview: at most {SUMMARY_LIMITS['preview']} characters")
        out["preview"] = preview
    count = value.get("count", 1)
    if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= 100000:
        raise ValueError("summary count must be a whole number from 1")
    out["count"] = count
    return out


def clip(text: str, limit: int) -> str:
    """Shorten text for a summary field (single line, with an ellipsis when cut)."""
    t = " ".join(str(text).split())
    return t if len(t) <= limit else t[: limit - 1] + "…"
