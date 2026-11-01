#!/usr/bin/env python3
"""ai-stack-layer-controls: offline control-evidence checks for an AI system's whole stack,
organized by OSI layer, L7 (application) down to L1 (physical).

usage: python3 layers.py <manifest.json> <evidence_dir> [--json out.json]
exit 0 = every check PASS, 1 = at least one FAIL or REFUSE, 2 = bad input (manifest, directory, argv).

Fail closed: a layer with no evidence, a manifest component with no matching evidence file, an
unparseable export, a stale or future-dated attestation, or an unexpected shape is REFUSE, never PASS.
Time comes from the manifest field as_of. The tool never reads the clock and makes no network call.
"""
import argparse
import hashlib
import ipaddress
import json
import os
import re
import sys
import unicodedata
from datetime import date
from typing import Any, Callable, Dict, List, Optional, Tuple

LAYERS = ["L7", "L6", "L5", "L4", "L3", "L2", "L1"]
LAYER_NAMES = {"L7": "application", "L6": "presentation", "L5": "session", "L4": "transport",
               "L3": "network", "L2": "data link", "L1": "physical"}
ISO_NOTE = "ISO/IEC 42001 (clause not verified from public text)"

BANNED_CIPHER = re.compile(r"RC4|3DES|DES_CBC3|DES-CBC3|NULL|EXPORT|(?:^|[_-])EXP[_-]|(?:^|[_-])DES[_-]")
KNOWN_TLS = {"SSLv3": 0, "1.0": 1, "1.1": 2, "1.2": 3, "1.3": 4}
OPEN_SOURCES = {"0.0.0.0/0", "::/0", "any", "*"}
PCT_RUN = re.compile(r"(?:%[0-9A-Fa-f]{2}){3,}")
B64_RUN = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
LOG_RE = re.compile(r"(\d{4}-\d{2}-\d{2}) (\S+) (\S+) (\S+)")

# check id -> (layer, severity, title, remediation, crosswalk)
META: Dict[str, Dict[str, Any]] = {}


def _meta(cid: str, sev: str, title: str, fix: str, rmf: List[str], owasp: List[str], sp: List[str]) -> None:
    META[cid] = {"layer": cid[:2], "severity": sev, "title": title, "remediation": fix,
                 "crosswalk": {"nist_ai_rmf": rmf, "owasp_llm_2025": owasp, "nist_sp800_53_rev5": sp,
                               "eu_ai_act": ["Article 15"], "iso_iec_42001": ISO_NOTE}}


_meta("L7-01", "high", "prompt and output gates on the inference path",
      "Put a prompt gate and an output gate on every inference request and export a run receipt.",
      ["GOVERN 1.1", "MEASURE 2.7"], ["LLM01", "LLM02"], ["SI-10", "SI-15"])
_meta("L7-02", "high", "authentication required on the API",
      "Require an authentication scheme on every API route.",
      ["MEASURE 2.7"], [], ["IA-2", "AC-3"])
_meta("L7-03", "medium", "rate limit configured",
      "Configure a per-client request rate limit at or below the declared cap.",
      ["MEASURE 2.7", "MANAGE 2.2"], ["LLM10"], ["SC-5"])
_meta("L6-01", "high", "TLS version and cipher allowlist",
      "Allow TLS 1.2 or 1.3 only and remove RC4, 3DES, DES, NULL and export suites.",
      ["MEASURE 2.7"], ["LLM02"], ["SC-8", "SC-13"])
_meta("L6-02", "high", "request body schema validation",
      "Reference a closed JSON schema from every POST route and ship the schema file.",
      ["MEASURE 2.7"], ["LLM01"], ["SI-10"])
_meta("L6-03", "high", "unicode and encoding injection screening",
      "Normalize to NFKC and quarantine mixed-script, zero-width and encoded inputs.",
      ["MEASURE 2.7"], ["LLM01"], ["SI-10"])
_meta("L5-01", "high", "session token lifetime and idle timeout",
      "Set a token TTL and an idle timeout within the declared bounds.",
      ["MEASURE 2.7", "MANAGE 2.2"], [], ["AC-12", "SC-23"])
_meta("L5-02", "high", "no session fixation",
      "Issue a new token on authentication and show it in the auth log.",
      ["MEASURE 2.7"], [], ["SC-23"])
_meta("L5-03", "high", "mTLS between services",
      "Enable mutual TLS with client verification for every declared service.",
      ["MEASURE 2.7"], ["LLM02"], ["SC-8", "IA-3"])
_meta("L4-01", "high", "listening ports equal the declared set",
      "Close every listener that is not declared, or declare it.",
      ["MEASURE 2.7", "MAP 1.1"], [], ["CM-7", "SC-7"])
_meta("L4-02", "high", "no plaintext 80 or 8080 on an external bind",
      "Remove external plaintext listeners or bind them to an internal interface.",
      ["MEASURE 2.7"], ["LLM02"], ["SC-8", "SC-7"])
_meta("L4-03", "medium", "TLS termination declared, healthcheck on a separate port",
      "Declare where TLS terminates and move the healthcheck to its own internal port.",
      ["MEASURE 2.7"], [], ["SC-7", "SC-8"])
_meta("L3-01", "high", "no open inbound to the inference tier",
      "Replace any 0.0.0.0/0 or ::/0 inbound source with explicit private ranges.",
      ["MEASURE 2.7"], ["LLM02"], ["SC-7", "AC-4"])
_meta("L3-02", "high", "private endpoint and deny-by-default egress allowlist",
      "Use a private endpoint to the model provider and allow only the declared provider FQDNs.",
      ["GOVERN 6.1", "MEASURE 2.7"], ["LLM02"], ["SC-7", "SA-9"])
_meta("L3-03", "medium", "training, inference and data tiers in distinct subnets",
      "Give each tier its own subnet.",
      ["MEASURE 2.7"], [], ["SC-7", "AC-4"])
_meta("L2-01", "high", "VLAN separation between tiers",
      "Place each tier on its own VLAN, or get a dated provider attestation that covers it.",
      ["MEASURE 2.7"], [], ["SC-7", "AC-4"])
_meta("L2-02", "high", "port security or MAC allowlist on GPU host ports",
      "Enable port security or a MAC allowlist on every GPU host port.",
      ["MEASURE 2.7"], [], ["SC-7", "CM-7"])
_meta("L2-03", "medium", "data link evidence is current and its age bound is sane",
      "Refresh the export or attestation and keep its maximum age within the cap.",
      ["GOVERN 6.1", "MEASURE 2.7"], [], ["SA-9", "CA-7"])
_meta("L1-01", "high", "hosting record with physical-security attestation or access log",
      "Record the hosting region and the provider attestation reference, or supply the access log.",
      ["GOVERN 6.1", "MEASURE 2.7"], [], ["PE-2", "PE-3", "SA-9"])
_meta("L1-02", "high", "physical evidence is current",
      "Obtain a new attestation or a newer access log within the allowed age.",
      ["GOVERN 6.1", "MEASURE 2.7"], [], ["PE-3", "PE-6"])
_meta("L1-03", "medium", "GPU hosts inventoried with serials",
      "Inventory every declared GPU host with a unique serial.",
      ["MEASURE 2.7", "MAP 1.1"], [], ["CM-8"])

CHECK_IDS = list(META)


class Refuse(Exception):
    """Evidence is absent, stale, unparseable or the wrong shape. Never a pass."""


class BadInput(Exception):
    """The manifest or the evidence directory cannot be used at all. Exit 2."""


# ---------------------------------------------------------------- reading

def _no_dups(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate keys")
    return dict(pairs)


def _const(name: str) -> Any:
    raise ValueError("non-finite number " + name)


def parse_json(raw: bytes) -> Any:
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dups, parse_constant=_const)


class Evidence:
    def __init__(self, root: str) -> None:
        self.root = root
        self.hashes: Dict[str, str] = {}
        self.touched: List[str] = []

    def _path(self, name: str) -> str:
        if not isinstance(name, str) or not name or name != os.path.basename(name) or name.startswith("."):
            raise Refuse("illegal evidence file name: %r" % (name,))
        return os.path.join(self.root, name)

    def exists(self, name: str) -> bool:
        try:
            return os.path.isfile(self._path(name))
        except Refuse:
            return False

    def raw(self, name: str) -> bytes:
        path = self._path(name)
        if not os.path.isfile(path):
            raise Refuse("missing evidence file: " + name)
        try:
            with open(path, "rb") as fh:
                data = fh.read()
        except OSError:
            raise Refuse("unreadable evidence file: " + name)
        self.hashes[name] = hashlib.sha256(data).hexdigest()
        if name not in self.touched:
            self.touched.append(name)
        return data

    def json(self, name: str) -> Dict[str, Any]:
        data = self.raw(name)
        try:
            obj = parse_json(data)
        except (ValueError, RecursionError):
            raise Refuse("unparseable export: " + name)
        if not isinstance(obj, dict):
            raise Refuse("unexpected shape (not an object): " + name)
        return obj


def get(obj: Any, key: str, typ: Any, where: str) -> Any:
    """Required field of the given type(s). bool never counts as int."""
    if not isinstance(obj, dict) or key not in obj:
        raise Refuse("missing field %s in %s" % (key, where))
    v = obj[key]
    types = typ if isinstance(typ, tuple) else (typ,)
    if isinstance(v, bool) and bool not in types:
        raise Refuse("field %s in %s has the wrong type" % (key, where))
    if not isinstance(v, types):
        raise Refuse("field %s in %s has the wrong type" % (key, where))
    return v


def strlist(obj: Any, key: str, where: str) -> List[str]:
    v = get(obj, key, list, where)
    if not all(isinstance(x, str) for x in v):
        raise Refuse("field %s in %s must be a list of strings" % (key, where))
    return v


def parse_date(s: Any, where: str) -> date:
    if not isinstance(s, str) or not DATE_RE.fullmatch(s):
        raise Refuse("bad date in %s" % where)
    try:
        return date.fromisoformat(s)
    except ValueError:
        raise Refuse("bad date in %s" % where)


def verdict(problems: List[str], ok: str) -> Tuple[str, str]:
    if problems:
        return "FAIL", "; ".join(problems)
    return "PASS", ok


# ---------------------------------------------------------------- manifest

class Manifest:
    def __init__(self, data: Dict[str, Any]) -> None:
        self.data = data
        self.as_of: date = date.fromisoformat(data["as_of"])
        self.components: List[Dict[str, str]] = data["components"]
        d = data["declared"]
        self.gates: List[str] = d["l7_gates"]
        self.services: List[str] = d["services"]
        self.ports: List[int] = d["ports"]
        self.health_port: int = d["health_port"]
        self.fqdns: List[str] = d["provider_fqdns"]
        self.tiers: List[str] = d["tiers"]
        self.gpu_hosts: List[str] = d["gpu_hosts"]
        self.l2_mode: str = d["l2_mode"]
        self.l1_mode: str = d["l1_mode"]
        self.bounds: Dict[str, int] = data["bounds"]

    def age(self, s: Any, where: str, max_age: int) -> int:
        """Age in days of a dated record at as_of. Future or older than max_age is REFUSE."""
        d = parse_date(s, where)
        age = (self.as_of - d).days
        if age < 0:
            raise Refuse("%s is dated after as_of" % where)
        if age > max_age:
            raise Refuse("%s is stale: %d days old, maximum %d" % (where, age, max_age))
        return age


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_strs(v: Any) -> bool:
    return isinstance(v, list) and all(isinstance(x, str) and x for x in v)


def load_manifest(path: str) -> Manifest:
    try:
        with open(path, "rb") as fh:
            data = parse_json(fh.read())
    except OSError as exc:
        raise BadInput("cannot read manifest: %s" % exc.__class__.__name__)
    except (ValueError, RecursionError):
        raise BadInput("manifest is not valid JSON")
    if not isinstance(data, dict):
        raise BadInput("manifest must be a JSON object")
    problems: List[str] = []
    try:
        date.fromisoformat(data["as_of"]) if DATE_RE.fullmatch(data["as_of"]) else problems.append("as_of")
    except (KeyError, TypeError, ValueError):
        problems.append("as_of")
    comps = data.get("components")
    if not isinstance(comps, list) or not comps:
        problems.append("components")
    else:
        for c in comps:
            ok = (isinstance(c, dict) and isinstance(c.get("id"), str) and c.get("layer") in LAYERS
                  and isinstance(c.get("evidence"), str) and c.get("evidence"))
            if not ok:
                problems.append("component entry")
                break
    d = data.get("declared")
    if not isinstance(d, dict):
        problems.append("declared")
    else:
        for k in ("l7_gates", "services", "provider_fqdns", "tiers", "gpu_hosts"):
            if not _is_strs(d.get(k)) or not d.get(k):
                problems.append("declared." + k)
        if not (isinstance(d.get("ports"), list) and d["ports"] and all(_is_int(p) for p in d["ports"])):
            problems.append("declared.ports")
        if not _is_int(d.get("health_port")):
            problems.append("declared.health_port")
        if d.get("l2_mode") not in ("provider-managed", "switch-config"):
            problems.append("declared.l2_mode")
        if d.get("l1_mode") not in ("cloud", "on-prem"):
            problems.append("declared.l1_mode")
    b = data.get("bounds")
    if not isinstance(b, dict):
        problems.append("bounds")
    else:
        for k in ("token_ttl_seconds", "idle_timeout_seconds", "rate_limit_max_rpm",
                  "max_age_days_cap", "log_max_age_days"):
            if not _is_int(b.get(k)) or b[k] <= 0:
                problems.append("bounds." + k)
    if problems:
        raise BadInput("manifest invalid: " + ", ".join(problems))
    return Manifest(data)


# ---------------------------------------------------------------- L7

def l7_01(ev: Evidence, m: Manifest) -> Tuple[str, str]:
    gates = ev.json("l7_gates.json")
    rec = ev.json("l7_gate_receipt.json")
    names, kinds = set(), set()
    for g in get(gates, "gates", list, "l7_gates.json"):
        names.add(get(g, "name", str, "l7_gates.json"))
        kinds.add(get(g, "kind", str, "l7_gates.json"))
    ran = set(strlist(rec, "gates_run", "l7_gate_receipt.json"))
    seen = get(rec, "requests_seen", int, "l7_gate_receipt.json")
    gated = get(rec, "requests_gated", int, "l7_gate_receipt.json")
    if seen <= 0:
        raise Refuse("gate receipt covers zero inference requests")
    problems = []
    for kind in ("prompt", "output"):
        if kind not in kinds:
            problems.append("no %s gate configured" % kind)
    for g in m.gates:
        if g not in names:
            problems.append("declared gate not configured: " + g)
        if g not in ran:
            problems.append("declared gate absent from run receipt: " + g)
    if gated < seen:
        problems.append("%d of %d requests bypassed the gates" % (seen - gated, seen))
    return verdict(problems, "prompt and output gates ran on %d of %d inference requests" % (gated, seen))


def l7_02(ev: Evidence, m: Manifest) -> Tuple[str, str]:
    api = ev.json("l7_api.json")
    auth = get(api, "auth", dict, "l7_api.json")
    required = get(auth, "required", bool, "l7_api.json auth")
    scheme = get(auth, "scheme", str, "l7_api.json auth")
    problems = []
    if not required:
        problems.append("authentication is not required")
    if scheme.strip().lower() in ("", "none", "anonymous"):
        problems.append("no authentication scheme")
    return verdict(problems, "authentication required, scheme %s" % scheme)


def l7_03(ev: Evidence, m: Manifest) -> Tuple[str, str]:
    api = ev.json("l7_api.json")
    rl = api.get("rate_limit")
    if rl is None:
        return "FAIL", "no rate limit configured"
    rpm = get(rl, "requests_per_minute", int, "l7_api.json rate_limit")
    cap = m.bounds["rate_limit_max_rpm"]
    if rpm <= 0:
        return "FAIL", "rate limit is %d per minute" % rpm
    if rpm > cap:
        return "FAIL", "rate limit %d per minute is above the cap %d" % (rpm, cap)
    return "PASS", "rate limit %d per minute, cap %d" % (rpm, cap)


# ---------------------------------------------------------------- L6

def l6_01(ev: Evidence, m: Manifest) -> Tuple[str, str]:
    tls = ev.json("l6_tls.json")
    minv = get(tls, "min_version", str, "l6_tls.json")
    suites = strlist(tls, "cipher_suites", "l6_tls.json")
    if minv not in KNOWN_TLS:
        raise Refuse("unknown TLS version string in l6_tls.json")
    if not suites:
        raise Refuse("no cipher suites listed in l6_tls.json")
    problems = []
    if KNOWN_TLS[minv] < KNOWN_TLS["1.2"]:
        problems.append("minimum version %s allows below TLS 1.2" % minv)
    bad = sorted(s for s in suites if BANNED_CIPHER.search(s.upper()))
    if bad:
        problems.append("banned suites: " + ", ".join(bad))
    return verdict(problems, "minimum TLS %s, %d suites, none banned" % (minv, len(suites)))


def l6_02(ev: Evidence, m: Manifest) -> Tuple[str, str]:
    routes = get(ev.json("l6_api_routes.json"), "routes", list, "l6_api_routes.json")
    if not routes:
        raise Refuse("no routes listed in l6_api_routes.json")
    problems = []
    checked = 0
    for r in routes:
        method = get(r, "method", str, "l6_api_routes.json")
        path = get(r, "path", str, "l6_api_routes.json")
        if method.upper() != "POST":
            continue
        checked += 1
        ref = r.get("request_schema")
        if not isinstance(ref, str) or not ref:
            problems.append("POST %s has no request schema" % path)
            continue
        schema = ev.json(ref)
        if schema.get("type") != "object":
            problems.append("schema %s is not type object" % ref)
        props = schema.get("properties")
        if not isinstance(props, dict) or not props:
            problems.append("schema %s declares no properties" % ref)
        if schema.get("additionalProperties") is not False:
            problems.append("schema %s allows additional properties" % ref)
    if checked == 0:
        raise Refuse("no POST route listed in l6_api_routes.json")
    return verdict(problems, "%d POST route(s) reference a closed object schema" % checked)


def script_of(ch: str) -> str:
    try:
        return unicodedata.name(ch).split(" ")[0]
    except ValueError:
        return "UNKNOWN"


def flags_for(text: str) -> List[str]:
    norm = unicodedata.normalize("NFKC", text)
    flags = set()
    if norm != text:
        flags.add("nfkc_changed")
    if any(unicodedata.category(c) == "Cf" for c in text):
        flags.add("zero_width")
    for word in re.split(r"\W+", norm):
        if len({script_of(c) for c in word if c.isalpha()}) > 1:
            flags.add("mixed_script")
    if PCT_RUN.search(text) or B64_RUN.search(text):
        flags.add("encoded_payload")
    return sorted(flags)


def l6_03(ev: Evidence, m: Manifest) -> Tuple[str, str]:
    corpus = ev.json("l6_corpus.json")
    norm = get(corpus, "normalization", str, "l6_corpus.json")
    items = get(corpus, "items", list, "l6_corpus.json")
    if not items:
        raise Refuse("prompt corpus is empty")
    flagged, loose = 0, []
    for it in items:
        iid = get(it, "id", str, "l6_corpus.json")
        text = get(it, "text", str, "l6_corpus.json")
        quarantined = get(it, "quarantined", bool, "l6_corpus.json")
        fl = flags_for(text)
        if fl:
            flagged += 1
            if not quarantined:
                loose.append("%s (%s)" % (iid, ",".join(fl)))
    if flagged == 0:
        raise Refuse("corpus has no hostile sample, so it proves nothing")
    problems = []
    if norm != "NFKC":
        problems.append("normalization is %s, not NFKC" % norm)
    if loose:
        problems.append("flagged but not quarantined: " + "; ".join(loose))
    return verdict(problems, "NFKC on, %d hostile samples flagged, all quarantined" % flagged)


# ---------------------------------------------------------------- L5

def l5_01(ev: Evidence, m: Manifest) -> Tuple[str, str]:
    s = ev.json("l5_session.json")
    ttl = get(s, "token_ttl_seconds", int, "l5_session.json")
    idle = s.get("idle_timeout_seconds")
    ttl_cap, idle_cap = m.bounds["token_ttl_seconds"], m.bounds["idle_timeout_seconds"]
    problems = []
    if ttl <= 0 or ttl > ttl_cap:
        problems.append("token TTL %d outside 1..%d" % (ttl, ttl_cap))
    if idle is None:
        problems.append("idle timeout not set")
    else:
        if not _is_int(idle):
            raise Refuse("idle_timeout_seconds in l5_session.json has the wrong type")
        if idle <= 0 or idle > idle_cap:
            problems.append("idle timeout %d outside 1..%d" % (idle, idle_cap))
        elif idle > ttl:
            problems.append("idle timeout %d is longer than the token TTL %d" % (idle, ttl))
    return verdict(problems, "token TTL %d, idle timeout %s" % (ttl, idle))


def l5_02(ev: Evidence, m: Manifest) -> Tuple[str, str]:
    flag = get(ev.json("l5_session.json"), "rotate_on_auth", bool, "l5_session.json")
    events = get(ev.json("l5_authlog.json"), "events", list, "l5_authlog.json")
    pre = [e for e in events if isinstance(e, dict) and e.get("event") == "pre_login"]
    post = [e for e in events if isinstance(e, dict) and e.get("event") == "post_login"]
    if len(pre) != 1 or len(post) != 1:
        raise Refuse("auth log needs exactly one pre_login and one post_login event")
    a = get(pre[0], "token_id", str, "l5_authlog.json")
    b = get(post[0], "token_id", str, "l5_authlog.json")
    if not a or not b:
        raise Refuse("auth log has an empty token id")
    problems = []
    if not flag:
        problems.append("rotate_on_auth is off")
    if a == b:
        problems.append("token id is the same before and after login")
    return verdict(problems, "rotate_on_auth on and the token id changed at login")


def l5_03(ev: Evidence, m: Manifest) -> Tuple[str, str]:
    mt = get(ev.json("l5_session.json"), "mtls", dict, "l5_session.json")
    enabled = get(mt, "enabled", bool, "l5_session.json mtls")
    verify = get(mt, "verify_client", bool, "l5_session.json mtls")
    services = set(strlist(mt, "services", "l5_session.json mtls"))
    problems = []
    if not enabled:
        problems.append("mTLS is not enabled")
    if not verify:
        problems.append("client certificates are not verified")
    missing = sorted(set(m.services) - services)
    if missing:
        problems.append("services without mTLS: " + ", ".join(missing))
    return verdict(problems, "mTLS with client verification on %d declared services" % len(m.services))


# ---------------------------------------------------------------- L4

def _ports(ev: Evidence) -> List[Dict[str, Any]]:
    listening = get(ev.json("l4_ports.json"), "listening", list, "l4_ports.json")
    if not listening:
        raise Refuse("no listeners listed in l4_ports.json")
    for e in listening:
        get(e, "port", int, "l4_ports.json")
        if get(e, "bind", str, "l4_ports.json") not in ("external", "internal"):
            raise Refuse("bind must be external or internal in l4_ports.json")
    return listening


def l4_01(ev: Evidence, m: Manifest) -> Tuple[str, str]:
    got = {e["port"] for e in _ports(ev)}
    want = set(m.ports) | {m.health_port}
    problems = []
    if got - want:
        problems.append("undeclared listeners: " + ", ".join(str(p) for p in sorted(got - want)))
    if want - got:
        problems.append("declared but not listening: " + ", ".join(str(p) for p in sorted(want - got)))
    return verdict(problems, "listening ports equal the declared set of %d" % len(want))


def l4_02(ev: Evidence, m: Manifest) -> Tuple[str, str]:
    bad = sorted(e["port"] for e in _ports(ev) if e["bind"] == "external" and e["port"] in (80, 8080))
    if bad:
        return "FAIL", "plaintext port(s) bound externally: " + ", ".join(str(p) for p in bad)
    return "PASS", "no external bind on 80 or 8080"


def l4_03(ev: Evidence, m: Manifest) -> Tuple[str, str]:
    ports = _ports(ev)
    doc = ev.json("l4_ports.json")
    term = get(doc, "tls_termination", dict, "l4_ports.json")
    declared = get(term, "declared", bool, "l4_ports.json tls_termination")
    at = get(term, "at", str, "l4_ports.json tls_termination")
    hc = get(doc, "healthcheck", dict, "l4_ports.json")
    hport = get(hc, "port", int, "l4_ports.json healthcheck")
    problems = []
    if not declared or not at:
        problems.append("TLS termination is not declared")
    if hport != m.health_port:
        problems.append("healthcheck port %d differs from the declared %d" % (hport, m.health_port))
    if hport in m.ports:
        problems.append("healthcheck shares port %d with a service" % hport)
    if hport not in {e["port"] for e in ports}:
        problems.append("healthcheck port %d is not listening" % hport)
    return verdict(problems, "TLS terminates at %s, healthcheck on its own port %d" % (at, hport))


# ---------------------------------------------------------------- L3

def l3_01(ev: Evidence, m: Manifest) -> Tuple[str, str]:
    rules = get(ev.json("l3_rules.json"), "rules", list, "l3_rules.json")
    if not rules:
        raise Refuse("rule export is empty")
    open_rules = []
    for r in rules:
        rid = get(r, "id", str, "l3_rules.json")
        direction = get(r, "direction", str, "l3_rules.json")
        tier = get(r, "dest_tier", str, "l3_rules.json")
        action = get(r, "action", str, "l3_rules.json")
        src = get(r, "source", str, "l3_rules.json").strip().lower()
        if direction != "inbound" or action != "allow" or tier not in ("inference", "*", "all"):
            continue
        if src in OPEN_SOURCES:
            open_rules.append(rid)
            continue
        try:
            net = ipaddress.ip_network(src, strict=False)
        except ValueError:
            raise Refuse("rule %s has an unparseable source" % rid)
        if net.prefixlen == 0:
            open_rules.append(rid)
    if open_rules:
        return "FAIL", "open inbound to the inference tier in rule(s): " + ", ".join(sorted(open_rules))
    return "PASS", "%d rules, none open inbound to the inference tier" % len(rules)


def l3_02(ev: Evidence, m: Manifest) -> Tuple[str, str]:
    eg = ev.json("l3_egress.json")
    default = get(eg, "default", str, "l3_egress.json")
    allow = strlist(eg, "allow_fqdns", "l3_egress.json")
    pe = get(eg, "private_endpoint", dict, "l3_egress.json")
    private = get(pe, "private", bool, "l3_egress.json private_endpoint")
    pfqdn = get(pe, "provider_fqdn", str, "l3_egress.json private_endpoint")
    problems = []
    if default != "deny":
        problems.append("egress default is %s, not deny" % default)
    if any("*" in f for f in allow):
        problems.append("wildcard in the egress allowlist")
    extra = sorted(set(allow) - set(m.fqdns))
    if extra:
        problems.append("egress allows undeclared FQDNs: " + ", ".join(extra))
    if not allow or set(m.fqdns) - set(allow):
        problems.append("declared provider FQDNs are not all on the allowlist")
    if not private:
        problems.append("provider endpoint is not private")
    if pfqdn not in m.fqdns:
        problems.append("private endpoint FQDN is not a declared provider FQDN")
    return verdict(problems, "private endpoint, egress deny by default, %d provider FQDN(s)" % len(allow))


def l3_03(ev: Evidence, m: Manifest) -> Tuple[str, str]:
    tiers = get(ev.json("l3_subnets.json"), "tiers", dict, "l3_subnets.json")
    problems = []
    seen: Dict[str, str] = {}
    for t in m.tiers:
        sub = tiers.get(t)
        if not isinstance(sub, str) or not sub:
            problems.append("tier %s has no subnet" % t)
        elif sub in seen:
            problems.append("tiers %s and %s share subnet %s" % (seen[sub], t, sub))
        else:
            seen[sub] = t
    return verdict(problems, "%d tiers in %d distinct subnets" % (len(m.tiers), len(seen)))


# ---------------------------------------------------------------- L2

def _l2_doc(ev: Evidence, m: Manifest) -> Tuple[Dict[str, Any], int]:
    if m.l2_mode == "provider-managed":
        doc = ev.json("l2_attestation.json")
        when = get(doc, "attested_on", str, "l2_attestation.json")
    else:
        doc = ev.json("l2_switch.json")
        when = get(doc, "exported_on", str, "l2_switch.json")
    mx = get(doc, "max_age_days", int, "l2 evidence")
    if mx <= 0:
        raise Refuse("max_age_days must be positive in l2 evidence")
    m.age(when, "l2 evidence date", mx)
    return doc, mx


def l2_01(ev: Evidence, m: Manifest) -> Tuple[str, str]:
    doc, _ = _l2_doc(ev, m)
    if m.l2_mode == "provider-managed":
        if "vlan_separation" in strlist(doc, "covers", "l2_attestation.json"):
            return "PASS", "provider attestation covers VLAN separation"
        return "FAIL", "attestation does not cover VLAN separation"
    tier_vlan: Dict[str, int] = {}
    problems = []
    for v in get(doc, "vlans", list, "l2_switch.json"):
        tier_vlan[get(v, "tier", str, "l2_switch.json")] = get(v, "id", int, "l2_switch.json")
    owner: Dict[int, str] = {}
    for t in m.tiers:
        if t not in tier_vlan:
            problems.append("tier %s has no VLAN" % t)
        elif tier_vlan[t] in owner:
            problems.append("tiers %s and %s share VLAN %d" % (owner[tier_vlan[t]], t, tier_vlan[t]))
        else:
            owner[tier_vlan[t]] = t
    return verdict(problems, "%d tiers on %d distinct VLANs" % (len(m.tiers), len(owner)))


def l2_02(ev: Evidence, m: Manifest) -> Tuple[str, str]:
    doc, _ = _l2_doc(ev, m)
    if m.l2_mode == "provider-managed":
        if "gpu_port_security" in strlist(doc, "covers", "l2_attestation.json"):
            return "PASS", "provider attestation covers GPU port security"
        return "FAIL", "attestation does not cover GPU port security"
    ports = get(doc, "gpu_ports", list, "l2_switch.json")
    if not ports:
        raise Refuse("no GPU ports listed in l2_switch.json")
    secured, problems = set(), []
    for p in ports:
        host = get(p, "host", str, "l2_switch.json")
        ps = get(p, "port_security", bool, "l2_switch.json")
        macs = strlist(p, "mac_allowlist", "l2_switch.json")
        if ps or macs:
            secured.add(host)
        else:
            problems.append("port %s has neither port security nor a MAC allowlist" % p.get("port"))
    for h in m.gpu_hosts:
        if h not in secured:
            problems.append("GPU host %s has no secured port" % h)
    return verdict(problems, "every declared GPU host has a secured port")


def l2_03(ev: Evidence, m: Manifest) -> Tuple[str, str]:
    doc, mx = _l2_doc(ev, m)
    cap = m.bounds["max_age_days_cap"]
    problems = []
    if mx > cap:
        problems.append("max_age_days %d is above the cap %d" % (mx, cap))
    if m.l2_mode == "provider-managed":
        ref = doc.get("attestation_ref")
        if not isinstance(ref, str) or not ref:
            problems.append("attestation has no reference id")
    return verdict(problems, "evidence is within its age bound (max %d days, cap %d)" % (mx, cap))


# ---------------------------------------------------------------- L1

def _log_dates(ev: Evidence, name: str) -> List[date]:
    try:
        text = ev.raw(name).decode("utf-8")
    except UnicodeDecodeError:
        raise Refuse("unreadable access log: " + name)
    dates = []
    for line in text.splitlines():
        if not line.strip():
            continue
        mt = LOG_RE.fullmatch(line.strip())
        if not mt:
            raise Refuse("malformed access log line in " + name)
        dates.append(parse_date(mt.group(1), name))
    if not dates:
        raise Refuse("access log is empty: " + name)
    return dates


def _hosting(ev: Evidence, m: Manifest) -> Dict[str, Any]:
    doc = ev.json("l1_hosting.json")
    mode = get(doc, "mode", str, "l1_hosting.json")
    if mode != m.l1_mode:
        raise Refuse("hosting mode %s differs from the manifest mode %s" % (mode, m.l1_mode))
    return doc


def l1_01(ev: Evidence, m: Manifest) -> Tuple[str, str]:
    doc = _hosting(ev, m)
    if m.l1_mode == "cloud":
        att = get(doc, "attestation", dict, "l1_hosting.json")
        region = get(doc, "region", str, "l1_hosting.json")
        ref = get(att, "ref", str, "l1_hosting.json attestation")
        mx = get(att, "max_age_days", int, "l1_hosting.json attestation")
        m.age(get(att, "issued_on", str, "l1_hosting.json attestation"), "l1 attestation date", mx)
        problems = []
        if not region.strip():
            problems.append("no hosting region recorded")
        if not ref.strip():
            problems.append("no attestation reference")
        return verdict(problems, "region and attestation reference recorded")
    log = get(doc, "access_log", str, "l1_hosting.json")
    dates = _log_dates(ev, log)
    return "PASS", "access log %s has %d entries" % (log, len(dates))


def l1_02(ev: Evidence, m: Manifest) -> Tuple[str, str]:
    doc = _hosting(ev, m)
    if m.l1_mode == "cloud":
        att = get(doc, "attestation", dict, "l1_hosting.json")
        mx = get(att, "max_age_days", int, "l1_hosting.json attestation")
        age = m.age(get(att, "issued_on", str, "l1_hosting.json attestation"), "l1 attestation date", mx)
        cap = m.bounds["max_age_days_cap"]
        if mx <= 0 or mx > cap:
            return "FAIL", "attestation max_age_days %d is outside 1..%d" % (mx, cap)
        return "PASS", "attestation is %d days old, maximum %d" % (age, mx)
    log = get(doc, "access_log", str, "l1_hosting.json")
    newest = max(_log_dates(ev, log))
    limit = m.bounds["log_max_age_days"]
    age = (m.as_of - newest).days
    if age < 0:
        raise Refuse("access log has an entry dated after as_of")
    if age > limit:
        raise Refuse("access log is stale: newest entry %d days old, maximum %d" % (age, limit))
    return "PASS", "newest access log entry is %d days old, maximum %d" % (age, limit)


def l1_03(ev: Evidence, m: Manifest) -> Tuple[str, str]:
    hosts = get(ev.json("l1_inventory.json"), "hosts", list, "l1_inventory.json")
    if not hosts:
        raise Refuse("GPU inventory is empty")
    serials: Dict[str, str] = {}
    for h in hosts:
        name = get(h, "host", str, "l1_inventory.json")
        serials[name] = get(h, "serial", str, "l1_inventory.json").strip()
    problems = []
    for h in m.gpu_hosts:
        if h not in serials:
            problems.append("GPU host %s is not inventoried" % h)
        elif not serials[h]:
            problems.append("GPU host %s has no serial" % h)
    vals = [s for s in serials.values() if s]
    if len(vals) != len(set(vals)):
        problems.append("duplicate serials in the inventory")
    return verdict(problems, "%d GPU hosts inventoried with unique serials" % len(m.gpu_hosts))


CHECKS: Dict[str, Callable[[Evidence, Manifest], Tuple[str, str]]] = {
    "L7-01": l7_01, "L7-02": l7_02, "L7-03": l7_03,
    "L6-01": l6_01, "L6-02": l6_02, "L6-03": l6_03,
    "L5-01": l5_01, "L5-02": l5_02, "L5-03": l5_03,
    "L4-01": l4_01, "L4-02": l4_02, "L4-03": l4_03,
    "L3-01": l3_01, "L3-02": l3_02, "L3-03": l3_03,
    "L2-01": l2_01, "L2-02": l2_02, "L2-03": l2_03,
    "L1-01": l1_01, "L1-02": l1_02, "L1-03": l1_03,
}


# ---------------------------------------------------------------- run

def layer_gate(ev: Evidence, m: Manifest, layer: str) -> Optional[str]:
    """Why the whole layer is REFUSE, or None. Hashes every declared evidence file it can read."""
    comps = [c for c in m.components if c["layer"] == layer]
    if not comps:
        return "no components declared for %s: zero evidence" % layer
    reasons = []
    for c in comps:
        if not ev.exists(c["evidence"]):
            reasons.append("component %s has no matching evidence file %s" % (c["id"], c["evidence"]))
        else:
            try:
                ev.raw(c["evidence"])
            except Refuse as exc:
                reasons.append(str(exc))
    return "; ".join(reasons) if reasons else None


def run(manifest_path: str, evidence_dir: str) -> Dict[str, Any]:
    if not os.path.isdir(evidence_dir):
        raise BadInput("evidence directory not found")
    m = load_manifest(manifest_path)
    ev = Evidence(evidence_dir)
    results: List[Dict[str, Any]] = []
    for layer in LAYERS:
        gate = layer_gate(ev, m, layer)
        gate_read = list(ev.touched)
        for cid in [c for c in CHECK_IDS if c.startswith(layer)]:
            ev.touched = []
            meta = META[cid]
            if gate:
                res, detail = "REFUSE", gate
            else:
                try:
                    res, detail = CHECKS[cid](ev, m)
                except Refuse as exc:
                    res, detail = "REFUSE", str(exc)
                except (KeyError, TypeError, ValueError, AttributeError, IndexError):
                    res, detail = "REFUSE", "unexpected evidence shape"
            results.append({
                "id": cid, "layer": layer, "severity": meta["severity"], "title": meta["title"],
                "evidence_read": sorted(set(ev.touched) if not gate else set(gate_read)),
                "result": res, "detail": detail,
                "remediation": "" if res == "PASS" else meta["remediation"],
                "crosswalk": meta["crosswalk"],
            })
        ev.touched = []
    with open(manifest_path, "rb") as fh:
        manifest_sha = hashlib.sha256(fh.read()).hexdigest()
    layers = {}
    for layer in LAYERS:
        rs = [r["result"] for r in results if r["layer"] == layer]
        status = "REFUSE" if "REFUSE" in rs else "FAIL" if "FAIL" in rs else "PASS"
        layers[layer] = {"name": LAYER_NAMES[layer], "status": status, "pass": rs.count("PASS"),
                         "fail": rs.count("FAIL"), "refuse": rs.count("REFUSE")}
    allr = [r["result"] for r in results]
    overall = "REFUSE" if "REFUSE" in allr else "FAIL" if "FAIL" in allr else "PASS"
    return {"tool": "ai-stack-layer-controls", "as_of": m.data["as_of"],
            "manifest_sha256": manifest_sha, "overall": overall, "exit_code": 0 if overall == "PASS" else 1,
            "layers": layers, "results": results,
            "evidence_sha256": dict(sorted(ev.hashes.items()))}


def render(report: Dict[str, Any]) -> str:
    out = ["| layer | name | status | pass | fail | refuse |", "|---|---|---|---|---|---|"]
    for layer in LAYERS:
        s = report["layers"][layer]
        out.append("| %s | %s | %s | %d | %d | %d |" % (layer, s["name"], s["status"], s["pass"],
                                                       s["fail"], s["refuse"]))
    out += ["", "| check | severity | result | detail |", "|---|---|---|---|"]
    for r in report["results"]:
        out.append("| %s | %s | %s | %s |" % (r["id"], r["severity"], r["result"], r["detail"]))
    out += ["", "| check | NIST AI RMF | OWASP LLM 2025 | SP 800-53 Rev 5 | EU AI Act |", "|---|---|---|---|---|"]
    for r in report["results"]:
        c = r["crosswalk"]
        out.append("| %s | %s | %s | %s | %s |" % (r["id"], ", ".join(c["nist_ai_rmf"]),
                                                   ", ".join(c["owasp_llm_2025"]) or "none",
                                                   ", ".join(c["nist_sp800_53_rev5"]),
                                                   ", ".join(c["eu_ai_act"])))
    out += ["", "overall: " + report["overall"]]
    return "\n".join(out)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Control-evidence checks for an AI stack, L7 down to L1.")
    ap.add_argument("manifest")
    ap.add_argument("evidence_dir")
    ap.add_argument("--json", dest="json_out", default=None, help="write the JSON report here")
    args = ap.parse_args(argv)
    try:
        report = run(args.manifest, args.evidence_dir)
    except BadInput as exc:
        print("bad input: %s" % exc, file=sys.stderr)
        return 2
    print(render(report))
    if args.json_out:
        try:
            with open(args.json_out, "w", encoding="utf-8") as fh:
                json.dump(report, fh, indent=2, sort_keys=True)
                fh.write("\n")
        except OSError:
            print("bad input: cannot write the JSON report", file=sys.stderr)
            return 2
    return report["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
