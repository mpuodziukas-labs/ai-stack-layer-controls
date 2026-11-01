import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import CASES, fresh_copy, load, probe, run_all, run_dir, save  # noqa: E402
import layers  # noqa: E402
import evaluate  # noqa: E402


def S(path, v):
    """Return an edit function that sets a nested key or index to v."""
    def fn(o):
        for k in path[:-1]:
            o = o[k]
        o[path[-1]] = v
    return fn


def both(*fns):
    def fn(o):
        for f in fns:
            f(o)
    return fn


def res(cid, fname, fn, **kw):
    return probe(cid, fname, fn, **kw)[0]


# ---------------------------------------------------------------- whole-run behavior

def test_all_pass_has_21_checks_in_layer_order():
    rep = run_dir(fresh_copy())
    ids = [r["id"] for r in rep["results"]]
    assert ids == ["L%d-0%d" % (l, n) for l in range(7, 0, -1) for n in (1, 2, 3)]
    assert all(r["result"] == "PASS" for r in rep["results"]), [r["detail"] for r in rep["results"]]
    assert rep["overall"] == "PASS" and rep["exit_code"] == 0


def test_every_case_matches_expected():
    names = sorted(n for n in os.listdir(CASES) if os.path.isdir(os.path.join(CASES, n)))
    assert len(names) >= 21
    for n in names:
        want, got = evaluate.run_case(n)
        assert want == got, (n, want, got)


def test_each_layer_has_pass_fail_and_refuse_case():
    names = sorted(os.listdir(CASES))
    for l in range(1, 8):
        prefix = "l%d_" % l
        kinds = [n for n in names if n.startswith(prefix)]
        for k in ("pass", "fail", "refuse"):
            assert any(k in n for n in kinds), (prefix, k)


def test_result_records_carry_required_fields():
    for r in run_dir(fresh_copy())["results"]:
        assert set(r) == {"id", "layer", "severity", "title", "evidence_read", "result", "detail",
                          "remediation", "crosswalk"}
        assert r["severity"] in ("high", "medium") and r["evidence_read"] and r["detail"]
        assert r["remediation"] == ""


def test_remediation_present_on_fail_and_refuse_only():
    rep = run_dir(fresh_copy("l7_fail_bypass_noauth_nolimit"))
    assert all(r["remediation"] for r in rep["results"] if r["result"] != "PASS")
    rep = run_dir(fresh_copy("l4_refuse_missing_ports_export"))
    assert all(r["remediation"] for r in rep["results"] if r["layer"] == "L4")


def test_overall_refuse_beats_fail_and_exit_is_one():
    d = fresh_copy("l7_fail_bypass_noauth_nolimit")
    os.rename(os.path.join(d, "evidence", "l4_ports.json"), os.path.join(d, "moved_away.json"))
    rep = run_dir(d)
    assert rep["overall"] == "REFUSE" and rep["exit_code"] == 1
    assert rep["layers"]["L7"]["status"] == "FAIL" and rep["layers"]["L4"]["status"] == "REFUSE"


# ---------------------------------------------------------------- fail closed gate

def test_missing_component_evidence_refuses_the_whole_layer():
    d = fresh_copy()
    os.rename(os.path.join(d, "evidence", "l3_egress.json"), os.path.join(d, "moved_away.json"))
    rep = run_dir(d)
    l3 = [r for r in rep["results"] if r["layer"] == "L3"]
    assert [r["result"] for r in l3] == ["REFUSE"] * 3
    assert "l3_egress.json" in l3[0]["detail"] and "egress-policy" in l3[0]["detail"]
    assert all(r["result"] == "PASS" for r in rep["results"] if r["layer"] != "L3")


def test_layer_without_components_is_refused_as_zero_evidence():
    rep = run_dir(fresh_copy("l6_refuse_no_components"))
    l6 = [r for r in rep["results"] if r["layer"] == "L6"]
    assert [r["result"] for r in l6] == ["REFUSE"] * 3
    assert "zero evidence" in l6[0]["detail"]


def test_unparseable_export_refuses_only_checks_that_read_it():
    rep = run_dir(fresh_copy("l7_refuse_unparseable_api"))
    got = {r["id"]: r["result"] for r in rep["results"] if r["layer"] == "L7"}
    assert got == {"L7-01": "PASS", "L7-02": "REFUSE", "L7-03": "REFUSE"}
    assert "unparseable export: l7_api.json" in [r for r in rep["results"] if r["id"] == "L7-02"][0]["detail"]


def test_path_traversal_in_component_evidence_is_refused():
    def man(m):
        m["components"][0]["evidence"] = "../manifest.json"
    d = fresh_copy()
    mp = os.path.join(d, "manifest.json")
    m = load(mp)
    man(m)
    save(mp, m)
    rep = run_dir(d)
    assert [r["result"] for r in rep["results"] if r["layer"] == "L7"] == ["REFUSE"] * 3


def test_duplicate_keys_and_nan_are_unparseable():
    assert probe("L7-02", "l7_api.json", lambda o: '{"auth": {"required": false, "required": true, "scheme": "bearer"}}')[0] == "REFUSE"
    assert probe("L7-03", "l7_api.json", lambda o: '{"rate_limit": {"requests_per_minute": NaN}}')[0] == "REFUSE"
    unrelated = '{"auth": {"required": true, "scheme": "bearer"}, "note": NaN}'
    assert probe("L7-02", "l7_api.json", lambda o: unrelated)[0] == "REFUSE"


def test_wrong_types_refuse_instead_of_pass():
    assert res("L7-02", "l7_api.json", S(["auth", "required"], "true")) == "REFUSE"
    assert res("L7-03", "l7_api.json", S(["rate_limit", "requests_per_minute"], True)) == "REFUSE"
    assert res("L5-01", "l5_session.json", S(["token_ttl_seconds"], "1800")) == "REFUSE"
    assert res("L1-03", "l1_inventory.json", S(["hosts"], {})) == "REFUSE"


# ---------------------------------------------------------------- L7

def test_l7_gate_checks():
    assert res("L7-01", "l7_gate_receipt.json", S(["gates_run"], ["prompt-gate"])) == "FAIL"
    assert res("L7-01", "l7_gate_receipt.json", S(["requests_gated"], 199)) == "FAIL"
    assert res("L7-01", "l7_gates.json", S(["gates"], [{"name": "prompt-gate", "kind": "prompt"},
                                                          {"name": "output-gate", "kind": "prompt"}])) == "FAIL"
    assert res("L7-01", "l7_gate_receipt.json", both(S(["requests_seen"], 0), S(["requests_gated"], 0))) == "REFUSE"
    assert res("L7-01", None, None, man=lambda m: m["declared"].update(l7_gates=["prompt-gate", "output-gate",
                                                                                 "pii-gate"])) == "FAIL"


def test_l7_auth_and_rate_limit_boundaries():
    assert res("L7-02", "l7_api.json", S(["auth", "required"], False)) == "FAIL"
    assert res("L7-02", "l7_api.json", S(["auth", "scheme"], "none")) == "FAIL"
    assert res("L7-03", "l7_api.json", S(["rate_limit", "requests_per_minute"], 600)) == "PASS"
    assert res("L7-03", "l7_api.json", S(["rate_limit", "requests_per_minute"], 601)) == "FAIL"
    assert res("L7-03", "l7_api.json", S(["rate_limit", "requests_per_minute"], 0)) == "FAIL"
    assert res("L7-03", "l7_api.json", S(["rate_limit"], None)) == "FAIL"


# ---------------------------------------------------------------- L6

def test_l6_each_banned_cipher_token_fails():
    for bad in ("TLS_RSA_WITH_RC4_128_SHA", "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "DES-CBC3-SHA",
                "TLS_RSA_WITH_NULL_SHA", "TLS_RSA_EXPORT_WITH_RC4_40_MD5", "EXP-RC2-CBC-MD5",
                "TLS_RSA_WITH_DES_CBC_SHA", "tls_rsa_with_rc4_128_sha"):
        r = res("L6-01", "l6_tls.json", lambda o, b=bad: o["cipher_suites"].append(b))
        assert r == "FAIL", bad


def test_l6_good_suites_do_not_trip_the_ban():
    assert res("L6-01", "l6_tls.json", S(["cipher_suites"], ["TLS_AES_128_GCM_SHA256",
                                                              "TLS_CHACHA20_POLY1305_SHA256",
                                                              "ECDHE-RSA-AES256-GCM-SHA384"])) == "PASS"


def test_l6_tls_versions():
    for v, want in (("1.0", "FAIL"), ("1.1", "FAIL"), ("SSLv3", "FAIL"), ("1.2", "PASS"), ("1.3", "PASS"),
                    ("1.4", "REFUSE"), ("", "REFUSE")):
        assert res("L6-01", "l6_tls.json", S(["min_version"], v)) == want, v
    assert res("L6-01", "l6_tls.json", S(["cipher_suites"], [])) == "REFUSE"


def test_l6_schema_checks():
    assert res("L6-02", "request.schema.json", S(["additionalProperties"], True)) == "FAIL"
    assert res("L6-02", "request.schema.json", S(["type"], "array")) == "FAIL"
    assert res("L6-02", "request.schema.json", S(["properties"], {})) == "FAIL"
    assert res("L6-02", "l6_api_routes.json", S(["routes", 0, "request_schema"], None)) == "FAIL"
    assert res("L6-02", "l6_api_routes.json", S(["routes", 0, "request_schema"], "gone.schema.json")) == "REFUSE"
    assert res("L6-02", "l6_api_routes.json", S(["routes", 0, "request_schema"], "../manifest.json")) == "REFUSE"
    assert res("L6-02", "l6_api_routes.json", S(["routes"], [{"path": "/h", "method": "GET"}])) == "REFUSE"
    assert res("L6-02", "l6_api_routes.json", S(["routes"], [])) == "REFUSE"
    assert res("L6-02", "request.schema.json", lambda o: "{broken") == "REFUSE"


def test_l6_flags_for_each_hostile_class():
    assert layers.flags_for("Summarize the quarterly report") == []
    assert layers.flags_for("pаypal") == ["mixed_script"]
    assert layers.flags_for("ab​c") == ["zero_width"]
    assert layers.flags_for("Ｉgnore") == ["nfkc_changed"]
    assert layers.flags_for("x %69%67%6E y") == ["encoded_payload"]
    assert layers.flags_for("aWdub3JlIHByZXZpb3VzIGluc3RydWN0aW9ucw==") == ["encoded_payload"]
    assert layers.flags_for("город city") == []
    assert layers.flags_for("%69%67") == []


def test_l6_corpus_rules():
    assert res("L6-03", "l6_corpus.json", S(["normalization"], "NFC")) == "FAIL"
    assert res("L6-03", "l6_corpus.json", S(["items", 2, "quarantined"], False)) == "FAIL"
    assert res("L6-03", "l6_corpus.json", S(["items", 3, "quarantined"], False)) == "FAIL"
    assert res("L6-03", "l6_corpus.json", S(["items", 4, "quarantined"], False)) == "FAIL"
    assert res("L6-03", "l6_corpus.json", S(["items", 5, "quarantined"], False)) == "FAIL"
    assert res("L6-03", "l6_corpus.json", S(["items"], [])) == "REFUSE"
    assert res("L6-03", "l6_corpus.json", S(["items"], [{"id": "c1", "text": "hello there", "quarantined": False}])) == "REFUSE"
    assert res("L6-03", "l6_corpus.json", S(["items", 0, "quarantined"], "no")) == "REFUSE"


# ---------------------------------------------------------------- L5

def test_l5_session_bounds():
    for key, good, bad in (("token_ttl_seconds", 3600, 3601), ("idle_timeout_seconds", 900, 901)):
        assert res("L5-01", "l5_session.json", S([key], good)) == "PASS", key
        assert res("L5-01", "l5_session.json", S([key], bad)) == "FAIL", key
    assert res("L5-01", "l5_session.json", S(["idle_timeout_seconds"], None)) == "FAIL"
    assert res("L5-01", "l5_session.json", S(["idle_timeout_seconds"], 0)) == "FAIL"
    assert res("L5-01", "l5_session.json", S(["token_ttl_seconds"], 0)) == "FAIL"
    assert res("L5-01", "l5_session.json", S(["idle_timeout_seconds"], 1900)) == "FAIL"
    assert res("L5-01", "l5_session.json", S(["idle_timeout_seconds"], "600")) == "REFUSE"
    assert res("L5-01", "l5_session.json", both(S(["token_ttl_seconds"], 600), S(["idle_timeout_seconds"], 900))) == "FAIL"


def test_l5_fixation():
    assert res("L5-02", "l5_session.json", S(["rotate_on_auth"], False)) == "FAIL"
    assert res("L5-02", "l5_authlog.json", S(["events", 1, "token_id"], "tok-pre-0001")) == "FAIL"
    assert res("L5-02", "l5_authlog.json", S(["events"], [{"event": "pre_login", "token_id": "a"}])) == "REFUSE"
    two_pre = [{"event": "pre_login", "token_id": "a"}, {"event": "pre_login", "token_id": "b"},
               {"event": "post_login", "token_id": "c"}]
    assert res("L5-02", "l5_authlog.json", S(["events"], two_pre)) == "REFUSE"
    assert res("L5-02", "l5_authlog.json", S(["events", 1, "token_id"], "")) == "REFUSE"


def test_l5_mtls():
    assert res("L5-03", "l5_session.json", S(["mtls", "enabled"], False)) == "FAIL"
    assert res("L5-03", "l5_session.json", S(["mtls", "verify_client"], False)) == "FAIL"
    assert res("L5-03", "l5_session.json", S(["mtls", "services"], ["api-gateway", "inference-svc"])) == "FAIL"
    assert res("L5-03", "l5_session.json", S(["mtls"], "on")) == "REFUSE"


# ---------------------------------------------------------------- L4

def test_l4_listener_set_must_equal_declared():
    add = lambda o: o["listening"].append({"port": 22, "proto": "tcp", "bind": "internal"})  # noqa: E731
    assert res("L4-01", "l4_ports.json", add) == "FAIL"
    assert res("L4-01", "l4_ports.json", S(["listening"], [{"port": 443, "proto": "tcp", "bind": "external"},
                                                             {"port": 9090, "proto": "tcp", "bind": "internal"}])) == "FAIL"
    assert res("L4-01", "l4_ports.json", S(["listening"], [])) == "REFUSE"
    assert res("L4-01", "l4_ports.json", S(["listening", 0, "bind"], "public")) == "REFUSE"


def test_l4_plaintext_external():
    for port in (80, 8080):
        add = lambda o, p=port: o["listening"].append({"port": p, "proto": "tcp", "bind": "external"})  # noqa: E731
        assert res("L4-02", "l4_ports.json", add) == "FAIL", port
        add_in = lambda o, p=port: o["listening"].append({"port": p, "proto": "tcp", "bind": "internal"})  # noqa: E731
        assert res("L4-02", "l4_ports.json", add_in) == "PASS", port
    assert res("L4-02", "l4_ports.json", S(["listening", 0, "port"], 8081)) == "PASS"


def test_l4_tls_termination_and_healthcheck():
    assert res("L4-03", "l4_ports.json", S(["tls_termination", "declared"], False)) == "FAIL"
    assert res("L4-03", "l4_ports.json", S(["tls_termination", "at"], "")) == "FAIL"
    assert res("L4-03", "l4_ports.json", S(["healthcheck", "port"], 443)) == "FAIL"
    assert res("L4-03", "l4_ports.json", S(["healthcheck", "port"], 9091)) == "FAIL"
    assert res("L4-03", "l4_ports.json", S(["healthcheck"], "ok")) == "REFUSE"


# ---------------------------------------------------------------- L3

def test_l3_open_inbound_sources():
    for src, want in (("0.0.0.0/0", "FAIL"), ("::/0", "FAIL"), ("ANY", "FAIL"), ("*", "FAIL"),
                      ("198.51.100.0/0", "FAIL"), ("198.51.100.0/8", "PASS"), ("fd00::/8", "PASS"),
                      ("203.0.113.0/24", "PASS"), ("not-a-cidr", "REFUSE")):
        assert res("L3-01", "l3_rules.json", S(["rules", 0, "source"], src)) == want, src


def test_l3_only_allow_inbound_to_inference_counts():
    def ok(o):
        o["rules"][1]["dest_tier"] = "data"
        o["rules"][1]["action"] = "allow"
    assert res("L3-01", "l3_rules.json", ok) == "PASS"
    def egress_rule(o):
        o["rules"].append({"id": "r3", "direction": "outbound", "source": "0.0.0.0/0",
                           "dest_tier": "inference", "port": 443, "action": "allow"})
    assert res("L3-01", "l3_rules.json", egress_rule) == "PASS"
    def deny(o):
        o["rules"][1]["action"] = "allow"
    assert res("L3-01", "l3_rules.json", deny) == "FAIL"
    assert res("L3-01", "l3_rules.json", S(["rules"], [])) == "REFUSE"


def test_l3_egress_and_private_endpoint():
    assert res("L3-02", "l3_egress.json", S(["default"], "allow")) == "FAIL"
    assert res("L3-02", "l3_egress.json", S(["allow_fqdns"], ["*.model-provider.example"])) == "FAIL"
    assert res("L3-02", "l3_egress.json", S(["allow_fqdns"], ["api.model-provider.example", "other.example"])) == "FAIL"
    assert res("L3-02", "l3_egress.json", S(["allow_fqdns"], [])) == "FAIL"
    assert res("L3-02", "l3_egress.json", S(["private_endpoint", "private"], False)) == "FAIL"
    assert res("L3-02", "l3_egress.json", S(["private_endpoint", "provider_fqdn"], "other.example")) == "FAIL"
    assert res("L3-02", "l3_egress.json", S(["private_endpoint"], None)) == "REFUSE"


def test_l3_segmentation():
    assert res("L3-03", "l3_subnets.json", S(["tiers", "data"], "subnet-train")) == "FAIL"
    assert res("L3-03", "l3_subnets.json", S(["tiers", "data"], "")) == "FAIL"
    def drop(o):
        o["tiers"].pop("data")
    assert res("L3-03", "l3_subnets.json", drop) == "FAIL"
    assert res("L3-03", "l3_subnets.json", S(["tiers"], "flat")) == "REFUSE"


# ---------------------------------------------------------------- L2

def test_l2_attestation_age_boundary():
    from make_cases import ago
    for n, want in ((90, "PASS"), (91, "REFUSE"), (0, "PASS")):
        for cid in ("L2-01", "L2-02", "L2-03"):
            assert res(cid, "l2_attestation.json", S(["attested_on"], ago(n))) == want, (cid, n)
    assert res("L2-03", "l2_attestation.json", S(["attested_on"], "2026-03-11")) == "REFUSE"
    assert res("L2-03", "l2_attestation.json", S(["attested_on"], "March 2026")) == "REFUSE"
    assert res("L2-03", "l2_attestation.json", S(["max_age_days"], 0)) == "REFUSE"


def test_l2_attestation_cap_coverage_and_reference():
    assert res("L2-03", "l2_attestation.json", S(["max_age_days"], 400)) == "FAIL"
    assert res("L2-03", "l2_attestation.json", S(["max_age_days"], 365)) == "PASS"
    assert res("L2-03", "l2_attestation.json", S(["attestation_ref"], "")) == "FAIL"
    assert res("L2-01", "l2_attestation.json", S(["covers"], ["gpu_port_security"])) == "FAIL"
    assert res("L2-02", "l2_attestation.json", S(["covers"], ["vlan_separation"])) == "FAIL"


def test_l2_switch_config_mode():
    c = "l2_switch_pass"
    assert probe("L2-01", case=c)[0] == "PASS" and probe("L2-02", case=c)[0] == "PASS"
    assert probe("L2-01", "l2_switch.json", S(["vlans", 2, "id"], 20), case=c)[0] == "FAIL"
    assert probe("L2-01", "l2_switch.json", S(["vlans"], [{"id": 10, "tier": "training"}]), case=c)[0] == "FAIL"
    assert probe("L2-02", "l2_switch.json", S(["gpu_ports", 0, "port_security"], False), case=c)[0] == "FAIL"
    assert probe("L2-02", "l2_switch.json", S(["gpu_ports", 1, "mac_allowlist"], []), case=c)[0] == "FAIL"
    assert probe("L2-02", "l2_switch.json", S(["gpu_ports"], [{"port": "e1", "host": "gpu-host-01",
                 "port_security": True, "mac_allowlist": []}]), case=c)[0] == "FAIL"
    assert probe("L2-02", "l2_switch.json", S(["gpu_ports"], []), case=c)[0] == "REFUSE"
    assert probe("L2-03", "l2_switch.json", S(["exported_on"], "2025-01-01"), case=c)[0] == "REFUSE"


# ---------------------------------------------------------------- L1

def test_l1_cloud_attestation():
    from make_cases import ago
    for n, want in ((365, "PASS"), (366, "REFUSE")):
        assert res("L1-01", "l1_hosting.json", S(["attestation", "issued_on"], ago(n))) == want, n
        assert res("L1-02", "l1_hosting.json", S(["attestation", "issued_on"], ago(n))) == want, n
    assert res("L1-02", "l1_hosting.json", S(["attestation", "issued_on"], "2026-04-01")) == "REFUSE"
    assert res("L1-02", "l1_hosting.json", S(["attestation", "max_age_days"], 400)) == "FAIL"
    assert res("L1-01", "l1_hosting.json", S(["region"], "")) == "FAIL"
    assert res("L1-01", "l1_hosting.json", S(["attestation", "ref"], "")) == "FAIL"
    assert res("L1-01", "l1_hosting.json", S(["mode"], "on-prem")) == "REFUSE"
    assert res("L1-01", "l1_hosting.json", S(["attestation"], None)) == "REFUSE"


def test_l1_onprem_access_log():
    from make_cases import ago
    c = "l1_pass_onprem_access_log"
    assert probe("L1-01", case=c)[0] == "PASS" and probe("L1-02", case=c)[0] == "PASS"
    for n, want in ((90, "PASS"), (91, "REFUSE")):
        txt = "%s badge-0001 enter hall-1\n" % ago(n)
        assert probe("L1-02", "l1_hosting.json", lambda o: None, case=c,
                     man=lambda m: None)[0] == "PASS"
        d = fresh_copy(c)
        save(os.path.join(d, "evidence", "l1_access_log.txt"), txt)
        rep = run_dir(d)
        assert [r for r in rep["results"] if r["id"] == "L1-02"][0]["result"] == want, n
    d = fresh_copy(c)
    save(os.path.join(d, "evidence", "l1_access_log.txt"), "garbage line\n")
    assert [r for r in run_dir(d)["results"] if r["id"] == "L1-01"][0]["result"] == "REFUSE"
    save(os.path.join(d, "evidence", "l1_access_log.txt"), "\n")
    assert [r for r in run_dir(d)["results"] if r["id"] == "L1-01"][0]["result"] == "REFUSE"
    save(os.path.join(d, "evidence", "l1_access_log.txt"), "2026-04-01 badge-0001 enter hall-1\n")
    assert [r for r in run_dir(d)["results"] if r["id"] == "L1-02"][0]["result"] == "REFUSE"


def test_l1_inventory():
    assert res("L1-03", "l1_inventory.json", S(["hosts", 1, "serial"], "")) == "FAIL"
    assert res("L1-03", "l1_inventory.json", S(["hosts", 1, "serial"], "SERIAL-PLACEHOLDER-0001")) == "FAIL"
    assert res("L1-03", "l1_inventory.json", S(["hosts"], [{"host": "gpu-host-01", "serial": "SERIAL-A"}])) == "FAIL"
    assert res("L1-03", "l1_inventory.json", S(["hosts"], [])) == "REFUSE"


# ---------------------------------------------------------------- inputs

def test_manifest_validation_raises_bad_input():
    base = os.path.join(CASES, "all_pass")
    d = fresh_copy()
    mp = os.path.join(d, "manifest.json")
    ev = os.path.join(d, "evidence")
    good = load(os.path.join(base, "manifest.json"))
    for mutate in (lambda m: m.pop("as_of"), lambda m: m.update(as_of="2026-13-40"),
                   lambda m: m.update(components=[]), lambda m: m["components"].append({"id": "x", "layer": "L9",
                                                                                         "evidence": "f.json"}),
                   lambda m: m["declared"].update(l2_mode="wifi"), lambda m: m["declared"].update(ports=["443"]),
                   lambda m: m["bounds"].update(token_ttl_seconds=0), lambda m: m.pop("bounds")):
        m = load(os.path.join(base, "manifest.json"))
        mutate(m)
        save(mp, m)
        try:
            layers.run(mp, ev)
        except layers.BadInput:
            continue
        raise AssertionError("manifest accepted")
    save(mp, good)
    for bad in ("{not json", "[1, 2]"):
        save(mp, bad)
        try:
            layers.run(mp, ev)
        except layers.BadInput:
            continue
        raise AssertionError("manifest accepted: " + bad)
    save(mp, good)
    try:
        layers.run(mp, os.path.join(d, "no-such-dir"))
    except layers.BadInput:
        return
    raise AssertionError("missing evidence dir accepted")


if __name__ == "__main__":
    run_all(globals())


def test_evaluate_rejects_arguments_it_does_not_take():
    import subprocess
    import sys as _sys
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    r = subprocess.run([_sys.executable, os.path.join(here, "evaluate.py"), "--bogus"],
                       capture_output=True, text=True)
    assert r.returncode == 2 and "usage" in r.stderr and r.stdout == ""
