"""Compare two evidence collection policies on the same first-stage observations."""
from pathlib import Path
from datetime import datetime, timezone
from dataclasses import replace
import sys
import json

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "lab")]
from pathguard.config_model import ConfigSnapshot
from pathguard.diagnoser import diagnose_scenario
from pathguard.intent import load_intent
from pathguard.models import ProbeRecord
from pathguard.planner import active_cases, build_test_plan
from pathguard.serial_sampling import collect, attach
from ext_mutations import build_ext_scenarios

RAW = ROOT / "results/raw/serial-20261220"
OUT = ROOT / "results/processed/serial_adaptive_cmp.json"
MODES = ("exhaustive", "adaptive")


def write(path, data):
    with path.open("x", encoding="utf8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def blind(rows):
    return [replace(ProbeRecord(**r), scenario_id="", run_id="", request_id="",
                    evidence_ref="", counter_hits=[]) for r in rows]


def predict(rows, snapshot, evidence):
    d = diagnose_scenario("", attach(rows, evidence), snapshot=ConfigSnapshot(**snapshot))
    return dict(layers=sorted(d.predicted_layers), top1=d.top1,
                reasons=d.candidates[0]["reasons"] if d.candidates else [])


def summarize(raw=RAW):
    data, requests, labels = [], set(), build_ext_scenarios()
    base_ids = {c.case_id for c in active_cases(build_test_plan(load_intent(ROOT / "config/intent.yaml")))}
    assert len(labels) == 18 and len(base_ids) == 36
    for name in ["reference", "final"]:
        control = json.loads((raw / (name + ".json")).read_text(encoding="utf8"))
        assert len(control) == 40 and all(r["diff_status"] == "CONFORMANT" for r in control)
    ablation_by_mode = {m: {(a, c): [] for a in (False, True) for c in (False, True)} for m in MODES}
    by_scenario = {}
    e06_single_drop = {}
    for idx, (sid, ext) in enumerate(labels.items()):
        item = json.loads((raw / (sid + ".json")).read_text(encoding="utf8"))
        assert item["order"] == list(MODES[::1 if idx % 2 == 0 else -1])
        assert len(item["rows"]) == len({r["case_id"] for r in item["rows"]}) == 40
        rows = blind(item["rows"])
        for r in item["rows"]:
            assert r["scenario_id"] == sid and r["request_id"] not in requests
            requests.add(r["request_id"])
        entry = {"scenario_id": sid, "order": item["order"]}
        truth = set(ext.true_layers)
        scen_grid = {}
        for mode in MODES:
            result = item[mode]
            samples = result["samples"]
            rebuilt = collect(rows, lambda row: samples[row.case_id], mode == "adaptive")
            for field in ("clusters", "samples", "sources", "fallback"):
                assert rebuilt[field] == result[field], (sid, field)
            for sample in samples.values():
                assert sample["request_id"] not in requests
                requests.add(sample["request_id"])
            pred = predict(rows, item["snapshot"], result)
            assert pred["layers"] == result["prediction"]["layers"], (sid, mode)
            # Scoring is downstream of sampling and diagnosis.
            entry[mode] = dict(probes=len(samples), seconds=result["elapsed_sec"],
                               fallback_groups=len(result["fallback"]), clusters=result["clusters"],
                               exact=set(pred["layers"]) == truth, top1_hit=pred["top1"] in truth, **pred)
            snap_obj = ConfigSnapshot(**item["snapshot"])
            attached = attach(rows, result)
            for use_auth in (False, True):
                for use_cnt in (False, True):
                    sub = attached if use_cnt else [replace(r, counter_hits=[]) for r in rows]
                    if not use_auth:
                        sub = [r for r in sub if r.case_id in base_ids]
                    d_ab = diagnose_scenario("", sub, snapshot=snap_obj)
                    p_set = sorted(d_ab.predicted_layers) if not d_ab.abstained else []
                    if not p_set and d_ab.top1 and not d_ab.abstained:
                        p_set = [d_ab.top1]
                    ablation_by_mode[mode][(use_auth, use_cnt)].append((sid, p_set, d_ab.top1 in truth, set(p_set) == truth))
                    code = f"{int(use_auth)}{int(use_cnt)}"
                    if mode == "exhaustive":
                        scen_grid[code] = p_set
                    else:
                        assert scen_grid[code] == p_set, (sid, code, scen_grid[code], p_set)
            if sid == "E06" and mode == "exhaustive":
                stripped = [
                    replace(r, counter_hits=[h for h in r.counter_hits if not ("8083" in str(h.get("raw", "")) and "ip6 saddr" in str(h.get("raw", "")))])
                    for r in attached
                ]
                d_drop = diagnose_scenario("", stripped, snapshot=snap_obj)
                e06_single_drop = {
                    "rule": "origin.input[13]",
                    "case_id": "public_client:direct_ip:ipv6:admin",
                    "with_counter": sorted(pred["layers"]),
                    "without_counter": sorted(d_drop.predicted_layers),
                }
        by_scenario[sid] = scen_grid
        data.append(entry)
    summary = {}
    for mode in MODES:
        run = [s[mode] for s in data]
        total = sum(r["seconds"] for r in run)
        top, exact = (sum(r[k] for r in run) for k in ("top1_hit", "exact"))
        peak = max(data, key=lambda d: d[mode]["seconds"])
        summary[mode] = dict(probes=sum(r["probes"] for r in run), seconds=total,
                             avg_sec=total / len(run), top1=top, exact=exact,
                             top1_accuracy=top/len(run), exact_match=exact/len(run),
                             e14_sec=next(s[mode]["seconds"] for s in data if s["scenario_id"] == "E14"),
                             peak_id=peak["scenario_id"], peak_sec=peak[mode]["seconds"],
                             fallback_groups=sum(r["fallback_groups"] for r in run))
    matrix = []
    for use_auth, use_cnt in [(False, False), (True, False), (False, True), (True, True)]:
        ex_rows = ablation_by_mode["exhaustive"][(use_auth, use_cnt)]
        ad_rows = ablation_by_mode["adaptive"][(use_auth, use_cnt)]
        assert [(s, p, e) for s, p, _, e in ex_rows] == [(s, p, e) for s, p, _, e in ad_rows]
        matrix.append({
            "auth_controls": use_auth,
            "serial_counters": use_cnt,
            "top1": sum(1 for _, _, t_ok, _ in ex_rows if t_ok),
            "exact": sum(1 for _, _, _, e_ok in ex_rows if e_ok),
            "incomplete": [s for s, _, _, e_ok in ex_rows if not e_ok],
        })
    change = {k: round(100*(1-summary["adaptive"][k]/summary["exhaustive"][k]), 2)
              for k in ("probes", "seconds", "e14_sec")}
    return dict(run=raw.name, scenarios=data, count=len(data), reduction_pct=change,
                evidence_ablation={"matrix": matrix, "by_scenario": by_scenario, "e06_single_counter_drop": e06_single_drop},
                **summary)


def run(raw=RAW, output=OUT):
    import run_diag_ext as runner
    from pathguard.planner import with_auth_controls, active_cases, build_test_plan
    from pathguard.intent import load_intent
    from mutations import ScenarioSpec, build_scenarios
    from run_iso import run_single_scenario
    if output.exists():
        raise FileExistsError(output)
    raw.mkdir()
    cases = with_auth_controls(active_cases(build_test_plan(load_intent(ROOT / "config/intent.yaml"))))
    cases_by_id = {c.case_id: c for c in cases}
    def control(name):
        rows, _ = run_single_scenario(raw.name, 1, build_scenarios()["C01"], cases, None)
        write(raw / (name + ".json"), rows)
        assert all(r["diff_status"] == "CONFORMANT" for r in rows)
    control("reference")
    for idx, (sid, ext) in enumerate(build_ext_scenarios().items()):
        runner.apply_ext(ext)
        spec = ScenarioSpec(sid, "EXT", False, "", ext.origin_nft, ext.edge_nft,
                            ext.nginx_conf, ext.service_binds)
        rows, meta = run_single_scenario(raw.name, 1, spec, cases, None, skip_apply=True)
        for r in rows:
            r["counter_hits"] = []
        snapshot = dict(nft_ruleset=meta["origin_nft"] + "\n" + meta["edge_nft"],
                        nginx_conf=meta["nginx_conf"], service_binds=meta["service_binds"],
                        include_nat_forward=True)
        item = dict(rows=rows, snapshot=snapshot, order=list(MODES[::1 if idx % 2 == 0 else -1]),
                    at_utc=datetime.now(timezone.utc).isoformat())
        for mode in item["order"]:
            observations = blind(rows)
            evidence = collect(observations, lambda r: runner._measure(cases_by_id, r), mode == "adaptive")
            evidence["prediction"] = predict(observations, snapshot, evidence)
            item[mode] = evidence
            print(sid, mode, len(evidence["samples"]), round(evidence["elapsed_sec"], 3), flush=True)
        write(raw / (sid + ".json"), item)
    control("final")
    result = summarize(raw)
    write(output, result)
    print(result["reduction_pct"])


if __name__ == "__main__":
    assert summarize() == json.loads(OUT.read_text(encoding="utf8"))
    print("Verified serial sampling, counters and predictions")
