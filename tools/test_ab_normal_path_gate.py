#!/usr/bin/env python3
"""Negative and positive unit tests for tools/ab_normal_path_gate.py.

Runnable with `python3 -O -m unittest tools/test_ab_normal_path_gate.py -v`.
Uses only synthetic record sets; no real benchmark binaries are executed.
"""

import copy
import json
import pathlib
import unittest

import tools.ab_normal_path_gate as gate

CONFIG_PATH = pathlib.Path(__file__).resolve().parent / "ab_normal_path_gate_config.json"
with CONFIG_PATH.open("r", encoding="utf-8") as _handle:
    CONFIG = json.load(_handle)

OLD_SHA = "a" * 64
NEW_SHA = "b" * 64
BASE_SHA = "1" * 40
HEAD_SHA = "2" * 40
EXPECTED = {
    "base_sha": BASE_SHA,
    "head_sha": HEAD_SHA,
    "old_sha256": OLD_SHA,
    "new_sha256": NEW_SHA,
}
BASE_RUNNER = {
    "hostname": "runner-a",
    "system": "Linux",
    "release": "6.1.0-test",
    "machine": "x86_64",
    "cpu_model": "Synthetic Test CPU",
    "cpu_count": 8,
    "affinity": [0, 1, 2, 3],
    "loadavg_before": [0.10, 0.20, 0.30],
    "timestamp_unix_ns": 1700000000000000000,
}


def build_records(values=None, config=None, expected=None, runner=None):
    config = CONFIG if config is None else config
    expected = EXPECTED if expected is None else expected
    runner = BASE_RUNNER if runner is None else runner
    values = values or {}
    records = []
    for case in config["cases"]:
        name = case["name"]
        value_fn = values.get(name, lambda trial: (1000, 1000))
        for phase, count in (
            ("warmup", config["warmup_per_binary"]),
            ("measured", config["min_paired_trials"]),
        ):
            for trial in range(count):
                order = ["old", "new"] if trial % 2 == 0 else ["new", "old"]
                old_value, new_value = value_fn(trial)
                for order_index, binary in enumerate(order):
                    metric_value = old_value if binary == "old" else new_value
                    raw = {"bench": name, "ok": True, case["metric"]: metric_value}
                    records.append(
                        {
                            "ab_schema_version": 1,
                            "case": name,
                            "metric": case["metric"],
                            "binary": binary,
                            "git_sha": expected["base_sha"] if binary == "old" else expected["head_sha"],
                            "trial": trial,
                            "phase": phase,
                            "order_index": order_index,
                            "argv": [f"/bin/{binary}_bench", *case["args"]],
                            "metric_value": metric_value,
                            "ok": True,
                            "binary_sha256": expected["old_sha256"] if binary == "old" else expected["new_sha256"],
                            "binary_bytes": 123456,
                            "runner": copy.deepcopy(runner),
                            "raw_stdout_json": raw,
                            "raw_stdout": json.dumps(raw),
                            "error": None,
                        }
                    )
    return records


def find_record(records, case_name, phase, trial, binary):
    for record in records:
        if (
            record["case"] == case_name
            and record["phase"] == phase
            and record["trial"] == trial
            and record["binary"] == binary
        ):
            return record
    raise LookupError(f"record not found: {case_name} {phase} {trial} {binary}")


def set_metric(record, value):
    record["metric_value"] = value
    record["raw_stdout_json"][record["metric"]] = value


def analyze(records, config=None, expected=None):
    return gate.analyze_records(
        records,
        CONFIG if config is None else config,
        EXPECTED if expected is None else expected,
    )


def reason_text(report):
    return " | ".join(report.get("reasons", []))


class PredefinedConfigTests(unittest.TestCase):
    def test_predefined_config_values(self):
        self.assertEqual(CONFIG["schema_version"], 1)
        self.assertEqual(CONFIG["warmup_per_binary"], 2)
        self.assertEqual(CONFIG["min_paired_trials"], 25)
        self.assertEqual(CONFIG["max_ci_halfwidth_log"], 0.20)
        self.assertEqual(CONFIG["confidence_level"], 0.95)
        self.assertEqual(CONFIG["bootstrap_resamples"], 20000)
        self.assertIsInstance(CONFIG["bootstrap_seed"], int)
        expected_cases = {
            "density_10k": (
                ["density", "10000", "--check", "--json"],
                "create_wall_ms",
                1.25,
                1.10,
            ),
            "full_sweep_10k": (
                ["full-sweep", "10000", "restore", "1000", "--check", "--json"],
                "sweep_wall_ms",
                1.20,
                1.05,
            ),
            "network_1k_10k": (
                ["network", "1000", "10000", "--check", "--json"],
                "wall_us",
                1.25,
                1.10,
            ),
        }
        self.assertEqual({case["name"] for case in CONFIG["cases"]}, set(expected_cases))
        for case in CONFIG["cases"]:
            args, metric, threshold, min_effect = expected_cases[case["name"]]
            self.assertEqual(case["args"], args)
            self.assertEqual(case["metric"], metric)
            self.assertEqual(case["regression_threshold_ratio"], threshold)
            self.assertEqual(case["min_effect_ratio"], min_effect)


class PositiveControlTests(unittest.TestCase):
    def test_valid_25_trial_pass(self):
        report = analyze(build_records())
        self.assertEqual(report["verdict"], "PASS")
        self.assertTrue(report["gate_pass"])
        self.assertEqual(report["reasons"], [])
        for case in report["cases"].values():
            self.assertEqual(case["verdict"], "PASS")
            self.assertEqual(case["n_pairs"], 25)
            self.assertEqual(len(case["warmup_values"]["old"]), 2)
            self.assertEqual(len(case["warmup_values"]["new"]), 2)
            self.assertEqual(case["median_ratio"], 1.0)
            self.assertEqual(case["median_ci_halfwidth_log"], 0.0)
            self.assertEqual(case["mean_ci_halfwidth_log"], 0.0)

    def test_analysis_is_deterministic_and_does_not_mutate_inputs(self):
        records = build_records({"density_10k": lambda trial: (1000, 1000 + (trial % 3))})
        snapshot = copy.deepcopy(records)
        config_snapshot = copy.deepcopy(CONFIG)
        first = analyze(records)
        second = analyze(records)
        self.assertEqual(first, second)
        self.assertEqual(records, snapshot)
        self.assertEqual(CONFIG, config_snapshot)


class StructuralRejectionTests(unittest.TestCase):
    def test_missing_trial_rejected(self):
        records = build_records()
        records.remove(find_record(records, "density_10k", "measured", 5, "old"))
        report = analyze(records)
        self.assertEqual(report["verdict"], "FAIL")
        self.assertIn("structural_failure", reason_text(report))

    def test_missing_pair_rejected(self):
        records = build_records()
        records.remove(find_record(records, "network_1k_10k", "measured", 12, "new"))
        report = analyze(records)
        self.assertEqual(report["verdict"], "FAIL")
        self.assertIn("structural_failure", reason_text(report))

    def test_duplicate_record_rejected(self):
        records = build_records()
        records.append(copy.deepcopy(records[0]))
        report = analyze(records)
        self.assertEqual(report["verdict"], "FAIL")
        self.assertIn("duplicate", reason_text(report))

    def test_warmup_missing_rejected(self):
        for label, mutate in (
            ("one old warmup", lambda recs: recs.remove(find_record(recs, "density_10k", "warmup", 0, "old"))),
            ("all warmups", lambda recs: recs.__setitem__(slice(None), [r for r in recs if r["phase"] != "warmup"])),
        ):
            with self.subTest(label=label):
                records = build_records()
                mutate(records)
                report = analyze(records)
                self.assertEqual(report["verdict"], "FAIL")
                self.assertIn("warmup", reason_text(report))

    def test_bad_samples_rejected(self):
        def metric_zero(record):
            set_metric(record, 0)

        def metric_negative(record):
            set_metric(record, -5)

        def metric_bool(record):
            set_metric(record, True)

        def metric_non_int(record):
            set_metric(record, 1000.5)

        def metric_missing(record):
            del record["metric_value"]
            del record["raw_stdout_json"][record["metric"]]

        def ok_false(record):
            record["ok"] = False
            record["raw_stdout_json"]["ok"] = False

        cases = (
            ("ok false", ok_false),
            ("metric zero", metric_zero),
            ("metric negative", metric_negative),
            ("metric bool", metric_bool),
            ("metric non-int", metric_non_int),
            ("metric missing", metric_missing),
        )
        for label, mutate in cases:
            with self.subTest(label=label):
                records = build_records()
                mutate(find_record(records, "density_10k", "measured", 3, "old"))
                report = analyze(records)
                self.assertEqual(report["verdict"], "FAIL")
                self.assertIn("structural_failure", reason_text(report))

    def test_condition_mismatches_rejected(self):
        def wrong_git_sha(records):
            find_record(records, "density_10k", "measured", 0, "old")["git_sha"] = "f" * 40

        def wrong_args(records):
            find_record(records, "full_sweep_10k", "measured", 1, "new")["argv"].append("--extra")

        def wrong_metric(records):
            find_record(records, "network_1k_10k", "measured", 2, "old")["metric"] = "other_metric"

        def wrong_runner_cpu(records):
            find_record(records, "density_10k", "measured", 4, "new")["runner"]["cpu_model"] = "Other CPU"

        def wrong_order_index(records):
            find_record(records, "density_10k", "measured", 0, "old")["order_index"] = 1

        def wrong_order_parity(records):
            record = find_record(records, "density_10k", "measured", 1, "old")
            record["order_index"] = 0

        def wrong_binary_sha(records):
            find_record(records, "density_10k", "measured", 0, "new")["binary_sha256"] = "c" * 64

        cases = (
            ("wrong git_sha", wrong_git_sha),
            ("wrong args", wrong_args),
            ("wrong metric", wrong_metric),
            ("runner cpu mismatch", wrong_runner_cpu),
            ("wrong order_index", wrong_order_index),
            ("wrong order parity", wrong_order_parity),
            ("wrong binary sha", wrong_binary_sha),
        )
        for label, mutate in cases:
            with self.subTest(label=label):
                records = build_records()
                mutate(records)
                report = analyze(records)
                self.assertEqual(report["verdict"], "FAIL")
                self.assertIn("structural_failure", reason_text(report))

    def test_old_equals_new_binary_sha_rejected(self):
        expected = dict(EXPECTED, new_sha256=OLD_SHA)
        records = build_records(expected=expected)
        report = analyze(records, expected=expected)
        self.assertEqual(report["verdict"], "FAIL")
        self.assertIn("old and new executable sha256 must differ", reason_text(report))


class StatisticalGateTests(unittest.TestCase):
    def test_significant_regression_rejected(self):
        records = build_records({"density_10k": lambda trial: (1000, 1300)})
        report = analyze(records)
        self.assertEqual(report["verdict"], "FAIL")
        self.assertIn("significant_regression", reason_text(report))
        case = report["cases"]["density_10k"]
        self.assertGreater(case["median_ci_ratio"][0], case["min_effect_ratio"])

    def test_threshold_exceeded_rejected(self):
        records = build_records({"density_10k": lambda trial: (1000, 1300)})
        report = analyze(records)
        self.assertEqual(report["verdict"], "FAIL")
        self.assertIn("threshold_exceeded", reason_text(report))
        case = report["cases"]["density_10k"]
        self.assertGreater(case["median_ratio"], case["regression_threshold_ratio"])

    def test_significant_small_regression_rejected_via_ci_lower_bound(self):
        records = build_records(
            {"full_sweep_10k": lambda trial: (1000, 1120 + (trial % 2))}
        )
        report = analyze(records)
        self.assertEqual(report["verdict"], "FAIL")
        reasons = reason_text(report)
        self.assertIn("significant_regression", reasons)
        self.assertNotIn("threshold_exceeded", reasons)
        case = report["cases"]["full_sweep_10k"]
        self.assertLess(case["median_ratio"], case["regression_threshold_ratio"])
        self.assertLess(case["mean_ratio"], case["regression_threshold_ratio"])
        self.assertGreater(case["median_ci_ratio"][0], case["min_effect_ratio"])
        self.assertGreater(case["mean_ci_ratio"][0], case["min_effect_ratio"])

    def test_uncertain_high_variance_result_rejected_via_halfwidth(self):
        records = build_records(
            {"density_10k": lambda trial: (1000, 200 if trial % 2 == 0 else 5000)}
        )
        report = analyze(records)
        self.assertEqual(report["verdict"], "FAIL")
        reasons = reason_text(report)
        self.assertIn("uncertain_ci", reasons)
        case = report["cases"]["density_10k"]
        self.assertGreater(
            max(case["median_ci_halfwidth_log"], case["mean_ci_halfwidth_log"]),
            case["max_ci_halfwidth_log"],
        )
        self.assertNotIn("threshold_exceeded", reasons)
        self.assertNotIn("significant_regression", reasons)

    def test_median_masking_40pct_large_slowdowns_does_not_pass(self):
        records = build_records(
            {"density_10k": lambda trial: (1000, 3000 if trial < 10 else 950)}
        )
        report = analyze(records)
        self.assertEqual(report["verdict"], "FAIL")
        case = report["cases"]["density_10k"]
        self.assertLess(case["median_ratio"], case["regression_threshold_ratio"])
        self.assertGreater(case["mean_ratio"], case["regression_threshold_ratio"])
        self.assertIn("threshold_exceeded", reason_text(report))


if __name__ == "__main__":
    unittest.main()
