#!/usr/bin/env python3
"""Check declared dependency and feature boundaries without resolving packages."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
FACADE = "ip-lattice"
MODEL = FACADE + "-model"
CODEC = FACADE + "-ipv4"
IPV6 = FACADE + "-ipv6"
POLICY = {
    MODEL: {("mem-materia-platform", None, False), ("mem-materia-backend-native", None, False)},
    CODEC: {(MODEL, None, False)},
    IPV6: {(MODEL, None, False)},
    FACADE: {(MODEL, None, False), (CODEC, None, False), (IPV6, None, False)},
}
FEATURES = {FACADE: {os: set() for os in ("linux", "windows", "macos")}}
BENCH_DEPS = {FACADE: {"etherparse": "=0.19.0"}}
DEP_FEATURES = {(MODEL, "mem-materia-backend-native"): {"runtime-dispatch"}}
NO_DEFAULTS = {(MODEL, "mem-materia-platform"), (MODEL, "mem-materia-backend-native")}


def violations(metadata):
    members = set(metadata["workspace_members"])
    packages = [p for p in metadata["packages"] if p["id"] in members]
    by_name = {p["name"]: p for p in packages}
    errors = []
    if len(by_name) != len(packages) or len(packages) != len(members):
        errors.append("workspace package identities are missing or ambiguous")
    for name in sorted(POLICY.keys() - by_name.keys()):
        errors.append(f"{name}: expected workspace member missing")
    for name in sorted(by_name.keys() - POLICY.keys()):
        errors.append(f"{name}: new workspace member needs boundary review")
    for name, package in sorted(by_name.items()):
        if name not in POLICY:
            continue
        seen = set()
        for dep in package["dependencies"]:
            other = dep["name"]
            key = (other, dep["target"], dep["optional"])
            if dep["kind"] == "dev" and other in BENCH_DEPS.get(name, {}):
                if (dep["target"] is not None or dep["optional"]
                        or dep.get("path") is not None
                        or dep.get("source") != "registry+https://github.com/rust-lang/crates.io-index"
                        or dep.get("req") != BENCH_DEPS[name][other]
                        or dep["features"] or not dep["uses_default_features"]):
                    errors.append(f"{name}: invalid benchmark dependency {other}")
                continue
            if dep["kind"] not in (None, "normal") or key not in POLICY[name]:
                errors.append(f"{name}: forbidden dependency {key!r} ({dep['kind']})")
                continue
            if key in seen:
                errors.append(f"{name}: duplicate dependency {key!r}")
            seen.add(key)
            if other in POLICY:
                if other not in by_name:
                    errors.append(f"{name}: missing workspace target {other}")
                else:
                    expected = Path(by_name[other]["manifest_path"]).parent
                    actual = dep.get("path")
                    if actual is None or Path(actual).resolve() != expected.resolve():
                        errors.append(f"{name}: {other} must refer to its workspace member")
            if other in ("mem-materia-platform", "mem-materia-backend-native") and (
                    dep.get("path") is not None
                    or dep.get("source") != "registry+https://github.com/rust-lang/crates.io-index"
                    or dep.get("req") != "^0.5.0"):
                errors.append(f"{name}: invalid Materia registry identity")
            expected = DEP_FEATURES.get((name, other), set())
            if set(dep["features"]) != expected:
                errors.append(f"{name}: unexpected feature requests on {other}")
            if dep["uses_default_features"] != ((name, other) not in NO_DEFAULTS):
                errors.append(f"{name}: unexpected default feature policy on {other}")
        for key in sorted(POLICY[name] - seen, key=repr):
            errors.append(f"{name}: required dependency declaration missing: {key!r}")
        actual = {key: set(value) for key, value in package["features"].items()}
        if not actual.get("default"):
            actual.pop("default", None)
        expected = FEATURES.get(name, {})
        for feature in sorted(actual.keys() | expected.keys()):
            if actual.get(feature) != expected.get(feature):
                errors.append(f"{name}: feature {feature!r} differs from policy")
    return errors


def fixture():
    packages = [
        {
            "id": name, "name": name,
            "manifest_path": str(ROOT / "crates" / name / "Cargo.toml"),
            "dependencies": [
                {"name": dep, "kind": None, "optional": opt, "target": cfg,
                 "features": sorted(DEP_FEATURES.get((name, dep), set())),
                 "uses_default_features": (name, dep) not in NO_DEFAULTS,
                 "path": str(ROOT / "crates" / dep) if dep in POLICY else None,
                 "source": "registry+https://github.com/rust-lang/crates.io-index" if dep in ("mem-materia-platform", "mem-materia-backend-native") else None,
                 "req": "^0.5.0" if dep in ("mem-materia-platform", "mem-materia-backend-native") else None}
                for dep, cfg, opt in sorted(edges, key=repr)
            ],
            "features": {key: sorted(value)
                         for key, value in FEATURES.get(name, {}).items()},
        }
        for name, edges in POLICY.items()
    ]
    return {"workspace_members": list(POLICY), "packages": packages}


class BoundaryTests(unittest.TestCase):
    def setUp(self):
        self.data = fixture()

    def package(self, name):
        return next(p for p in self.data["packages"] if p["name"] == name)

    def dependency(self, name, other):
        return next(d for d in self.package(name)["dependencies"] if d["name"] == other)

    def test_allowed(self):
        self.package(FACADE)["features"]["default"] = []
        self.assertEqual(violations(self.data), [])

    def test_model_external_dependency(self):
        self.package(MODEL)["dependencies"].append({
            "name": "async-lattice", "kind": None, "optional": True, "target": None,
        })
        self.assertTrue(any("forbidden" in e for e in violations(self.data)))

    def test_codec_reverse_edge(self):
        self.package(CODEC)["dependencies"].append({
            "name": FACADE, "kind": None, "optional": False, "target": None,
        })
        self.assertTrue(any("forbidden" in e for e in violations(self.data)))

    def test_build_and_dev_require_review(self):
        for kind in ("build", "dev"):
            with self.subTest(kind=kind):
                data = fixture()
                next(p for p in data["packages"] if p["name"] == MODEL)["dependencies"].append({
                    "name": "libc", "kind": kind, "optional": False, "target": None,
                })
                self.assertTrue(any("forbidden" in e for e in violations(data)))

    def test_benchmark_dependency_is_dev_only(self):
        dep = {
            "name": "etherparse", "kind": "dev", "optional": False,
            "target": None, "path": None, "req": "=0.19.0",
            "source": "registry+https://github.com/rust-lang/crates.io-index",
            "features": [], "uses_default_features": True,
        }
        self.package(FACADE)["dependencies"].append(dep)
        self.assertEqual(violations(self.data), [])
        dep["req"] = "*"
        self.assertTrue(any("invalid benchmark" in e for e in violations(self.data)))
        dep["req"] = "=0.19.0"
        dep["kind"] = None
        self.assertTrue(any("forbidden" in e for e in violations(self.data)))

    def test_external_shadow(self):
        self.dependency(FACADE, MODEL)["path"] = None
        self.assertTrue(any("workspace member" in e for e in violations(self.data)))

    def test_missing_edge(self):
        self.package(CODEC)["dependencies"].clear()
        self.assertTrue(any("declaration missing" in e for e in violations(self.data)))

    def test_default_features(self):
        self.package(FACADE)["features"]["default"] = ["linux"]
        self.assertTrue(any("feature 'default'" in e for e in violations(self.data)))

    def test_new_feature(self):
        self.package(FACADE)["features"]["native"] = ["linux"]
        self.assertTrue(any("feature 'native'" in e for e in violations(self.data)))

    def test_dependency_features(self):
        self.dependency(FACADE, MODEL)["features"] = ["extra"]
        self.assertTrue(any("feature requests" in e for e in violations(self.data)))

    def test_unknown_member(self):
        self.data["packages"].append({"id": "extra", "name": "extra"})
        self.data["workspace_members"].append("extra")
        self.assertTrue(any("boundary review" in e for e in violations(self.data)))

    def test_codec_sibling_dependency(self):
        self.package(CODEC)["dependencies"].append({
            "name": IPV6, "kind": None, "optional": False, "target": None,
        })
        self.assertTrue(any("forbidden" in e for e in violations(self.data)))

    def test_platform_selectors_empty(self):
        self.package(FACADE)["features"]["linux"] = ["windows"]
        self.assertTrue(any("feature 'linux'" in e for e in violations(self.data)))

    def test_target_specific_codec(self):
        self.dependency(IPV6, MODEL)["target"] = 'cfg(target_os = "linux")'
        self.assertTrue(any("forbidden" in e for e in violations(self.data)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(BoundaryTests)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        cwd=ROOT, text=True,
    ))
    errors = violations(metadata)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"Architecture boundaries verified for {len(POLICY)} workspace crates.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
