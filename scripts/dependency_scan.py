#!/usr/bin/env python3
"""Scan the resolved sbt dependency graph for known vulnerabilities with OSV-Scanner.

Needs Python 3.11+, sbt, mvn and osv-scanner on the PATH. See .github/DEPENDENCY_SCANNING.md.

    python3 scripts/dependency_scan.py                    # scan, exit 1 on a blocking finding
    python3 scripts/dependency_scan.py --update-baseline  # record current findings as known
"""

import argparse
import collections
import datetime
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / ".github/dependency-scan.toml"
BASELINE = ROOT / ".github/dependency-scan-baseline.json"
SEVERITIES = ["LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"]
# Silicon and aarch64 only swap in John Snow Labs native bundles, so CPU and GPU cover
# every third-party artifact. Each lane reads its own property and ignores the other.
VARIANTS = {"cpu": [], "gpu": ["-Dis_gpu=true", "-Dspark.build.variant=gpu"]}
MVN_COLLECT = "org.apache.maven.plugins:maven-dependency-plugin:3.8.1:collect"
POM_NS = "{http://maven.apache.org/POM/4.0.0}"


def run(cmd, ok=(0,), **kwargs):
    result = subprocess.run(cmd, stdout=subprocess.PIPE, text=True, **kwargs)
    if result.returncode not in ok:
        sys.exit(f"{result.stdout}\n{cmd[0]} failed with exit code {result.returncode}")
    return result.stdout


def parse_dot(text):
    """Return ({group:artifact: selected version}, {parent: [children]}) from an sbt dot file."""
    selected, edges = {}, collections.defaultdict(list)
    for line in text.splitlines():
        if edge := re.match(r'\s*"([^"]+)" -> "([^"]+)"', line):
            parent, child = (node.rsplit(":", 1)[0] for node in edge.groups())
            edges[parent].append(child)
        elif (node := re.match(r'\s*"([^"]+)"\[', line)) and 'style="dashed"' not in line:
            name, version = node[1].rsplit(":", 1)
            selected[name] = version
    return selected, edges


def shortest_path(edges, root, target):
    queue, seen = collections.deque([[root]]), {root}
    while queue:
        path = queue.popleft()
        if path[-1] == target:
            return path[1:]
        for child in edges.get(path[-1], []):
            if child not in seen:
                seen.add(child)
                queue.append(path + [child])
    return [target]


def consumer_graph(pom, workdir):
    """What Maven resolves for a project that depends on the published POM."""
    tree = ET.parse(pom)
    deps = tree.getroot().find(POM_NS + "dependencies")
    declared = {}
    for dep in list(deps):
        scope = dep.findtext(POM_NS + "scope") or "compile"
        declared[f"{dep.findtext(POM_NS + 'groupId')}:{dep.findtext(POM_NS + 'artifactId')}"] = scope
        if scope in ("provided", "test"):
            deps.remove(dep)
    ET.register_namespace("", POM_NS[1:-1])
    tree.write(workdir / "pom.xml")
    listing = workdir / "consumer.txt"
    # Maven waits 30 minutes on a dead connection by default
    run(["mvn", "-q", "-B", "-Daether.connector.requestTimeout=60000", "-f", str(workdir / "pom.xml"), MVN_COLLECT,
         f"-DoutputFile={listing}"])
    resolved = {}
    for line in listing.read_text().splitlines():
        parts = line.split(" -- ")[0].strip().split(":")
        if len(parts) >= 5 and parts[-1] in ("compile", "runtime"):
            resolved[f"{parts[0]}:{parts[1]}"] = parts[-2]
    return declared, resolved


def resolve():
    """Resolve every variant. Returns (artifact, version, {(name, version): dependency})."""
    found = {}

    def add(name, version, variant, scope, path):
        dep = found.setdefault(
            (name, version),
            {"scope": scope, "variants": [], "path": path, "pom_scope": None, "in_consumer_graph": False, "in_assembly": False})
        if variant not in dep["variants"]:
            dep["variants"].append(variant)
        return dep

    for variant, flags in VARIANTS.items():
        log = run(
            ["sbt", "--batch", "-Dsbt.color=false", *flags, "Runtime/dependencyDot", "Provided/dependencyDot",
             "makePom", "export Runtime/externalDependencyClasspath"], cwd=ROOT)
        runtime_dot, provided_dot = re.findall(r"Wrote dependency graph to '(.+)'", log)
        pom = re.search(r"Wrote (.+\.pom)", log)[1]
        classpath = next(line for line in reversed(log.splitlines()) if ".jar" in line).split(os.pathsep)
        project = ET.parse(pom).getroot()
        pom_artifact, version = project.findtext(POM_NS + "artifactId"), project.findtext(POM_NS + "version")
        if variant == "cpu":
            artifact = pom_artifact

        shipped, edges = parse_dot(Path(runtime_dot).read_text())
        root = f"com.johnsnowlabs.nlp:{pom_artifact}"
        shipped.pop(root)
        with tempfile.TemporaryDirectory() as tmp:
            declared, consumer = consumer_graph(pom, Path(tmp))
        if not shipped or not consumer:
            sys.exit(f"Empty dependency graph for {variant}, refusing to report a clean scan")
        # sbt-assembly packs this classpath, minus the Scala library (includeScala = false)
        packed = {tuple(Path(jar).parts[-3:-1]) for jar in classpath} - {("scala-library", shipped.get("org.scala-lang:scala-library"))}

        for name, ver in [*shipped.items(), *consumer.items()]:
            dep = add(name, ver, variant, "spark-nlp", shortest_path(edges, root, name))
            dep["pom_scope"] = declared.get(name)
            dep["in_consumer_graph"] |= consumer.get(name) == ver
            dep["in_assembly"] |= shipped.get(name) == ver and (name.split(":")[1], ver) in packed
        host, host_edges = parse_dot(Path(provided_dot).read_text())
        host.pop(root, None)
        for name, ver in host.items():
            if (name, ver) not in found:
                add(name, ver, variant, "host", shortest_path(host_edges, root, name))["pom_scope"] = declared.get(name)
            elif found[name, ver]["scope"] == "host" and variant not in found[name, ver]["variants"]:
                found[name, ver]["variants"].append(variant)
    return artifact, version, found


def severity_of(group, vulnerabilities):
    """GitHub's own label when there is one, else the CVSS score, else UNKNOWN (which blocks)."""
    labels = [(v.get("database_specific") or {}).get("severity", "") for v in vulnerabilities]
    labels = ["MEDIUM" if label == "MODERATE" else label for label in labels if label]
    labels = [label for label in labels if label in SEVERITIES]
    if labels:
        return max(labels, key=SEVERITIES.index)
    score = float(group.get("max_severity") or 0)
    return next((name for floor, name in [(9, "CRITICAL"), (7, "HIGH"), (4, "MEDIUM"), (0.1, "LOW")] if score >= floor), "UNKNOWN")


def osv_scan(found):
    components = [
        {"type": "library", "name": name, "version": version, "purl": f"pkg:maven/{name.replace(':', '/')}@{version}"}
        for name, version in found]
    with tempfile.TemporaryDirectory() as tmp:
        sbom = Path(tmp) / "bom.cdx.json"
        sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": components}))
        # 0 = clean, 1 = vulnerabilities found, anything else is an error
        report = json.loads(run(
            ["osv-scanner", "scan", "source", "-L", str(sbom), "--config", os.devnull, "--all-packages", "-f", "json"], ok=(0, 1)))
    packages = [package for result in report["results"] for package in result["packages"]]
    scanned = {(p["package"]["name"], p["package"]["version"]) for p in packages}
    if missing := set(found) - scanned:
        sys.exit(f"osv-scanner skipped {len(missing)} packages, for example {sorted(missing)[0]}")

    findings = []
    for package in packages:
        name, version = package["package"]["name"], package["package"]["version"]
        by_id = {v["id"]: v for v in package.get("vulnerabilities", [])}
        for group in package.get("groups", []):
            vulns = [by_id[i] for i in group["ids"] if i in by_id]
            ids = sorted({*group["ids"], *(group.get("aliases") or [])}, key=lambda i: (not i.startswith("GHSA"), i))
            fixed = {
                event["fixed"] for v in vulns for a in v.get("affected", []) if a.get("package", {}).get("name") == name
                for r in a.get("ranges", []) for event in r.get("events", []) if "fixed" in event}
            findings.append({
                "id": ids[0], "aliases": ids[1:], "package": name, "version": version,
                "severity": severity_of(group, vulns), "fixed_in": sorted(fixed),
                "summary": next((v["summary"] for v in vulns if v.get("summary")), ""), **found[name, version]})
    return findings


def load_policy(path=POLICY):
    policy = tomllib.loads(path.read_text())
    if bad := set(policy["fail_on"]) - set(SEVERITIES):
        sys.exit(f"{path.name}: unknown severity {sorted(bad)}")
    for item in policy.get("exception", []):
        if not all(item.get(key) for key in ("id", "package", "reason")) or type(item.get("expires")) is not datetime.date:
            sys.exit(f"{path.name}: every exception needs id, package, reason and an expires date: {item}")
    return policy


def key(finding):
    return finding["scope"], finding["id"], finding["package"]


def judge(finding, policy, baseline, today):
    """Return (disposition, reason). Only the 'blocking' disposition fails the scan."""
    ids = {finding["id"], *finding["aliases"]}
    entry = baseline.get(key(finding))
    # A baselined advisory that has since been rated higher counts as new
    known = entry is not None and SEVERITIES.index(finding["severity"]) <= SEVERITIES.index(entry["severity"])
    matches = [e for e in policy.get("exception", []) if e["id"] in ids and e["package"] == finding["package"]]
    for item in matches:
        if today <= item["expires"]:
            return "exception", f"{item['reason']} (until {item['expires']})"
    if finding["scope"] not in policy["fail_scopes"]:
        return "host-provided", f"{'known' if known else 'new'}; supplied by the Spark platform or the user, not shipped by Spark NLP"
    if finding["severity"] not in policy["fail_on"]:
        return "below-threshold", "known" if known else "new"
    if matches:
        return "blocking", f"exception expired on {max(e['expires'] for e in matches)}"
    if known:
        return "baseline", f"known since {entry['added']}"
    return "blocking", "new finding, not in the baseline"


def markdown(inventory):
    findings, counts = inventory["findings"], collections.Counter(f["disposition"] for f in inventory["findings"])
    lines = [
        f"## Dependency scan: {inventory['artifact']} {inventory['version']} ({inventory['date']})", "",
        f"{'FAILED' if counts['blocking'] else 'Passed'}. {len(inventory['dependencies'])} dependencies, {len(findings)} findings"
        + "".join(f", {count} {name}" for name, count in sorted(counts.items())) + ".", ""]
    for title, scope in [("Shipped by Spark NLP", "spark-nlp"), ("Host or platform dependencies (not shipped)", "host")]:
        rows = sorted((f for f in findings if f["scope"] == scope),
                      key=lambda f: (f["disposition"] != "blocking", -SEVERITIES.index(f["severity"]), f["package"]))
        lines += [f"### {title}: {len(rows)}", ""]
        if rows:
            lines += ["| Severity | Advisory | Dependency | Fixed in | Path | POM / consumer / assembly | Disposition |", "|---|---|---|---|---|---|---|"]
        for f in rows:
            presence = " / ".join([f["pom_scope"] or "no", *("yes" if f[k] else "no" for k in ("in_consumer_graph", "in_assembly"))])
            cells = [f["severity"], f"[{f['id']}](https://osv.dev/{f['id']})", f"{f['package']}:{f['version']}",
                     ", ".join(f["fixed_in"]) or "none", " > ".join(f["path"]), presence, f"{f['disposition']}: {f['reason']}"]
            lines.append("| " + " | ".join(cell.replace("|", "\\|") for cell in cells) + " |")
        lines.append("")
    if inventory["resolved_since_baseline"]:
        lines += ["In the baseline but no longer found (run --update-baseline to drop them): " + ", ".join(inventory["resolved_since_baseline"]), ""]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--update-baseline", action="store_true")
    parser.add_argument("--output", type=Path, default=ROOT / "target/dependency-scan")
    args = parser.parse_args()

    policy = load_policy()
    today = datetime.datetime.now(datetime.timezone.utc).date()
    known = json.loads(BASELINE.read_text()) if BASELINE.exists() else []
    baseline = {(b["scope"], b["id"], b["package"]): b for b in known}
    artifact, version, found = resolve()
    findings = osv_scan(found)

    if args.update_baseline:
        entries = {
            key(f): {"scope": f["scope"], "id": f["id"], "package": f["package"], "severity": f["severity"],
                     "added": baseline.get(key(f), {}).get("added", str(today))} for f in findings}
        rows = ",\n".join("  " + json.dumps(entries[k]) for k in sorted(entries))
        BASELINE.write_text(f"[\n{rows}\n]\n" if rows else "[]\n")
        baseline = entries

    for finding in findings:
        finding["disposition"], finding["reason"] = judge(finding, policy, baseline, today)
    current = {key(f) for f in findings}
    inventory = {
        "artifact": artifact, "version": version, "date": str(today),
        "commit": run(["git", "rev-parse", "HEAD"], cwd=ROOT).strip(),
        "scanner": run(["osv-scanner", "--version"]).splitlines()[0],
        "findings": findings,
        "resolved_since_baseline": sorted(f"{b[1]} ({b[2]})" for b in baseline if b not in current),
        "dependencies": [{"package": n, "version": v, **dep} for (n, v), dep in sorted(found.items())]}

    args.output.mkdir(parents=True, exist_ok=True)
    stem = args.output / f"{artifact}-{version}-{today}"
    Path(f"{stem}.json").write_text(json.dumps(inventory, indent=2) + "\n")
    report = markdown(inventory)
    Path(f"{stem}.md").write_text(report + "\n")
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a") as out:
            out.write(report + "\n")

    blocking = [f for f in findings if f["disposition"] == "blocking"]
    print(report.splitlines()[2])
    for f in blocking:
        print(f"BLOCKING {f['severity']} {f['id']} {f['package']}:{f['version']} via {' > '.join(f['path'])}: {f['reason']}")
    print(f"Report: {stem}.md")
    sys.exit(1 if blocking else 0)


if __name__ == "__main__":
    main()
