# Dependency vulnerability scanning

The `dependency scan` workflow resolves the real sbt dependency graph, direct and transitive, and checks every
package against [OSV.dev](https://osv.dev), which includes the GitHub Advisory Database.

It runs on pull requests and pushes that touch the build, every day for both lanes (`master` for Spark 3,
`migration/scala213` for Spark 4), and by hand from the Actions tab. The report is on the run's summary page and in
its `dependency-scan` artifact.

## What fails the scan

A finding blocks when all of these are true:

- We ship the dependency. `Provided` ones (Spark, Azure) are listed as host dependencies and never block.
- Its severity is CRITICAL, HIGH or not rated yet.
- It is not in the baseline and has no valid exception.

Thresholds and scopes are set in `dependency-scan.toml`. If a tool fails or a package is skipped, the scan fails.

## Run it locally

You need Python 3.11+, Java 17, sbt, Maven and [osv-scanner](https://google.github.io/osv-scanner/installation/).

```bash
python3 scripts/dependency_scan.py
```

Reports go to `target/dependency-scan/`.

## Fixing a finding

1. Look at the **Path** column to see which direct dependency brings it in, and **Fixed in** for the safe version.
2. Upgrade that direct dependency in `project/Dependencies.scala`. If no release has the fix, pin the transitive one
   there, as we do for `commons-lang3`. Make the same change on the other lane.
3. Run the scan again, then the tests.

If it can't be fixed now, add an exception to `dependency-scan.toml` with a reason and an expiry date, and get it
reviewed. It blocks again the day after it expires.

## Baseline

`dependency-scan-baseline.json` lists the findings we already knew about, one per line. Each lane has its own. After
an upgrade, refresh it and review the diff:

```bash
python3 scripts/dependency_scan.py --update-baseline
```

A new line with `"scope": "spark-nlp"` means accepting a vulnerability in something we ship, so prefer an exception.
An advisory that is later rated higher counts as new.

## Before a release

Releases are published by hand, so GitHub can't stop one. For each lane:

1. Run the workflow on the release branch and check that it passes on the commit you will publish.
2. Download the artifact. The dated JSON file is the inventory: every dependency with its selected version, path, scope
   in the POM, and whether it is in the consumer graph and the assembly, plus the disposition of each finding.
3. After publishing, attach it to the GitHub release, because artifacts are deleted after 90 days:

```bash
gh release upload <tag> spark-nlp_*.json
```

| Disposition | Meaning |
|---|---|
| `blocking` | Must be fixed or excepted before release |
| `exception` | Accepted until the date shown |
| `baseline` | Known and reviewed |
| `below-threshold` | Shipped, but under the blocking severity |
| `host-provided` | Comes from Spark or the user, not from Spark NLP |

The consumer graph is what Maven resolves from the generated POM. The assembly column comes from the classpath that
sbt-assembly packs.

## Why OSV-Scanner

Compared in December 2026 on both lanes:

| Option | Result |
|---|---|
| **OSV-Scanner** | Chosen. About 2 s per scan, no database download, no secrets, works on fork pull requests |
| Trivy, Grype | Same findings as OSV-Scanner (108 on Spark 3, 91 on Spark 4), but with a 1.9 GB and a 3.9 GB local database |
| Dependabot | Alerts are on, but GitHub can't read `build.sbt`, so no Scala dependency is covered. Its sbt support is for version updates only |
| sbt Dependency Submission + Dependency Review | Needs `contents: write`, which fork pull requests don't get. Dependabot alerts only cover the default branch, so Spark 4 is left out |
| OWASP Dependency-Check | Has to download the NVD (456,000 CVEs) and needs an API key to do that in reasonable time. The sbt plugin named in the ticket is archived |

## Limits

- Native code inside the TensorFlow, ONNX Runtime, OpenVINO and llama.cpp jars is not scanned, and neither are
  libraries repackaged inside another jar, such as Netty in `grpc-netty-shaded`.
- Only CPU and GPU are resolved. Silicon and aarch64 differ only in our own native bundles.
- Python packages and the docs site are not covered here. Dependabot alerts already cover those.
