# PQMagic 1.0.0 — test report

Status: release preparation, not a certification or a completed security audit.
The versioned Linux shared library was built successfully during preparation;
the output contains the `.so`, `.so.1`, and `.so.1.0.0` link chain. This build
check does not constitute a KAT or side-channel test.
Record the tested source commit, compiler/options, OS/CPU and hash configuration
with each attached result. Re-run relevant checks after code changes.

| Dimension | Evidence and current status | Release follow-up |
| --- | --- | --- |
| KAT | Saved vectors and source provenance exist in `test_vectors/README.md`; full 1.0.0 run pending. | Build SM3 and SHAKE configurations; archive `pqmagic_test --kind kat` output and exit status. Distinguish external vectors from project-generated regression vectors. |
| Side channel | Division replacements are recorded in fc4e590; this is source-level hardening, not proof of constant time. | Archive compiler/architecture-specific assembly inspection and timing tests, including sample count and statistical results. Untested algorithms/platforms remain explicitly untested. |
| Performance | Unified benchmark tool exists; 1.0.0 measurements pending. | Archive `pqmagic_bench --duration 3` output, CPU/OS/compiler, hash selection and counter source. Compare only matching environments. |
| Security scan | Full 1.0.0 static/dependency scan and sanitizer run pending. Existing compiler warnings require triage. | Archive tool versions, commands, findings and dispositions; failures and exclusions must remain visible. |

The community release notes link to this version directory. Store raw logs with
the release assets and record their filenames and SHA-256 hashes here before
publication. A missing result must not be represented as PASS.
