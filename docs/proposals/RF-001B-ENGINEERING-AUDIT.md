# RF-001B engineering audit

**Experimental demonstration. Verdict: GO WITH NOTES.**

The AURAL baseline was clean on `main` tracking `origin/main` at `6494de93d06fa178297ce3928b40c14ae269b4fc`. That commit adds the three RF-001A proposals. The preflight re-read their foundation, inventory and compatibility boundaries, and the Draft 0.2 binding uses the existing Core verifier. Core Reader passed all 33 required public cases. The Core, provenance and graph fixture inventories matched their expected hashes. The earlier RF-001B checkpoint text was unavailable in this checkout and conversation. This audit follows the resumed assignment as supplied.

## Inputs and observed results

- Parent: the committed synthetic `tests/fixtures/conformance/valid-minimal.aural`. The sidecar pins the verified Core format/version, exact manifest digest, WAV path, digest and byte length. The canonical manifest digest and WAV digest are carried verbatim in the example.
- External evidence: `C:\CodexLab\DeltaBox\android\.build-guard\fixture_m21\FIXTURE_M4_BES`. Its manifest reports simulated, complete output. Its 16 seal-covered file names, sizes and SHA-256 digests matched independently. The sidecar pins seven selected files including the manifest, seal, both IQ recordings, PCM, audio index and BES baseline. Run against this exact fixture export because regenerated exports can have different bytes.
- The D: hardware archive was unavailable. The demonstration groups two synthetic inputs for verification. It asserts no shared acquisition. Timing is unknown and audio-to-IQ lineage is unverified, including any mapping suggested by the external index. The verifier compares exact bytes and Core binding metadata. It has no synchronization, replay, detector or seal interpretation step.
- The offline run verified the Core binding and all seven selected attachments. Negative tests distinguish a missing attachment, a wrong length and a same-length digest mismatch with Core still independently verified.

## Reproduction

From the AURAL repository root in PowerShell:

```powershell
$fixture = 'C:/CodexLab/DeltaBox/android/.build-guard/fixture_m21/FIXTURE_M4_BES'
python -B -m tools.verify_rf001b_sidecar examples/rf001b/demonstration.json --core-root . --attachment-root $fixture
python -B -m unittest discover -s tests -p test_rf001b_sidecar.py -v
```

Exit code 0 means all selected checks passed. Code 1 means an item was missing, unavailable, invalid or mismatched. Code 2 means the sidecar could not be read or its profile, fields, paths or limits failed validation. Reported claims remain the demonstration's labels regardless of byte verification results.

## Boundaries and review

The verifier streams exact bytes in chunks up to 1 MiB, with a 64 KiB sidecar cap, at most 16 attachments, a 64 MiB per-file cap including the parent package, and a 128 MiB aggregate attachment cap. It rejects duplicate JSON members and ambiguous or unsafe relative paths, and checks file types, links and Windows reparse points within each selected root. It compares file identity and metadata around reads. Use caller-selected roots and ancestors that are trusted and stable during the run. The portable path checks do not isolate the verifier from concurrent hostile filesystem changes. Association authenticity requires a separately trusted copy of the sidecar. The fixture and synthetic parent demonstrate byte integrity and failure handling only.

The four additions are this audit, the example sidecar, the standalone verifier and its adversarial tests. There are no dependencies or changes to Core, shipped fixtures, DeltaBox or Aural Umbra. A future replay using genuinely related hardware evidence would require independent review of timing and range provenance.

## Regression results

The final Python suite ran 289 tests with seven skips and no failures. The new suite had eight passes and one skip. This account could create a Windows junction and the verifier rejected it. The symlink test was skipped because symlink creation was unavailable. The Node.js Core smoke check and the three fixture manifest validators passed. The CLI missing-attachment exercise exited with code 1, preserved Core verification and reported seven missing attachments. The index is empty and the four additions are untracked.
