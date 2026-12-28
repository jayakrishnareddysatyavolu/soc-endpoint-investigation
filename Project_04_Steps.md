# Project 4 | Incident response with ATT&CK mapping and detections

**Satyavolu Jaya Krishna Reddy · Weeks 6–7 · SOC-L2-07 · Simulated case**

The [incident response report](Project_04_Incident_Response.pdf) contains the decision, impact, ATT&CK mapping, response sequence, recovery tests and rule review. This folder is self-contained. All indicators are synthetic. No production system was changed.

## Deliverables

| File | Purpose | Observed lab result |
|---|---|---|
| [Sigma 01](01_word_powershell.yml) | Word directly starting PowerShell | W1 |
| [Sigma 02](02_sync_key_change.yml) | Creation or modification of the sync account authorization file | L4 |
| [YARA](sync_gateway.yar) | Small capture or HTTP export containing the lab request pattern | One matching capture, 12 string locations |
| SPL searches and CSV (`splunk/`) | Repeat triage on a lookup table | Four expected result sets compared offline |

**Download and extract [Project 04](Project_04.zip) first.** All folder paths and commands below refer to the extracted project.

## 1. Determine scope before mapping

Read the baseline (`case/baseline.txt`) and [timeline](timeline.csv). Identify the authorization violation first. Compare login B1 to L1, then trace L2 to the successful write L3, monitor alert L4 and changed inventory K2. The case directory contains the same six hashed exhibits as Project 3 for independent replay. The CSV timeline is a derived analysis.

| ATT&CK technique | Observation | Interpretation |
|---|---|---|
| [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | W1–W4 | PowerShell ran. Its script and purpose are unknown. |
| [T1021.004](https://attack.mitre.org/techniques/T1021/004/) | W5 plus L1–L2 | Cross-host SSH access succeeded from an unauthorized source. |
| [T1098.004](https://attack.mitre.org/techniques/T1098/004/) | L3, L4, K1, K2 | Added key label supports possible persistence. Use of the key remains unproven. |
| [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | Three /pulse requests | Investigative hypothesis only. Process attribution is missing. |

Map behavior to ATT&CK separately from assigning malicious intent. The SSH policy search supplements the two requested Sigma rules. No Sigma coverage is claimed for every mapped technique.

## 2. Run the detection tests

Use Python 3.9+ and Velociraptor 0.77.6 with Sigma and YARA support. Place the binary on PATH or set VELOCIRAPTOR to its absolute path. Run these commands from project-04. No live service is required.

~~~bash
shasum -a 256 -c SHA256SUMS
python3 tests/run.py
python3 splunk/check.py
~~~

The first Python program checks the hashes and executes the actual rule engines via VQL. It writes new output to replay/. The second rebuilds the lookup from the JSONL evidence, checks the table fields and evaluates matching conditions with Python. Saved test output (`results/test_run.txt`) and offline comparison (`results/offline_comparison.txt`) are provided.

## 3. Read the Sigma results

1. Open the source adapter (`tests/sigma.vql`). It restricts Windows input to process creation and Linux input to FIM. It maps the lab's lowercase fields to the names in the YAML. The custom Linux service requires this mapping on other platforms.
2. Inspect case results (`results/sigma_case.jsonl`). The first rule requires Word and a PowerShell child in one record. The second requires the sync path and a qualifying action. W4 and L3 demonstrate why source and field checks matter.
3. Inspect controls (`results/sigma_controls.jsonl`). C1–C2 change a process name. C3 tests full Windows paths. C4 tests a similar but different parent. C5 uses the wrong event type. C6 changes the account. C7 is a read. C8 creates the file. C9 uses a different source. Only C3 and C8 should match.
4. Investigate approved macros and planned rotations before escalation. Verify the ticket and fingerprint. Avoid suppressing the entire user or office application.

## 4. Read the YARA results

Inspect byte offsets (`results/yara_case.jsonl`). The match requires both HTTP headers and either GET line in one file under 10 MB. The first /check.txt request starts at byte 514. The /pulse request lines start at 2084, 2891 and 3698. A single matching file produces several rows, one per matched string occurrence.

The positive HTTP fixture matched. The alternate agent and auth.log returned zero rows. Empty JSONL result files are expected for negative scans. This is a lab network-artifact rule. There is no malware sample in the case. Validate the same request in Wireshark because a raw file search can combine unrelated streams.

## 5. Review the Splunk work offline

Only the field and predicate comparisons ran locally. No Splunk service, SPL parser or dashboard was used. To repeat the comparison in Splunk Web, upload [soc_l2_07.csv](soc_l2_07.csv) as a lookup table file in the same app as the search. Keep its filename. Use the count check in the report and run each query separately.

| File | Expected records | Why |
|---|---|---|
| [01_word.spl](01_word.spl) | W1 | Word starts PowerShell in the base-name schema |
| [02_keys.spl](02_keys.spl) | L4 | FIM modification of the exact key path |
| [03_policy.spl](03_policy.spl) | L1 | Wrong login source or method, excluding B1 |
| [04_session.spl](04_session.spl) | L2, L3 | Session 74 and audit UID 1042 |

The lookup contains 12 endpoint and inventory rows. Auth lines would duplicate two rows. Packet events are reviewed separately. In a real deployment, normalize full process paths, verify case sensitivity, map your FIM fields and test the logic against more than this small training set.

## 6. Explain the response

The immediate decision is to preserve evidence and restrict unauthorized access with the service owner's involvement. Verify fingerprints before removing anything. Rotate exposed credentials through controlled change, validate a complete sync cycle, and monitor for recurrence. The 48-hour window is a proposed acceptance criterion. This exercise does not claim actual remediation.

## References

- [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
- [Sigma rules specification](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html)
- [Writing YARA rules](https://yara.readthedocs.io/en/stable/writingrules.html)
- [Splunk inputlookup](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/9.4/search-commands/inputlookup)
