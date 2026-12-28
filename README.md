# SOC lab | Endpoint investigation and incident response

**Satyavolu Jaya Krishna Reddy** · Projects 3 and 4 · 28 December 2026

A Windows workstation signed in to a Linux service account from an unapproved address. Sixteen seconds later the same session wrote to the SSH key file. The case illustrates how endpoint and network evidence support escalation while the identity of the operator and the purpose of recurring HTTP requests remain open.

## Submission files

| Project | Report | Step-by-step review | Complete project |
|---|---|---|---|
| 3 · Windows and Linux investigation | [L2 report](Project_03_L2_Investigation.pdf) | [Walkthrough](Project_03_Steps.md) · [UTC timeline](timeline.csv) | [Project 3 ZIP](Project_03.zip) |
| 4 · Incident response and ATT&CK | [Incident report](Project_04_Incident_Response.pdf) | [Walkthrough](Project_04_Steps.md) · [Test log](Detection_Tests.txt) | [Project 4 ZIP](Project_04.zip) |

Each ZIP contains a self-contained lab with synthetic exhibits, checksums, instructions, code and results. Extract it before running the scripts. The PDFs, rules and searches are also available here for direct inspection.

## Evidence review

- [Velociraptor](Velociraptor-summary.txt) returned five Windows, five Linux and two key inventory records.
- [Wazuh](wazuh-full.txt) recorded both successful logins under 5715. Custom rules 110721 and 110722 matched the suspicious process and file change.
- [Wireshark](wireshark.txt) and [Zeek](Zeek-summary.txt) showed one partial SSH exchange, two DNS lookups and four HTTP requests.
- [Evidence verification](Evidence_Verification.txt) confirms the saved evidence and cross-source checks.

## Detection files

| Rule | Match | Data source |
|---|---|---|
| [Sigma · Word to PowerShell](01_word_powershell.yml) | W1 | Windows process creation |
| [Sigma · Sync account key change](02_sync_key_change.yml) | L4 | Linux file integrity monitoring |
| [YARA · Lab HTTP artifact](sync_gateway.yar) | One matching PCAP | Lab file or HTTP export |

The Sigma and YARA checks ran through Velociraptor 0.77.6. The two HTTP negative scans and seven negative or excluded Sigma controls produced no unintended hits. This small simulation does not establish production accuracy.

## Splunk practice

Use the [CSV lookup](soc_l2_07.csv) with the four searches below. [Offline checks](Splunk_Offline_Checks.txt) used equivalent Python predicates. No live Splunk search was run.

1. [Word starting PowerShell](01_word.spl)
2. [Authorization file modification](02_keys.spl)
3. [Login outside policy](03_policy.spl)
4. [Audit session 74](04_session.spl)

## Full source tree

The [Git bundle](soc-endpoint-investigation.bundle) contains the complete structured local repository with both projects and their original folders. After downloading the bundle, run these commands in its directory.

~~~bash
git clone -b main soc-endpoint-investigation.bundle soc-lab
cd soc-lab
python3 project-03/verify.py
python3 project-04/splunk/check.py
~~~

To run the rule engines, install a Velociraptor CLI with Sigma and YARA on PATH, then run the following.

~~~bash
python3 project-04/tests/run.py
~~~

This repository uses simulated events. Velociraptor and TShark were rerun on 28 December. Wazuh and Zeek records came from the successful 22 December lab run. No live infrastructure was modified.
