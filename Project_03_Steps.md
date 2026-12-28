# Project 3 | Windows and Linux endpoint compromise investigation

**Satyavolu Jaya Krishna Reddy · Week 5 · SOC-L2-07 · Simulated case**

Start with [the L2 report](Project_03_L2_Investigation.pdf) and [the UTC timeline](timeline.csv). The incident date is 18 December 2026. The lab runs were recorded on 22 December and reviewed again on 28 December. No live endpoint was acquired for this exercise.

**Download and extract [Project 03](Project_03.zip) first.** All folder paths and commands below refer to the extracted project.

## 1. Establish the evidence

From this folder, use Python 3.9 or newer. Verification uses only its standard library.

~~~bash
shasum -a 256 -c SHA256SUMS
python3 verify.py
~~~

Read baseline.txt (`evidence/baseline.txt`). The sync account may use only the jump host and key K-A. No second key was approved. The baseline is the difference between “login succeeded” and “login is permitted.” The manifest verifies that the six copies are unchanged relative to the lab originals. It cannot independently establish how those originals were acquired.

The verification output (`results/verification.txt`) checks the VQL exports, the process chain, the login session, key labels, Wazuh rule IDs, Zeek joins and packet times. Keep results/ intact for comparison. Write any reruns to a new folder.

## 2. Reconstruct the endpoint activity in Velociraptor

Velociraptor 0.77.6 read the normalized records locally. Put its CLI on PATH or set VELOCIRAPTOR to the absolute binary path. Run in a POSIX shell from this folder.

~~~bash
mkdir -p replay
for stream in windows linux keys
do
  "$VELOCIRAPTOR" query --format=jsonl \
    --env EvidenceFile="$PWD/evidence/$stream.jsonl" \
    -f "tools/$stream.vql" > "replay/vql-$stream.jsonl"
  diff -u "results/vql-$stream.jsonl" "replay/vql-$stream.jsonl"
done
~~~

If the binary is on PATH, first run __export VELOCIRAPTOR="$(command -v velociraptor)"__. A successful comparison prints no differences.

1. Open W1–W5 (`results/vql-windows.jsonl`). W1 is Word starting PowerShell. W2 and W3 share the same process GUID. W4 carries that GUID in parent_guid. Its own GUID then appears in W5. This establishes which process opened the SSH connection.
2. Compare B1 and L1 (`results/vql-linux.jsonl`) with auth.log (`evidence/auth.log`). B1 uses 10.44.8.5 and publickey. L1 uses 10.44.8.21 and password. The duplicate syslog representation is useful to test the Wazuh decoder and adds no extra sessions.
3. Link W5 and L1 through the source 10.44.8.21:51822, destination LN-02:22, time and the no-NAT baseline. Link L1 to L2 by sshd PID 3021. Link L2 to L3 by host, session 74 and audit user 1042.
4. Compare L3 at 09:14:41 with L4 at 09:14:43. The file monitor saw the change two seconds after the write. Compare the inventory (`results/vql-keys.jsonl`) before and after. K-B appeared beside K-A. Neither label is a usable cryptographic key.

## 3. Review Wazuh

The [recorded Wazuh 4.14.0 output](wazuh-full.txt) is from the successful earlier manager run. It was checked against the original eight inputs (`tools/wazuh-input.txt`). No live Wazuh deployment is claimed. To reproduce in an isolated training manager:

1. Start a fresh lab manager normally and wait until its configuration is initialized. An early attempt failed because internal_options.conf was absent.
2. Confirm local rule IDs 110721 and 110722 are unused. Put a copy of lab_rules.xml (`tools/lab_rules.xml`) under the lab manager's /var/ossec/etc/rules/ directory. Use its normal rule-file ownership and permissions. Keep production rules untouched.
3. In the disposable manager, run /var/ossec/bin/wazuh-analysisd -t. If configuration validation succeeds, open /var/ossec/bin/wazuh-logtest and paste the eight input lines one per line.
4. Read Phase 1 for source text, Phase 2 for decoded fields and Phase 3 for the rule. Both sshd successes match 5715 at level 3. W1 matches 110721 at level 8. L4 matches 110722 at level 9. The other four Windows records do not trigger either custom rule.
5. Compare the approved source with L1 manually. A generic authentication success rule has no knowledge of the account policy.

## 4. Inspect the network evidence

Open lab.pcap (`evidence/lab.pcap`) in Wireshark. Open filters.txt (`tools/filters.txt`) and paste one display filter at a time. The offline command used for the saved [TShark 4.6.8 output](wireshark.txt) was:

~~~bash
tshark -n -r evidence/lab.pcap -Y 'http.request || http.response || ssh || dns' -t ud
~~~

On a Mac with the standard Wireshark application, the command is at /Applications/Wireshark.app/Contents/MacOS/tshark. Check frames 6–7 for the 12-byte lab text, 15–16 for client and server banners and 23, 32 and 41 for the Linux requests. The SSH banners do not establish login success. For that, show L1.

## 5. Validate traffic with Zeek

Use the retained Zeek 9.0.2 logs (`results/zeek/`) or replay the original in a clean directory with Zeek installed.

~~~bash
mkdir -p replay/zeek
(cd replay/zeek && zeek -r ../../evidence/lab.pcap LogAscii::use_json=T)
~~~

Join each protocol UID to conn.log within the same run. A replay may assign new UIDs. Compare endpoints, ports and timestamps across runs. Seven connections account for two DNS exchanges, one partial SSH session and four HTTP requests. The three /pulse requests have gaps of 30 and 30 seconds. The SSH log lacks a login verdict because the packets stop at identification.

## 6. Explain the decision

**Why escalate?** Source and method both violated policy. One linked session wrote the key file and the next inventory contained an unapproved label. That is enough for escalation while intent remains open.

**Why avoid calling it malware?** The document, command line and Linux HTTP process are absent. The response body is lab text. Health monitoring could also generate periodic requests.

**What would you collect next?** Obtain file metadata and real key fingerprints, endpoint process telemetry, the initiating document, available script logs, the service owner's change history and a wider login window. The response plan in Project 4 assigns owners and recovery checks.

## Technical references

- [Velociraptor JSONL parser](https://docs.velociraptor.app/vql_reference/parsers/parse_jsonl/)
- [Wazuh log analysis](https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/log-data-analysis.html)
- [Wireshark TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html)
- [Zeek quick start](https://docs.zeek.org/en/current/quickstart.html)
