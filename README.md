# 🛡️ Zero-Day Radar v3.3.2

![Tests](https://img.shields.io/badge/Tests-1174_Passed-brightgreen)
![C++](https://img.shields.io/badge/C%2B%2B-17-blue)
![Python](https://img.shields.io/badge/Python-3-blue)
![Linux](https://img.shields.io/badge/Platform-Linux-orange)
> Status: Reliable Beta
> Architecture: Hybrid C++17 & Python
> Platform: Linux
> Automated Tests: 1174/1174 Passed (1148 pytest + 26 C++)

## About the Project

Zero-Day Radar is a lightweight cybersecurity
monitoring and threat detection prototype designed
for real-time security telemetry, behavioral
indicators, and event correlation.

## SOC Dashboard

![SOC Dashboard](docs/images/soc-dashboard.png)

## Key Features

- Real-time decoy file monitoring using Linux inotify.
- Shannon entropy-based file analysis.
- TCP listener monitoring.
- Structured JSONL security events.
- Event normalization and severity scoring.
- Sliding-window risk correlation.
- Entity-based risk isolation.
- Correlation alert deduplication.
- Thread-safe risk processing.
- Critical severity support.
- Real-time SOC Dashboard.
- Responsive dashboard layout and event filtering.
- Pause/resume event display and automatic scrolling.
- Sensor watchdog and operational health monitoring.
- Separation of operational failures and threat status.
- Offline Email, URL and JWT threat analysis.
- Explainable heuristic risk assessment.
- Sensitive input redaction and analysis isolation.
- Persistent decoy identity validation.
- Pending enrollment protection.
- Secure JSONL logging and startup log rotation.
- Descriptor-based entropy scanning.
- File identity and metadata verification.
- Defensive handling of filesystem race conditions.
- Passive local Network Threat Radar.
- Network device and gateway identity monitoring.
- MAC changes and IP/MAC conflict detection.
- Interactive radar visualization and device information.
- Session-scoped device approval.
- Persistent known-device memory with private storage.
- Network sensor health and heartbeat monitoring.
- Offline ClickFix threat analysis.
- Gateway event prioritization under event overflow.

## System Architecture

```mermaid
flowchart TD
A["C++ Engine"] --> B["JSONL / IPC"]
B --> C["Python Normalizer"]
C --> D["Python Risk Engine"]
D --> E["SOC Dashboard"]
F["Python Honeypot Sensor"] --> C
K["Passive Network Sensor"] --> C
K --> L["Network Radar"]
L --> E
M["Private Known-Device Memory"] --> L
G["Sensor Watchdog"] --> E
E --> H["Threat Analysis Window"]
H --> I["Offline Email / URL / JWT / ClickFix Analysis"]
I --> J["Redacted Findings and Risk Explanation"]
J --> H
```

## Risk Correlation

Default correlation window: 60 seconds.
Default alert threshold: 50 points.
Maximum stored events: 1000.

| Severity | Score |
|----------|-------|
| LOW      | 10    |
| MEDIUM   | 25    |
| HIGH     | 50    |
| CRITICAL | 75    |

## Installation

Ubuntu dependencies:

```bash
sudo apt install git build-essential python3 python3-venv python3-tk
```

Requirements:

- Linux (Ubuntu recommended)
- GCC with C++17 support
- GNU Make
- Python 3 with Tkinter
- pytest for automated testing

```bash
git clone https://github.com/aouamchawki-3A/zero-day-radar.git
cd zero-day-radar
python3 -m venv venv
source venv/bin/activate
python -m pip install pytest
make core
```

## Run the SOC Dashboard

### Local Configuration

The repository provides radar.conf.example.
Local radar.conf is excluded from Git.

For a fresh installation, create a local configuration
without overwriting an existing file:

```bash
(umask 077; set -C; cat radar.conf.example > radar.conf)
```

Review SCAN_PATH, DECOY_PATH and LOG_FILE before
monitoring.

Entropy scanning and file logging are optional.
Use absolute paths and protected directories.

### Python Sensor Setup

Prepare the private runtime directory:

```bash
(umask 077; mkdir -p "$HOME/.local/state/zero-day-radar-python")
namei -l "$HOME/.local/state/zero-day-radar-python"
```

Verify directory ownership and permissions before use.
The dedicated sensor directory should have mode 0700.
Symbolic links and unsafe writable ancestors are rejected.

The dashboard uses the following Python sensor files:

- ~/.local/state/zero-day-radar-python/secret_keys.env
- ~/.local/state/zero-day-radar-python/secret_keys.env.radar-state

Both files require mode 0600.
The sensor can initialize a new pair when both are absent.

Never store real credentials in decoy files.

```bash
./venv/bin/python dashboard.py
```

## Offline Threat Analysis

The SOC dashboard provides a dedicated offline analysis
window for suspicious URLs, email headers, JWTs
and suspected ClickFix content.

- URL structure and suspicious indicators.
- Encoded and embedded destination analysis.
- Email header and authentication-result inspection.
- From and Reply-To consistency checks.
- JWT structure and expiration analysis.
- Static ClickFix and social-engineering indicators.
- Sensitive input redaction.
- Explainable risk findings and coverage information.

The analysis does not open submitted URLs or establish
trust through live authentication checks.

JWT signature verification and independent verification
of email authentication are not performed.

Risk scores are heuristic indicators, not probabilities
of compromise or guarantees of safety.

Analysis results remain separate from the tested SOC
event and logging channels.

## Network Threat Radar

Enable the optional network sensor in the SOC dashboard.

The radar passively observes Linux neighbor and routing
information without active network scanning.

Capabilities include:

- Observed devices and default gateways.
- MAC identity changes and IP/MAC conflicts.
- Gateway identity change alerts.
- Interactive device information and reachability.
- Session-scoped device approval and revocation.
- Persistent known-device memory.
- Network health and heartbeat monitoring.

Known-device storage uses a private local directory
with mode 0700 and identity files with mode 0600.

Remembering a device does not approve or authenticate
its identity. Storage failures are isolated from
network monitoring.

The network bridge forwards up to 64 risk events per
poll. Gateway identity events receive priority when
this limit is exceeded.

Dropped events are reported and degrade sensor health.
MAC addresses are excluded from network risk events.

## ClickFix Threat Analysis

Static analysis examines suspected ClickFix content
for heuristic social-engineering and suspicious
execution indicators without executing submitted
commands.

Findings are explainable indicators, not definitive
verdicts of maliciousness or safety.

## Secure Logging

The optional LOG_FILE setting supports JSONL event logging.

New log files are created with mode 0600.
Existing log files must be regular files owned by the
effective user, with mode 0600 and exactly one hard link.

Symbolic links and unsafe directory paths are rejected.

Use an absolute path inside a private directory owned
by the current user, preferably with mode 0700.

Logs larger than 5 MiB are rotated at engine startup.
The backup file uses the .1 suffix and is subject to
security validation.

If logging cannot be initialized, the engine reports
a diagnostic and continues monitoring without file logging.

Logging failures must not be interpreted as evidence
that monitoring is functioning normally.

Existing logs are not automatically migrated or deleted.
Preserve legacy records and review their ownership,
permissions and storage location before migration.

## Entropy Scanner Hardening

The scanner uses Shannon entropy over the first 64 KiB
of eligible files.

Files smaller than 1024 bytes are excluded.

Security measures include:

- Descriptor-based file identification and reading.
- Rejection of symbolic links in path components.
- Rejection of non-regular files, including FIFOs.
- Expected file identity and metadata verification.
- Exclusion of the trusted decoy inode.
- Metadata comparison before and after reading.

File content is not included in entropy detection events.

This implementation requires Linux and access to
/proc/self/fd.

These measures reduce filesystem race risks but do not
eliminate every possible concurrent modification.

## Persistent Decoy Trust

Persistent trust is an optional security mode for the C++ engine.
It requires explicit enrollment using `--enroll-decoy`.

The engine validates the decoy identity and trust record at startup,
revalidates after installing watches, and monitors trust changes at runtime.
Detected trust failures generate HIGH alerts and stop the engine.

Use separate protected directories outside the Git repository.
Trust directories require mode 0700 and trust files require mode 0600.

This protection reduces TOCTOU risks but does not eliminate all race conditions.
It is not a security boundary against root or malicious processes running as the same user.

### Local Security Setup

From the project root, create fresh protected directories:

```bash
mkdir -m 700 "$HOME/.zero-day-radar-core"
mkdir -m 700 "$HOME/.zero-day-radar-core/"{decoy,trust}
```

Do not overwrite existing trust records or repeat enrollment automatically.

Create a private local radar.conf with absolute DECOY_PATH and DECOY_TRUST_STATE paths. Do not overwrite existing configuration files.

```bash
(umask 077; set -C; p="$HOME/.zero-day-radar-core"; printf "DECOY_PATH=%s/decoy/core.txt\nDECOY_TRUST_STATE=%s/trust/core.state\n" "$p" "$p" > "$p/radar.conf")
```

This minimal configuration leaves entropy scanning and file logging disabled.

Enroll once, then launch the dashboard using the same configuration:

```bash
env -u RADAR_MONITOR_PATH RADAR_CONF_PATH="$HOME/.zero-day-radar-core/radar.conf" ./build/radar_core --enroll-decoy
env -u RADAR_MONITOR_PATH RADAR_CONF_PATH="$HOME/.zero-day-radar-core/radar.conf" python dashboard.py
```

If trust validation fails, investigate before attempting recovery. Never automatically recreate a missing trust record.

### Pending Enrollment Protection

A pending marker is created before persistent C++
decoy enrollment proceeds.

The marker uses the trust record filename with a
.pending suffix.

Successful enrollment removes the marker after final
validation and attempts to synchronize the directory.

Failed or interrupted enrollment may leave files
and the pending marker on disk.

An existing pending marker prevents trust validation.
Its appearance during monitoring also invalidates trust
in the tested runtime scenarios.

Do not remove pending markers or trust records
automatically. Investigate the cause of failure,
preserve the affected files and use fresh protected
directories for deliberate recovery.

Older trust records do not contain evidence of the
new pending enrollment lifecycle.

Restoring a pending marker after a synchronization
failure is a best-effort recovery operation.

## V3.3.2 Supported Components

The validated V3.3.2 runtime includes:

- src/radar_core.cpp (C++ detection engine).
- dashboard.py (SOC dashboard).
- Python monitoring and risk correlation.
- Offline URL, Email, JWT and ClickFix analysis.
- Passive Network Threat Radar.
- Device intelligence and known-device memory.

Legacy source files are retained for historical
and development purposes.

Legacy applications, API interfaces and the optional
ImGui frontend are outside the validated V3.3.2
runtime scope.

Prebuilt radar_engine and radar_gui binaries are
excluded from the source distribution.

Some legacy applications require radar_engine
for their original C++ functionality.

Use make core and dashboard.py for the supported
V3.3.2 runtime.

The image docs/images/soc-dashboard.png shows
an earlier dashboard design, not the complete
V3.3.2 interface.

## Python Persistent Trust V2

The Python honeypot uses a local identity record
with the .radar-state suffix.

The V2 record binds the decoy identity to its
parent directory identity and file properties.

Legacy V1 records and existing decoys without
valid V2 records are rejected.

An incomplete enrollment record is also rejected.

### Safe Migration

When upgrading from an older version:

1. Stop monitoring and close the dashboard.
2. Investigate unexpected integrity alerts.
3. Preserve existing decoy files and trust records.
4. Prepare a fresh protected runtime directory.
5. Verify that the new decoy and state paths are
   both absent before deliberate initialization.
6. Start monitoring and verify Python sensor readiness.

Do not copy old trust records into the new directory.
Do not automatically delete, overwrite or reset
existing trust records.

The new dashboard path does not automatically
migrate legacy files from the repository.

If both files disappear, a new process may initialize
a new pair. This is a limitation of the current
local trust model.

## Automated Testing

```bash
make test
python -m pytest -q -W error
git diff --check
```

### Latest Verified Results

| Test suite | Passed |
|------------|-------:|
| Python / pytest | 1148 |
| C++ EngineClient | 12 |
| C++ Entropy Scanner | 14 |
| **Total test cases** | **1174** |

Latest automated verification: December 27, 2026.

Python execution time: **97.39 seconds**.

C++ was rebuilt with C++17, -Wall, -Wextra,
-Wpedantic and -Werror.

All 1148 pytest cases passed using -W error.

These results describe the tested development tree,
not an independent security certification.

### V3.3.2 Manual Runtime Verification

December 27, 2026:

- SOC dashboard startup and sensor readiness.
- Passive network device and gateway visualization.
- Interactive device information and radar animation.
- ClickFix analysis while monitoring remained active.
- Contextual Windows Run instruction detection.
- Explainable ClickFix risk scoring.
- Separation of manual analysis and live SOC events.
- Clean monitoring shutdown.

The runtime check also produced high-entropy alerts
for encrypted browser session files. These illustrate
the known limitations of heuristic entropy scoring.

These checks do not establish the absence of
vulnerabilities or guarantee complete threat detection.

### V3.3.2 Clean Source Verification

December 27, 2026:

- Fresh C++ build with warnings treated as errors.
- Local radar.conf excluded from the source copy.
- Temporary source directory and isolated HOME.
- TMPDIR assigned to the temporary test environment.
- 1148 pytest cases passed in 103.56 seconds.
- 26 C++ test cases passed.
- Zero failed or skipped tests.
- Total: 1174 successful test cases.

The verification used the existing compiler and
Python environment on the development machine.

This confirms clean-source build and test compatibility,
not independent security certification.

### V3.3.1 Historical Runtime Verification

A separate local runtime check confirmed secure log
creation, mode 0600, correct ownership, recording of
a real HIGH decoy event and clean engine shutdown.

These results describe the tested development
working tree, not an independent security certification.

Manual SOC dashboard validation also passed:

- C++ engine startup and Python sensor readiness.
- Synthetic decoy access detection.
- Live event counters and activity visualization.
- Risk correlation.
- Offline URL, Email and JWT analysis.
- Invalid input handling and visible output redaction.
- Monitoring shutdown and inactive sensor status.

After changing the Python sensor runtime path,
109 targeted compatibility tests also passed.

### V3.3.1 Final Verification

December 11, 2026:

- 617 Python tests passed in 85.37 seconds.
- 26 C++ test cases passed.
- Total: 643 successful test cases.
- Persistent trust stability: 45/45 repeated cases passed.
- One earlier enrollment timeout occurred.
- The timeout did not recur during subsequent checks.
- Its root cause remains unconfirmed.
- No timeout limits or security checks were relaxed.

### Clean Environment Verification

A separate clean-source verification was completed
on December 11, 2026.

- Fresh compilation of all C++ test binaries and core.
- Local runtime configuration excluded.
- Isolated home and temporary directories.
- 617 Python tests passed in 81.85 seconds.
- 26 C++ test cases passed.
- Zero failed or skipped tests.
- Total: 643 successful test cases.

The verification used the existing compiler and
Python environment on the development machine.

This confirms clean-source build and test compatibility,
not independent security certification or compatibility
with every Linux distribution.

## Current Limitations

- Automatic quarantine is not implemented.
- Passive network observations may be incomplete.
- MAC and IP identities are not cryptographic authentication.
- Network event overflow may cause dropped risk events.
- ClickFix analysis may miss variants or produce false positives.
- High entropy alone does not prove malicious activity.
- Legitimate encrypted files, including browser session
  storage, may generate entropy alerts.
- Repeated benign events may also trigger risk correlation.
- Choose SCAN_PATH carefully to balance coverage,
  privacy, performance and false positives.
- Risk scores are heuristic indicators.
- Zero-day exploit detection is not guaranteed.
- This project is a security monitoring prototype.
- Linux filesystem race conditions are reduced,
  not completely eliminated.
- Inotify watch checks do not guarantee permanent
  path-to-inode binding under every concurrent change.
- The scanner has bounded coverage and may skip files
  or report incomplete scans.
- Same-user malicious processes and root are outside
  the intended trust boundary.
- Persistent storage failures and power loss cannot
  be fully recovered from or ruled out.
- Redaction and input clearing do not guarantee
  secure erasure from process memory.
- Passing automated tests does not establish the
  absence of vulnerabilities.

## Future Roadmap

- SQLite event storage.
- Real-time security charts.
- Behavioral anomaly detection.
- Further network sensor coverage and validation.
- Security report generation.
- Controlled file quarantine.

## Development Philosophy

Reliability. Performance. Modularity. Security.

Built for continuous improvement and practical
cybersecurity research.
