# Mini SOC Lab with Wazuh

A home-lab project for learning endpoint telemetry, file-integrity monitoring (FIM), and alert triage in a controlled virtual environment.

> **Status:** Learning lab / documentation. This repository describes the setup and experiments; it is not a production SOC deployment or a packaged detection product.

## Lab topology

- **Windows 10 endpoint** — Wazuh agent and monitored test directory
- **Ubuntu virtual machine** — Wazuh manager and dashboard
- **Kali Linux virtual machine** — controlled security-testing source
- **Virtualization:** VMware Workstation

Keep the VMs on an isolated host-only or otherwise deliberately restricted lab network. Do not expose the manager dashboard or agent ports publicly. Use snapshots and disposable test data.

## Learning objectives

- Enroll and validate an endpoint agent.
- Observe endpoint security events in the SIEM.
- Configure File Integrity Monitoring for a dedicated test directory.
- Investigate file creation, modification, and deletion events.
- Practice alert triage and correlate simulated activity with endpoint telemetry.
- Document tuning decisions and false-positive/noise reduction.

## FIM scope

The Windows lab endpoint was configured to monitor a dedicated user test directory (rather than broad system paths) to reduce alert noise. Example benign test actions include creating, editing, renaming, and deleting sample files in that directory.

When reviewing alerts, record:
1. Timestamp and endpoint
2. Rule / alert identifier
3. Event category and affected path
4. Expected versus observed behavior
5. Whether the alert is actionable or noisy
6. Follow-up tuning or investigation

## Controlled scenarios

Experiments in this lab included:
- Authentication-failure / brute-force-style event simulation against lab-only services
- A harmless file-change simulation to exercise FIM
- Review of Windows Defender-related events

Run security simulations only against systems you own or are explicitly authorized to test. Avoid destructive payloads; use benign test artifacts and snapshots.

## Suggested reproducible workflow

1. Create isolated VMs and take clean snapshots.
2. Install and configure Wazuh manager/dashboard on Ubuntu.
3. Install the Wazuh agent on the Windows endpoint and enroll it with the manager.
4. Confirm the endpoint is healthy and events are arriving.
5. Configure FIM for a dedicated test folder.
6. Generate benign file operations and inspect the resulting alerts.
7. Record the alert evidence, configuration, and any tuning.
8. Revert snapshots when finished.

Exact installation commands and version-specific configuration should be added after validating them against the versions used in the lab; this write-up intentionally does not invent a tested command sequence.

## Evidence to add

For a stronger reproducible project page, attach sanitized screenshots or exports showing:
- Lab topology and VM network mode
- Agent connected/healthy status
- FIM alert for a benign file operation
- One investigated alert with a concise triage note
- Relevant Wazuh configuration with secrets, addresses, and personal data removed

## Limitations

- This is a small virtual lab, not representative of enterprise scale.
- Simulated events demonstrate detection workflow, not real-world attack efficacy.
- No claim is made about detection coverage, false-positive rate, or production readiness.

## Contributions

Suggestions, corrections, and reproducibility improvements are welcome. Please include the Wazuh version, operating system, steps to reproduce, and sanitized evidence when reporting an issue.
