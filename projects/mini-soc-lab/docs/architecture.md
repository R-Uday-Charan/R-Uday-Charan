# Architecture and data flow

The lab has three virtual machines on an isolated virtual network.

```mermaid
flowchart TB
    subgraph LAB["VMware isolated lab network"]
      ENDPOINT["Windows 10\nWazuh agent + Syscheck"]
      TESTER["Kali Linux\nControlled test activity"]
      MANAGER["Ubuntu\nWazuh manager + dashboard"]
      ENDPOINT -->|"Agent telemetry"| MANAGER
      TESTER -->|"Authorized lab tests"| ENDPOINT
    end
    MANAGER -->|"Alert review"| ANALYST["Student / analyst"]
```

The data path under test is: endpoint activity → Wazuh agent collection → manager analysis/rules → alert review in the dashboard or a sanitized JSON export → local summary utility.

The Python utility reads an exported copy of Wazuh alert JSONL. It does not connect to the manager and does not modify alerts or configuration.
