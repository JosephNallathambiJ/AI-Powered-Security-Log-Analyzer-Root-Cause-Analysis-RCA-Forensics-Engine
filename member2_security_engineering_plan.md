# Security & Forensics Engineering Plan (Member 2)

Based on the project abstract "Security Log Analyzer with AI Using Machine Learning", this document outlines the recommended tools, libraries, and architectural approach for your specific responsibilities as the Security and Forensics Engineer.

## 1. Core Responsibilities & Recommended Tech Stack

Since the project heavily relies on Python, Pandas, and Streamlit, your forensics and security logic should seamlessly integrate into this Python ecosystem to ensure smooth data handoffs between the ML model and the dashboard.

| Responsibility | Recommended Libraries / Tools | Description |
| :--- | :--- | :--- |
| **Log Correlation** | `pandas`, `networkx` | Grouping related log events by IP, username, or session ID across time windows. |
| **IoC Extraction** | `re`, `iocextract` | Using regex to parse IPs, domains, and hashes from raw log strings. |
| **Threat Intelligence**| AbuseIPDB API, AlienVault OTX | Validating extracted IoCs against known threat databases. |
| **MITRE ATT&CK Mapping** | `mitreattack-python`, JSON | Mapping detected rule violations (e.g., brute force) to specific MITRE techniques (e.g., T1110). |
| **Severity Scoring** | Custom Python logic | Combining rule-based criticality with the anomaly scores from the Isolation Forest model. |
| **Attack Traceback** | `pandas` (Time-series) | Reconstructing the timeline of an attack by sorting and filtering correlated events. |
| **Reverse-Analysis** | `scipy.stats`, Python logic | Deconstructing flagged anomalous events to explain *why* the ML model flagged them. |

---

## 2. Implementation Approach by Responsibility

### A. Log Correlation & Attack Traceback
*   **Approach:** Use Pandas to aggregate logs over sliding time windows (e.g., 5-minute or 15-minute intervals).
*   **Key Concept:** Create a `Context ID` based on a hash of `(source_ip, username, timeframe)`. This links disparate events together.
*   **Traceback Execution:** When an anomaly or rule is triggered, you can query the Pandas DataFrame for all events matching that `Context ID` to build a chronological timeline (kill chain) of the attacker's actions.

### B. IoC (Indicator of Compromise) Extraction
*   **Extraction:** Write Python functions utilizing regular expressions (`re` module) or the `iocextract` library to pull out IPv4/IPv6 addresses, URLs, and potentially file hashes from the raw log message strings.
*   **Enrichment:** Once an IP is extracted, automatically query a Threat Intelligence API (like the free tier of [AbuseIPDB](https://www.abuseipdb.com/)) to see if it's a known malicious actor.

### C. MITRE ATT&CK Mapping
*   **Approach:** Build a configuration file (e.g., `mitre_mapping.json`) that maps your predefined security rules to the MITRE framework.
*   **Example Mapping:**
    *   *Rule Triggered:* > 10 failed logins from 1 IP in 1 minute.
    *   *MITRE Tactic:* Credential Access (TA0006)
    *   *MITRE Technique:* Brute Force (T1110)
*   **Action:** When your rule-based engine triggers, it automatically appends this MITRE context to the alert data being sent to the Streamlit dashboard.

### D. Severity Scoring Logic
The abstract states events must be classified into normal, low-risk, medium-risk, and high-risk. You should implement a hybrid scoring function that marries the rule-based engine with the ML model.

*   **Formula Concept:** `Final Risk = (Rule Severity) + (ML Anomaly Score) + (IoC Threat Score)`
*   **Classification Examples:**
    *   > [!CAUTION]
        > **High Risk:** Known malicious IP from Threat Intel + Brute Force Rule Triggered.
    *   > [!WARNING]
        > **Medium Risk:** High Anomaly Score from Isolation Forest + Unusual login time (but no known bad IP).
    *   > [!NOTE]
        > **Low Risk:** Single failed login from a known internal IP.

### E. Reverse-Analysis Logic
*   **The Challenge:** The Isolation Forest algorithm is an unsupervised model, meaning it outputs a score but doesn't easily tell you *why* an event is anomalous.
*   **Your Task:** Write logic that takes an anomalous event and compares its features against the statistical baseline of the dataset. For example, if an event is flagged, your script checks: "Was the `failed_attempt_count` > 99th percentile?" or "Is this `source_ip` entirely new?". This translates the mathematical ML output into human-readable forensics for the dashboard.

---

## 3. Next Steps & Action Items
To get started on building these components, you should:

1.  **Define the Required Schema:** Coordinate with the team to ensure the data parser provides you with a Pandas DataFrame containing specific columns (Timestamp, Source IP, Dest IP, User, Event Status).
2.  **Draft Initial Security Rules:** Write down the exact logic and thresholds for the attacks mentioned in the abstract (brute-force, port-scanning, unauthorized access).
3.  **Setup API Keys:** Register for a free API key from a threat intel provider to test IoC enrichment.
4.  **Create the Scoring Engine Module:** Start writing the `forensics_engine.py` script that will take a DataFrame row and return the risk level and MITRE mapping.
