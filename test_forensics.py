from ioc_extractor import IoCExtractor
from mitre_mapper import MitreMapper
from forensics_engine import ForensicsEngine
import pandas as pd

def main():
    # 1. Initialize components
    # In a real scenario, use a real API key for AbuseIPDB
    ioc_extractor = IoCExtractor(api_key=None) 
    mitre_mapper = MitreMapper('mitre_mapping.json')
    engine = ForensicsEngine(ioc_extractor, mitre_mapper)

    print("--- Security & Forensics Engine Initialized ---")

    # 2. Test IoC Extraction
    log_line = "Failed password for root from 192.168.1.50 port 22 ssh2"
    ips_found = ioc_extractor.extract_ips(log_line)
    print(f"\n[IoC Extraction] Found IPs in log: {ips_found}")

    # 3. Test MITRE Mapping
    rule_triggered = "brute_force_ssh"
    mitre_info = mitre_mapper.get_mitre_info(rule_triggered)
    print(f"\n[MITRE Mapping] Rule '{rule_triggered}' maps to: {mitre_info['technique']} ({mitre_info['tactic']})")

    # 4. Test Severity Scoring
    # Simulated inputs from the rule engine and ML model
    rule_severity = 2 # Medium severity rule
    ml_anomaly_score = 0.8 # High anomaly score from Isolation Forest
    ip_to_check = ips_found[0] if ips_found else None
    
    final_risk = engine.calculate_severity_score(rule_severity, ml_anomaly_score, ip_address=ip_to_check)
    print(f"\n[Severity Scoring] Calculated Final Risk: {final_risk}")

    # 5. Test Log Correlation (Context ID)
    context_id = engine.generate_context_id(ip_to_check, "root", "2023-10-27 10:14:00")
    print(f"\n[Log Correlation] Generated Context ID for session tracking: {context_id}")

if __name__ == "__main__":
    main()
