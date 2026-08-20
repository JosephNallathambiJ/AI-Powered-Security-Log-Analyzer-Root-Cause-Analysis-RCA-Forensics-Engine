import pandas as pd
import hashlib

class ForensicsEngine:
    def __init__(self, ioc_extractor, mitre_mapper):
        self.ioc_extractor = ioc_extractor
        self.mitre_mapper = mitre_mapper

    def generate_context_id(self, source_ip, username, timestamp, time_window_minutes=15):
        """
        Log Correlation: Generates a unique Context ID for grouping related logs.
        Hashes IP + Username + Time Window.
        """
        # Round down timestamp to the nearest time_window to group events
        rounded_time = pd.to_datetime(timestamp).floor(f'{time_window_minutes}min')
        
        raw_string = f"{source_ip}-{username}-{rounded_time}"
        return hashlib.md5(raw_string.encode()).hexdigest()

    def attack_traceback(self, logs_df, context_id):
        """
        Attack Traceback: Returns all logs associated with a specific Context ID,
        ordered chronologically to reconstruct the attack timeline.
        """
        if 'context_id' not in logs_df.columns:
            return pd.DataFrame()
            
        trace = logs_df[logs_df['context_id'] == context_id].sort_values(by='timestamp')
        return trace

    def reverse_analysis(self, row, baseline_stats):
        """
        Reverse-Analysis Logic: Explains WHY an event was flagged by Isolation Forest.
        Compares the anomalous row's features against the historical baseline.
        """
        reasons = []
        
        # Example logic - requires baseline_stats (e.g., 95th percentiles of normal traffic)
        if 'failed_attempt_count' in row and row['failed_attempt_count'] > baseline_stats.get('p95_failed_attempts', 5):
            reasons.append(f"Failed attempt count ({row['failed_attempt_count']}) exceeds 95th percentile baseline.")
            
        # You would add more checks here based on the features fed into the ML model
        
        return " | ".join(reasons) if reasons else "Anomalous multi-feature combination detected by ML model."

    def calculate_severity_score(self, rule_severity, ml_anomaly_score, ip_address=None):
        """
        Severity Scoring: Calculates the final risk level based on Rules, ML, and Threat Intel.
        """
        threat_intel_score = 0
        if ip_address:
            # Score 0-100
            threat_intel_score = self.ioc_extractor.check_ip_reputation(ip_address)
            
        # Normalize weights (Example logic)
        # ml_anomaly_score is assumed to be bounded (e.g., 0 to 1) or needs normalization
        # Let's assume rule_severity is 0 (normal), 1 (low), 2 (medium), 3 (high)
        
        total_risk_score = (rule_severity * 20) + (ml_anomaly_score * 30) + (threat_intel_score * 0.5)
        
        if total_risk_score >= 80:
            return "High Risk"
        elif total_risk_score >= 50:
            return "Medium Risk"
        elif total_risk_score > 20:
            return "Low Risk"
        else:
            return "Normal"
