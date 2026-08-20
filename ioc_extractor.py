import re
# pyrefly: ignore [missing-import]
import iocextract
import requests

class IoCExtractor:
    def __init__(self, api_key=None):
        self.api_key = api_key
        # Free tier limit for AbuseIPDB is 1000/day
        self.abuse_ipdb_url = "https://api.abuseipdb.com/api/v2/check"

    def extract_ips(self, log_string):
        """Extracts all IPs from a raw log string."""
        # Using iocextract for robust extraction, falling back to simple regex if needed
        ips = list(iocextract.extract_ips(log_string))
        return ips

    def extract_urls(self, log_string):
        """Extracts URLs from a raw log string."""
        urls = list(iocextract.extract_urls(log_string))
        return urls
        
    def check_ip_reputation(self, ip_address):
        """
        Queries Threat Intel (AbuseIPDB) to check if IP is malicious.
        Returns a threat score (0-100) where 100 is highly malicious.
        """
        if not self.api_key:
            return 0 # Default safe score if no API key configured
            
        headers = {
            'Accept': 'application/json',
            'Key': self.api_key
        }
        params = {
            'ipAddress': ip_address,
            'maxAgeInDays': 90
        }
        
        try:
            response = requests.get(self.abuse_ipdb_url, headers=headers, params=params, timeout=5)
            if response.status_code == 200:
                data = response.json()
                return data['data'].get('abuseConfidenceScore', 0)
        except Exception as e:
            print(f"Error checking IP reputation: {e}")
            
        return 0
