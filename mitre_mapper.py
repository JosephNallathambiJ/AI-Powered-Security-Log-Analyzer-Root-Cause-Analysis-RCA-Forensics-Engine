import json
import os

class MitreMapper:
    def __init__(self, mapping_file="mitre_mapping.json"):
        self.mapping_file = mapping_file
        self.mappings = self._load_mappings()

    def _load_mappings(self):
        """Loads the JSON mapping configuration."""
        if os.path.exists(self.mapping_file):
            with open(self.mapping_file, 'r') as f:
                return json.load(f)
        return {}

    def get_mitre_info(self, rule_triggered):
        """
        Given a triggered rule name, returns the MITRE ATT&CK details.
        """
        return self.mappings.get(rule_triggered, {
            "tactic": "Unknown",
            "technique": "Unknown",
            "description": "No MITRE mapping found for this rule."
        })
