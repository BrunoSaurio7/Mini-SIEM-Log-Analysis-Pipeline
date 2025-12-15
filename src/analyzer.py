import pandas as pd
import re

class LogAnalyzer:
    def __init__(self):
        # Use (?:...) for non-capturing groups to avoid Pandas warnings
        self.attack_signatures = {
            'SQL Injection': r'(?i)(?:union\s+select|or\s+1=1|drop\s+table|insert\s+into|\-\-)',
            'Path Traversal': r'(?:\.\./|/etc/passwd|/windows/win\.ini)',
            'XSS': r'(?i)(?:<script>|javascript:|onerror=|onload=)',
        }

    def analyze(self, df):
        # 1. Initialize column with default value
        if 'attack_type' not in df.columns:
            df['attack_type'] = 'Normal'
        
        # 2. Signature-based Detection (Regex)
        for attack_name, pattern in self.attack_signatures.items():
            matches = df['url'].str.contains(pattern, regex=True, na=False)
            df.loc[matches, 'attack_type'] = attack_name

        # 3. Behavioral Anomaly Detection (Brute Force)
        # Logic: Same IP, multiple 401 errors in a short period
        self._detect_brute_force(df)
            
        return df

    def _detect_brute_force(self, df, threshold=3):
        """
        Detects IPs with more than 'threshold' failed login attempts (401).
        """
        # Filter only authentication failures
        failed_logins = df[df['status'] == 401]
        
        # Count failures per IP
        ip_counts = failed_logins['ip'].value_counts()
        
        # Identify IPs exceeding the threshold
        suspicious_ips = ip_counts[ip_counts >= threshold].index.tolist()
        
        # Flag ALL events from these IPs as 'Brute Force' 
        # (to see both failed and potentially successful attempts)
        df.loc[df['ip'].isin(suspicious_ips), 'attack_type'] = 'Brute Force'

# Test Block
if __name__ == "__main__":
    import sys
    import os
    sys.path.append(os.path.dirname(os.path.abspath(__file__)))
    from ingestor import LogIngestor

    print("1. Ingesting data...")
    ingestor = LogIngestor('logs_sample/access.log')
    df_logs = ingestor.parse_logs()

    print("2. Analyzing attacks (Regex + Behavior)...")
    analyzer = LogAnalyzer()
    df_analyzed = analyzer.analyze(df_logs)

    # Filter to show only anomalies
    attacks = df_analyzed[df_analyzed['attack_type'] != 'Normal']
    
    print(f"\n--- Total Detected Events: {len(attacks)} ---")
    
    pd.set_option('display.max_columns', None)
    pd.set_option('display.width', 1000)
    print(attacks[['timestamp', 'ip', 'url', 'status', 'attack_type']])