import pandas as pd
import re

class LogIngestor:
    def __init__(self, log_file_path):
        self.log_file_path = log_file_path

        # Compiled Regex for Apache Log Format
        # Captures: IP, Timestamp, Method, URL, Protocol, Status Code, Size
        self.log_pattern = re.compile(r'^(\S+) \S+ \S+ \[([\w:/]+\s[+\-]\d{4})\] "(\S+)\s+(.*?)\s+(\S+)" (\d{3}) (\S+)')

    def parse_logs(self):
        data = [] 
        
        try:
            with open(self.log_file_path, 'r') as file:
                for line in file:
                    line = line.strip()
                    if not line: continue
                    
                    match = self.log_pattern.match(line)
                    
                    if match:
                        log_entry = {
                            "ip": match.group(1),
                            "timestamp": match.group(2),
                            "method": match.group(3),
                            "url": match.group(4),
                            "protocol": match.group(5),
                            "status": match.group(6),
                            "size": match.group(7) 
                        }
                        data.append(log_entry)
            
            df = pd.DataFrame(data)
            
            # Data Type Cleaning
            # Convert size to integer (handle '-' or empty as 0)
            df['size'] = pd.to_numeric(df['size'], errors='coerce').fillna(0).astype(int)
            
            # Parse timestamp to datetime objects
            df['timestamp'] = pd.to_datetime(df['timestamp'], format='%d/%b/%Y:%H:%M:%S %z')

            # Convert status code to integer
            df['status'] = pd.to_numeric(df['status'], errors='coerce').fillna(0).astype(int)
            
            return df
            
        except FileNotFoundError:
            print(f"Error: File not found at {self.log_file_path}")
            return pd.DataFrame()

if __name__ == "__main__":
    ingestor = LogIngestor('logs_sample/access.log')
    df = ingestor.parse_logs()
    print(df.head())
    print(df.dtypes)