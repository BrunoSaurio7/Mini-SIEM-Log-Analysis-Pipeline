import matplotlib.pyplot as plt
import pandas as pd
import os

class LogVisualizer:
    def __init__(self, output_dir='report_output'):
        """
        Constructor: Defines where to save the images.
        """
        self.output_dir = output_dir
        # Create directory if it doesn't exist
        if not os.path.exists(self.output_dir):
            os.makedirs(self.output_dir)
        
        # Basic styling for plots
        plt.style.use('ggplot')

    def plot_attack_distribution(self, df):
        """
        Bar Chart: Number of attacks by type.
        """
        # Filter out normal traffic
        attacks = df[df['attack_type'] != 'Normal']
        
        if attacks.empty:
            print("No attacks to plot.")
            return

        # Count occurrences
        counts = attacks['attack_type'].value_counts()
        
        plt.figure(figsize=(10, 6))
        # Red color to indicate danger/alerts
        counts.plot(kind='bar', color='#d62728')
        
        plt.title('Distribution of Detected Threats')
        plt.xlabel('Attack Type')
        plt.ylabel('Frequency')
        plt.xticks(rotation=45)
        plt.tight_layout()
        
        # Save to disk
        filename = f"{self.output_dir}/attack_distribution.png"
        plt.savefig(filename)
        plt.close()
        print(f"Chart generated: {filename}")

    def plot_attacks_over_time(self, df):
        """
        Time Series: Attacks per hour.
        """
        attacks = df[df['attack_type'] != 'Normal'].copy()
        
        if attacks.empty:
            return

        # Index must be datetime for resampling
        attacks.set_index('timestamp', inplace=True)
        
        # Group by Hour ('H')
        attacks_per_hour = attacks.resample('h').size()
        
        plt.figure(figsize=(12, 6))
        attacks_per_hour.plot(kind='line', marker='o', linestyle='-', color='#ff7f0e', linewidth=2)
        
        plt.title('Attack Timeline (Events per Hour)')
        plt.xlabel('Event Time')
        plt.ylabel('Attempt Count')
        plt.grid(True)
        plt.tight_layout()
        
        filename = f"{self.output_dir}/attacks_timeline.png"
        plt.savefig(filename)
        plt.close()
        print(f"Chart generated: {filename}")

if __name__ == "__main__":
    import sys
    import os
    
    # 1. Setup path to import sibling modules
    sys.path.append(os.path.dirname(os.path.abspath(__file__)))
    from ingestor import LogIngestor
    from analyzer import LogAnalyzer

    # 2. Define paths relative to this script
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    log_path = os.path.join(base_dir, 'logs_sample', 'access.log')

    print("1. Ingesting data for visualization test...")
    if not os.path.exists(log_path):
        print(f"Error: Log file not found at {log_path}")
        sys.exit(1)

    ingestor = LogIngestor(log_path)
    df = ingestor.parse_logs()
    
    print("2. Analyzing data...")
    analyzer = LogAnalyzer()
    df_analyzed = analyzer.analyze(df)
    
    # 3. Test Visualization
    print("3. Generating test charts...")
    # We save to a temporary folder 'test_output' to keep things clean
    test_dir = os.path.join(base_dir, 'test_output')
    
    viz = LogVisualizer(output_dir=test_dir)
    viz.plot_attack_distribution(df_analyzed)
    viz.plot_attacks_over_time(df_analyzed)
    
    print(f"Test complete. Check the '{test_dir}' folder for PNG files.")