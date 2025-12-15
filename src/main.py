import sys
import os
import pandas as pd
from fpdf import FPDF
from datetime import datetime

# Import local modules
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from ingestor import LogIngestor
from analyzer import LogAnalyzer
from visualizer import LogVisualizer

# Path Configuration
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG_FILE = os.path.join(BASE_DIR, 'logs_sample', 'access.log')
OUTPUT_DIR = os.path.join(BASE_DIR, 'report_output') 

class CyberSecurityReport(FPDF):
    """
    Class to generate a PDF with professional headers and footers.
    """
    def header(self):
        self.set_font('Arial', 'B', 15)
        self.cell(0, 10, 'Threat Analysis Report - Mini SIEM', 0, 1, 'C')
        self.ln(10)

    def footer(self):
        self.set_y(-15)
        self.set_font('Arial', 'I', 8)
        self.cell(0, 10, f'Page {self.page_no()}', 0, 0, 'C')

    def chapter_title(self, title):
        self.set_font('Arial', 'B', 12)
        self.set_fill_color(200, 220, 255)
        self.cell(0, 10, title, 0, 1, 'L', 1)
        self.ln(4)

    def chapter_body(self, body):
        self.set_font('Arial', '', 11)
        self.multi_cell(0, 10, body)
        self.ln()

def run_pipeline():
    print("Starting Mini-SIEM Pipeline...")
    
    # 1. INGESTION
    print(f"[*] Reading logs from: {LOG_FILE}")
    ingestor = LogIngestor(LOG_FILE)
    df = ingestor.parse_logs()
    print(f"    -> Ingested {len(df)} records.")

    # 2. ANALYSIS
    print("[*] Looking for attack patterns...")
    analyzer = LogAnalyzer()
    df_analyzed = analyzer.analyze(df)
    
    # Filter attacks for statistics
    attacks = df_analyzed[df_analyzed['attack_type'] != 'Normal']
    print(f"    -> Threats detected: {len(attacks)}")

    # 3. VISUALIZATION
    print("[*] Generating charts...")
    viz = LogVisualizer(OUTPUT_DIR)
    viz.plot_attack_distribution(df_analyzed)
    viz.plot_attacks_over_time(df_analyzed)
    print(f"    -> Charts saved to {OUTPUT_DIR}")

    # 4. REPORTING (PDF)
    print("[*] Generating PDF report...")
    generate_pdf(df_analyzed, attacks)
    print("Process finished successfully.")

def generate_pdf(df_all, df_attacks):
    pdf = CyberSecurityReport()
    pdf.add_page()
    
    # Executive Summary
    pdf.chapter_title("1. Executive Summary")
    total_req = len(df_all)
    total_attacks = len(df_attacks)
    percent = (total_attacks / total_req) * 100 if total_req > 0 else 0
    
    summary_text = (
        f"Analysis Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
        f"Total events processed: {total_req}\n"
        f"Total threats detected: {total_attacks}\n"
        f"Malicious traffic rate: {percent:.2f}%"
    )
    pdf.chapter_body(summary_text)

    # Detailed Table of Top Attacking IPs
    pdf.chapter_title("2. Top Attacking IPs")
    if not df_attacks.empty:
        top_ips = df_attacks['ip'].value_counts().head(5)
        pdf.set_font('Courier', '', 10)
        pdf.cell(100, 10, "Source IP", 1)
        pdf.cell(50, 10, "Attempts", 1)
        pdf.ln()
        
        for ip, count in top_ips.items():
            pdf.cell(100, 10, str(ip), 1)
            pdf.cell(50, 10, str(count), 1)
            pdf.ln()
    else:
        pdf.chapter_body("No threats detected in this period.")
    
    pdf.ln(10)

    # Inserting Charts
    pdf.chapter_title("3. Visual Evidence")
    
    # Chart 1
    img1_path = os.path.join(OUTPUT_DIR, 'attack_distribution.png')
    if os.path.exists(img1_path):
        pdf.image(img1_path, w=170)
        pdf.ln(5)
    
    # Chart 2
    pdf.add_page()
    pdf.chapter_title("3.1 Attack Timeline")
    img2_path = os.path.join(OUTPUT_DIR, 'attacks_timeline.png')
    if os.path.exists(img2_path):
        pdf.image(img2_path, w=170)

    # Save
    output_path = os.path.join(BASE_DIR, 'report_output.pdf')
    pdf.output(output_path)
    print(f"    -> Report generated: {output_path}")

if __name__ == "__main__":
    try:
        run_pipeline()
    except Exception as e:
        print(f"Critical error in pipeline: {e}")