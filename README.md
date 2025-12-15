# Mini-SIEM-Log-Analysis-Pipeline
A system that ingests simulated logs, normalizes them, and searches for attack patterns using regular expressions.
A lightweight **Security Information and Event Management (SIEM)** system that automates the detection of cyber threats in server logs. This project works as a data processing pipeline: it ingests raw **Apache/Linux access logs**, normalizes them into a structured dataset, and applies **logic-based detections** to identify malicious activity.

The primary objective of this project is to bridge the gap between **Data Engineering** and **Cybersecurity**, demonstrating how Python and data analysis libraries can transform raw telemetry into actionable threat intelligence.

---

## Key Features

- **Automated Log Ingestion:** Parses Apache Common Log Format using advanced **Regex** and loads results into **Pandas DataFrames**.
- **Signature-Based Detection:** Detects known patterns such as **SQL Injection (SQLi)**, **Cross-Site Scripting (XSS)**, and **Path Traversal / LFI** via regex matching.
- **Behavioral Anomaly Detection:** Identifies **Brute Force** behavior by correlating high-frequency authentication failures (**HTTP 401**) from the same IP.
- **Data Visualization:** Produces charts (attack distribution and timelines) using **Matplotlib**.
- **Automated Reporting:** Runs the complete pipeline and generates a professional **PDF report** with findings and evidence.

---

## Technical Architecture

The system follows a modular Object-Oriented design with four main components:

1. **Ingestor (`src/ingestor.py`)**
   - ETL layer: log parsing, data cleansing, type casting, and timestamp conversion for time-series analysis.

2. **Analyzer (`src/analyzer.py`)**
   - Detection engine: applies signature dictionaries and heuristic algorithms to flag malicious activity.

3. **Visualizer (`src/visualizer.py`)**
   - Charting module: creates plots to help quickly identify trends and traffic spikes.

4. **Orchestrator (`src/main.py`)**
   - Entry point: coordinates modules, manages the pipeline, and compiles the final PDF report.

---

## Supported Detection Capabilities

Currently configured to detect:

- **SQL Injection (SQLi):** query manipulation attempts (e.g., `UNION SELECT`, `OR 1=1`)
- **Path Traversal (LFI):** attempts to access restricted system files (e.g., `/etc/passwd`)
- **Cross-Site Scripting (XSS):** injection of malicious scripts into web parameters
- **Brute Force Attacks:** high-volume login attempts indicating credential stuffing or password guessing

---

## Project Structure

```text
/mini-siem
│── /logs_sample           # Storage for raw server logs
│── /report_output         # Output directory for charts and the final PDF report
│── /src
│   │── __init__.py
│   │── ingestor.py        # Data cleaning and regex parsing module
│   │── analyzer.py        # Threat detection logic and signature database
│   │── visualizer.py      # Graph generation using Matplotlib
│   └── main.py            # Pipeline orchestrator
│── generate_logs.py       # Script to generate synthetic traffic for testing
│── requirements.txt       # Project dependencies
└── README.md
```

---

## Installation and Usage

### Prerequisites
- **Python 3.10+**
- Virtual environment (recommended)

### Setup Instructions

1) Clone the repository:
```bash
git clone https://github.com/your-username/Mini-SIEM.git
cd Mini-SIEM
```

2) Create and activate a virtual environment:
```bash
python -m venv venv

# Windows:
.\venv\Scripts\activate

# Linux/Mac:
source venv/bin/activate
```

3) Install dependencies:
```bash
pip install -r requirements.txt
```

---

## Running the Pipeline

### (Optional) Generate synthetic data
If you want to test the system with a large volume of simulated traffic, run:
```bash
python generate_logs.py
```
This creates a robust access log file with **1000+ entries**, including simulated attacks.

### Execute the main analysis pipeline
```bash
python src/main.py
```

### View the Report
Upon successful execution, the system generates the final PDF report inside:
- `report_output/` (charts + PDF)

---

## Future Improvements

- Integration with live log streams for real-time monitoring
- Implementation of machine learning models (e.g., **Isolation Forest**) for anomaly detection beyond static thresholds
- Support for additional log formats (**Nginx**, **JSON**, **Syslog**)

---

## Author

**Daniel Perez Vargas**  
Computer Engineering Student | Aspiring Cybersecurity Specialist