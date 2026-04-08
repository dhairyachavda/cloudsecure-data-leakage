# CloudSecure – Data Leakage Detection in Cloud

A Python-based project for detecting data leakage in a cloud-like environment using real-time file monitoring, risk scoring, and anomaly detection with a Streamlit dashboard.

## Features

- Real-time file monitoring using Watchdog
- Risk scoring based on sensitive data patterns in files
- Anomaly detection with Isolation Forest (scikit-learn)
- Interactive Streamlit dashboard for security alerts and analytics
- Demo script to auto-generate normal and sensitive files

## Tech Stack

- Python
- Streamlit
- pandas, numpy
- scikit-learn
- watchdog
- SQLite

## How to Run

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Start the dashboard
streamlit run data_leakage_dashboard.py

# 3. In another terminal, start the file monitor
python file_monitor.py

# 4. (Optional) Run the demo script to generate test files
python demo.py
```

## Project Goal

This project was created as a data mining / cloud security assignment to demonstrate how data leakage can be detected using monitoring + machine learning.