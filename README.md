# KIRTIMUKHA
An Intelligent Graph-Based Cybersecurity Threat Detection and Attack Path Analysis System.
Like the Kirtimukha that guards a temple entrance, it guards the entry points and valuable assets of a digital network.

Run order (CPU only, about 5 minutes in total):
    pip install -r requirements.txt
    python experiments.py
    streamlit run app.py

Files: cves.py | netgen.py | sim.py | gnn.py | experiments.py | app.py

Data: data/college_*_devices.csv + connections.csv

## v3 additions
- loader.py
- test_datasets/
- app.py: dark SOC-style dashboard

## v4 UI
app.py is a dark glass dashboard. Font and emblem live in static/.