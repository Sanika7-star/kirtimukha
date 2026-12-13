# KIRTIMUKHA
An Intelligent Graph-Based Cybersecurity Threat Detection and Attack Path Analysis System.
Like the Kirtimukha that guards a temple entrance, it guards the entry points and valuable assets of a digital network.

Run order (CPU only, about 5 minutes in total):
    pip install -r requirements.txt
    python experiments.py      # Steps 3-6: generate 40 networks, simulate, train GCN/SAGE/GAT, baselines, hospital test, fine-tune, college
    streamlit run app.py       # Step 5: the app
Files: cves.py (26 real CVEs) | netgen.py (generator + real college topology) | sim.py (attacker) | gnn.py (features, models, metrics) | experiments.py | app.py
Data: data/college_*_devices.csv + connections.csv are in the Step-2 standard format. Column data_source says where each row came from:
college_sketch / team_info / assumed / added_by_us / to_confirm.  vuln_source = estimated for all CVEs (no scan yet).
To use REAL college data: replace devices.csv / connections.csv (same columns) and upload them in the app.

## v3 additions
- `loader.py`: accepts almost any nodes/edges CSV (column aliases, names or numeric ids in the edge list, optional nodes file, missing roles/OS/CVE/criticality inferred and reported in the "Data quality" tab).
- `test_datasets/`: 7 ready dataset pairs (`*_nodes.csv`, `*_edges.csv`) from complete to minimal. `python make_test_datasets.py` recreates them.
- `app.py`: dark SOC-style dashboard (overview graph, attack paths, asset risk, what-if + recommended patches, model benchmark, data quality).

## v4 UI
`app.py` is a dark glass dashboard. Font and emblem live in `static/` (served by `enableStaticServing` in `.streamlit/config.toml`). Needs streamlit 1.50 or newer.
