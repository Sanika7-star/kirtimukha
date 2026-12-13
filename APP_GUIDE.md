# CyberShield app guide: every tab explained

Start the app with `streamlit run app.py`. The sidebar (left) controls the data; the top row and six tabs show the results.

## Sidebar
**Data source**
- *Sample dataset*: pick one of the 7 ready test networks (start with `7_small_office_demo`).
- *Upload my files*: give an edges file (who connects to whom, required) and optionally a nodes file. Column names can be anything (`src/dst`, `from/to`, `node1/node2`...). Missing information is inferred (see the Data Quality tab).

**What-if simulation**
- *Patch devices*: pretend the chosen devices are fully patched.
- *Block links*: pretend the chosen links are cut by a firewall.
Everything on screen recomputes immediately with your changes.

## Top row: five summary cards
| Card | Meaning |
|---|---|
| Devices | Number of devices after loading |
| Connections | Number of links, and how many are firewall-restricted |
| Unpatched | Share of devices that carry a known CVE |
| High-risk devices | Devices with predicted compromise chance of 25% or more |
| Threat level | LOW / MODERATE / HIGH / CRITICAL, based on the average predicted risk of the critical assets (databases, domain controllers). If you use what-if, "was X" shows the original value |

A yellow warning appears if your network looks very different from the networks the model was trained on. Treat results as a rough guide then.

## Tab 1: OVERVIEW
- **Network graph**: every dot is a device. Bigger dot = more important device. Colour goes green, then amber, then red as predicted risk rises. Diamonds are critical assets. The cyan line is the most likely attack path to the asset chosen in the dropdown. Hover a dot for its details.
- **Gauge**: the critical-asset exposure as a percentage, coloured by threat level.
- **Top 10 devices to protect first**: highest predicted risk (entry point excluded).
- **Risk distribution**: how many devices fall at each risk level. A big bar near 0 with a few high bars is typical: a few devices carry most of the danger.
- **Average risk by role**: which kinds of device (gateway, endpoint, server...) are the most exposed on average.

## Tab 2: ATTACK PATHS
- A chain of devices per critical asset, from the Internet to the target. Chip colour shows risk: green below 25%, amber 25 to 50%, red 50% and above. Fewer hops with red chips means an easier attack.
- **Inspect a path**: table of every hop (role, zone, patch status, CVE, CVSS, ATT&CK technique, risk) and a line chart of the attacker's success chance along the path.
- **MITRE ATT&CK techniques**: the attack techniques linked to the CVEs on that path.
How the path is found: the shortest route that maximises the product of the model's per-device risk scores.

## Tab 3: ASSET RISK
- Full ranking table with before and after what-if risk. Filter by role or show only unpatched devices.
- **Download** button saves the ranking as CSV.
- **Risk by zone** bar chart: mean and maximum risk per zone or VLAN (shown when zone information exists).

## Tab 4: WHAT-IF & FIXES
- **Recommended fixes**: the app tries patching candidate devices one at a time, re-scores the network, and ranks them by how many percentage points of critical-asset exposure they remove. Candidates are unpatched devices on attack paths plus the riskiest others. *Apply top-3 recommendations* fills the sidebar patch list for you.
- **Before vs after chart**: exposure of the original network against your what-if version. Use it to show that patching or segmentation helps.
- **Cross-check with simulator**: runs the attacker simulator (300 runs) on the current network and compares it with the model (AUC, F1, top-5 overlap, Spearman correlation). High agreement means the model imitates the simulator well.

## Tab 5: MODEL BENCHMARK
Bar chart of GCN, GraphSAGE and GAT against the baselines (logistic regression, betweenness, closest-to-Internet), on a seen organisation type or the unseen one (hospital). Metrics: AUC (ranking quality), F1 (right devices flagged), TopK (overlap of the 5 riskiest assets). The note under the chart states the honest conclusion: the GNNs beat graph-only heuristics but match the no-graph model in this simulator.

## Tab 6: DATA QUALITY
- **Provided** columns came from your files; **Inferred** ones were filled in by CyberShield (roles from names, OS, criticality, patch status and CVEs from the 26-CVE pool, ports, firewall rules).
- Warnings list dropped links, merged duplicates, an added Internet node, and devices that cannot be reached.
- Tables preview the standardised result; two buttons download `devices.csv` and `connections.csv` in the project's standard format.

## Reading the results correctly
- Risk scores are model estimates trained on simulated attacks, not measured real-world probabilities. Use them to rank and compare, not as absolute numbers.
- Inferred values are assumptions. The more real data you provide (roles, criticality, vulnerability scans, firewall rules), the more meaningful the output.
