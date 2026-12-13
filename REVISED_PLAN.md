# CyberShield - revised project plan (v2)

## What changed and why
1. **Honesty about data.** Every row now has `data_source` (college_sketch / team_info / assumed / added_by_us / to_confirm) and `vuln_source`. Result: 1,218 devices and 1,221 links (your "2,435 link rows" = each link stored in both directions).
2. **Gaps in the topology added as labelled assumptions** (`college_with_gaps_added_*`): Wi-Fi/BYOD, hostel, admin office, printers/CCTV, and a remote-admin VPN. These give realistic non-wired entry points, so the graph is no longer a pure star.
3. **Segmentation is now a first-class input.** `fw_rule = restricted` links multiply attack success by 0.4 and are an edge feature. The app and results compare flat vs VLAN-segmented college networks.
4. **Firewall success lowered to 0.35** (switches and routers stay 0.90) so the firewall is not a free hop.
5. **Better features:** hop-distance from the Internet, share of restricted links, public-IP flag. Patch rate and the segmentation flag are NOT features (no leakage). Split is by network.
6. **More baselines:** logistic regression (no graph), betweenness, closest-to-Internet, plus the simulator itself (20 runs) as a reference. Speed comparison added.
7. **Step 5 app:** upload tables, ranking, likely paths, graph, what-if (patch a device / block a link), out-of-distribution warning, simulator cross-check button.
8. **Step 6:** train on college/company/bank/school, test on hospital; fine-tune last layer on 3 hospital graphs; then the real college graph.
9. Fixed the stray "ATT&CK;" typos; CVSS values flagged "verify against NVD".

## Results (measured; hospital = unseen organisation; 8 test networks)
| Model | AUC | F1 | Top-5 asset overlap |
|---|---|---|---|
| Closest-to-Internet | 0.65 | 0.50 | 0.80 |
| Betweenness | 0.66 | 0.50 | 0.90 |
| Logistic regression (no graph) | 0.98 | 0.88 | 0.80 |
| GCN | 0.96 | 0.83 | 0.93 |
| GraphSAGE (best AUC among the GNNs, used by the app) | 0.97 | 0.85 | 0.88 |
| GAT | 0.96 | 0.84 | 0.95 |

Speed on the college graph (1,218 devices): simulator 300 runs = 0.23 s, GNN = about 9 ms (about 26x faster).
Segmentation what-if (simulator): mean risk of critical assets 0.185 (flat) -> 0.153 (segmented).

## What to tell your guide (important)
- GNNs beat the graph-only baselines by a large margin, but **do not beat the no-graph logistic regression**. In this simulator, risk depends mostly on each device's own weakness, so the graph adds little. This is a finding, not a failure: report it, and say a richer attacker (credential reuse, lateral-movement rules) would make graph structure matter more.
- Differences among GCN, SAGE and GAT are small (about 0.01 AUC, 8 test networks, one seed): do not claim a winner without more seeds.
- **Fine-tuning produced no recovery** because there was no accuracy drop to recover (hospital AUC 0.96 vs 0.98 on seen types). Report it as "transfers well within this simulator".
- Real-college results compare the GNN with the simulator, so they are a demonstration, not validation. Only about 13 assets, so Top-K is coarse.
- The simulator is already fast (0.23 s), so "GNN = speed" is a weak argument alone; the stronger one is instant what-if and scaling to larger networks.

## Still needs the college (ask in this order)
1. What is in the server room, and the off-campus link type. 2. Inter-VLAN reachability (can lab PCs reach ERP/DB?). 3. Any vulnerability scan (only with written permission). 4. Permission/NDA and anonymisation OK. 5. A short IT review of the model's top-10 devices (gives a real ground-truth check).
