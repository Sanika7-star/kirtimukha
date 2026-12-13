"""Creates test_datasets/*  (pairs  <name>_nodes.csv / <name>_edges.csv) with different levels of missing information."""
import os, pandas as pd, numpy as np
os.makedirs("test_datasets",exist_ok=True); R=lambda p:pd.read_csv(p,keep_default_na=False)
def save(name,n,e): n.to_csv(f"test_datasets/{name}_nodes.csv",index=False); e.to_csv(f"test_datasets/{name}_edges.csv",index=False); print(name,len(n) if n is not None else "-",len(e))
WORD={"entry_point":"Cloud","gateway":"Switch/Router","public_facing_service":"Web Server","endpoint_low_priv":"PC","endpoint_high_priv":"Admin Workstation","internal_service":"Server","critical_asset":"Database","control_plane":"Monitoring"}
# 1 complete standard format (full college topology incl. Wi-Fi/hostel/IoT gaps)
save("1_college_full_standard",R("data/college_with_gaps_added_devices.csv"),R("data/college_with_gaps_added_connections.csv"))
# 2 complete hospital & company (different organisation types)
for k,pat in [("2_hospital_full_standard","hospital_003"),("3_company_full_standard","company_002")]:
    save(k,R(f"data/networks/{pat}_devices.csv").drop(columns=["compromise_prob"]),R(f"data/networks/{pat}_connections.csv").drop(columns=["attack_freq"]))
# 4 bank: different column names, numeric ids, no CVE/patch/criticality info
d=R("data/networks/bank_001_devices.csv"); c=R("data/networks/bank_001_connections.csv"); m={x:i for i,x in enumerate(d.device_id)}
save("4_bank_alias_columns_no_vuln",pd.DataFrame({"node_id":range(len(d)),"hostname":d.name,"type":d.role.map(WORD),"vlan":d.zone}),
     pd.DataFrame({"node1":c.source.map(m),"node2":c.target.map(m),"proto":c.protocol}))
# 5 school: ONLY id,label + src,dst  (minimum possible)
d=R("data/networks/school_002_devices.csv"); c=R("data/networks/school_002_connections.csv"); m={x:i for i,x in enumerate(d.device_id)}
save("5_school_minimal_ids_only",pd.DataFrame({"id":range(len(d)),"label":d.name}),pd.DataFrame({"src":c.source.map(m),"dst":c.target.map(m)}))
# 6 edges only (no nodes file): devices derived from link names
d=R("data/networks/company_005_devices.csv"); c=R("data/networks/company_005_connections.csv"); nm=dict(zip(d.device_id,d.name+"_"+d.device_id.str[1:]))
e=pd.DataFrame({"from":c.source.map(nm),"to":c.target.map(nm)}); save("6_company_edges_only",None,e) if False else (e.to_csv("test_datasets/6_company_edges_only_edges.csv",index=False),print("6_company_edges_only",len(e)))
# 7 hand-made small office (readable demo: 22 devices)
rows=[("Internet","Cloud"),("Edge-Router","Router"),("Firewall","Firewall"),("Core-Switch","Switch"),("DMZ-Switch","Switch"),("Web-Server","Web Server"),("Mail-Server","Mail Server"),
 ("Server-Switch","Switch"),("ERP-Server","Server"),("Finance-DB","Database"),("AD-DC","Domain Controller"),("Backup-Server","Backup"),("Staff-Switch","Switch"),("Admin-PC1","Admin"),("Admin-PC2","Admin"),
 ("PC-1","PC"),("PC-2","PC"),("PC-3","PC"),("PC-4","PC"),("Guest-WiFi-AP","Access Point"),("Phone-1","PC"),("Printer-1","Printer")]
n=pd.DataFrame(rows,columns=["name","type"]); n["cvss"]=[0,0,5.3,0,0,9.8,9.8,0,8.1,0,10.0,0,0,0,7.8,0,8.8,0,0,7.5,0,0]
E=[("Internet","Edge-Router"),("Edge-Router","Firewall"),("Firewall","Core-Switch"),("Firewall","DMZ-Switch"),("DMZ-Switch","Web-Server"),("DMZ-Switch","Mail-Server"),("Core-Switch","Server-Switch"),
 ("Server-Switch","ERP-Server"),("Server-Switch","Finance-DB"),("Server-Switch","AD-DC"),("Server-Switch","Backup-Server"),("Core-Switch","Staff-Switch"),("Staff-Switch","Admin-PC1"),("Staff-Switch","Admin-PC2"),
 ("Staff-Switch","PC-1"),("Staff-Switch","PC-2"),("Staff-Switch","PC-3"),("Staff-Switch","PC-4"),("Core-Switch","Guest-WiFi-AP"),("Guest-WiFi-AP","Phone-1"),("Staff-Switch","Printer-1"),("Web-Server","Finance-DB")]
save("7_small_office_demo",n,pd.DataFrame(E,columns=["source","target"]))
