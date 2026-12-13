"""Tolerant loader: accepts almost any nodes/edges CSV, fills missing columns, reports what it did."""
import re, numpy as np, pandas as pd
from cves import POOL, pick_cve
from netgen import ROLES, OSES, PORT
AD={"device_id":["device_id","id","node_id","nodeid","node","device","deviceid","index"],
 "name":["name","hostname","host","label","device_name","node_name","title"],
 "role":["role","type","device_type","category","kind","node_type","class"],
 "zone":["zone","vlan","segment","subnet","location","group","department","area"],
 "os":["os","operating_system","platform"],"ip_address":["ip_address","ip","ipaddress","address"],
 "criticality":["criticality","importance","priority","asset_value","value"],
 "exposed_to_internet":["exposed_to_internet","exposed","internet_facing","public"],
 "patch_status":["patch_status","patched","patch"],"cve_id":["cve_id","cve","vulnerability"],
 "cvss":["cvss","cvss_score","severity_score"],"is_transit":["is_transit","transit"],"ip_type":["ip_type"],
 "attack_technique":["attack_technique","technique"]}
AC={"source":["source","src","from","u","source_id","node1","a","start","origin","source_name"],
 "target":["target","dst","to","v","target_id","node2","b","end","destination","target_name"],
 "port":["port"],"protocol":["protocol","proto"],"connection_type":["connection_type","link_type","type"],"fw_rule":["fw_rule","firewall","rule","acl"]}
CRIT={"entry_point":0,"gateway":3,"public_facing_service":6,"endpoint_low_priv":2,"endpoint_high_priv":5,"internal_service":6,"critical_asset":9,"control_plane":8}
SHORT={"fw","sw","rtr","db","dc","ad","ap","vpn","pc","atm","dns","emr","erp","siem","nms","wan","lan"}

def _rename(df,alias):
    df=df.copy(); df.columns=[str(c).strip().lower().replace(" ","_") for c in df.columns]; got={}
    for canon,als in alias.items():
        if canon in df.columns: got[canon]=canon; continue
        for a in als:
            if a in df.columns and a not in got.values(): df=df.rename(columns={a:canon}); got[canon]=a; break
    return df,got

def infer_role(text,deg=0):
    t=re.sub(r"([a-z])([A-Z])",r"\1 \2",str(text).strip()).lower()
    if t in ROLES: return t
    tok=set(re.split(r"[^a-z0-9]+",t)); has=lambda ws:any((w in tok) if w in SHORT else (w in t) for w in ws)
    if has(["internet","external","cloud","wan","outside"]): return "entry_point"
    if has(["monitor","backup","siem","nms","zabbix","management"]): return "control_plane"
    if has(["fw","sw","rtr","firewall","router","switch","gateway","access_point","accesspoint","hub","ap","wifi"]): return "gateway"
    if has(["web","dmz","mail","portal","proxy","vpn","lms","public"]): return "public_facing_service"
    if has(["database","db","erp","dc","domain","ad","records","finance","emr","auth","ldap","banking","core","critical"]): return "critical_asset"
    if has(["server","file","app","exam","library","storage","nas","print","service"]): return "internal_service"
    if has(["admin","faculty","staff","manager","doctor","teller","treasury","hr","office"]): return "endpoint_high_priv"
    return "gateway" if deg>=6 and not has(["pc","laptop","desktop","workstation","lab","student","host"]) else "endpoint_low_priv"

def normalize(dev,con,seed=0):
    """dev may be None (nodes are then derived from the edge list). Returns (dev, con, report)."""
    rng=np.random.default_rng(seed); rep=dict(provided=[],inferred=[],warnings=[],dropped=0)
    con,cg=_rename(con,AC)
    if "source" not in con or "target" not in con:
        if con.shape[1]>=2: c0,c1=con.columns[:2]; con=con.rename(columns={c0:"source",c1:"target"}); rep["warnings"].append(f"No source/target headers found - used the first two columns ('{c0}','{c1}').")
        else: raise ValueError("The edges file needs at least two columns (who connects to whom).")
    con["source"]=con.source.astype(str).str.strip(); con["target"]=con.target.astype(str).str.strip()
    if dev is None:
        names=pd.unique(pd.concat([con.source,con.target])); dev=pd.DataFrame({"name":names}); rep["warnings"].append("No nodes file: devices were derived from the edge list (roles inferred from names/degree).")
    dev,dg=_rename(dev,AD); dev=dev.reset_index(drop=True)
    for c in dg: rep["provided"].append(c)
    # ---- ids / names
    if "device_id" not in dev: dev["device_id"]=dev["name"].astype(str) if "name" in dev and dev["name"].is_unique else [f"D{i+1:04d}" for i in range(len(dev))]; rep["inferred"].append("device_id")
    dev["device_id"]=dev.device_id.astype(str).str.strip()
    if "name" not in dev: dev["name"]=dev.device_id; rep["inferred"].append("name")
    dev["name"]=dev["name"].astype(str)
    look={}
    for i,(a,b) in enumerate(zip(dev.device_id,dev["name"])): look.setdefault(a,i); look.setdefault(b,i)
    for i in range(len(dev)): look.setdefault(str(i),i)
    u=con.source.map(look); v=con.target.map(look); ok=u.notna()&v.notna()&(u!=v)
    rep["dropped"]=int((~ok).sum()); 
    if rep["dropped"]: rep["warnings"].append(f"{rep['dropped']} link(s) dropped (unknown device, or self-loop).")
    con=con[ok].reset_index(drop=True); u=u[ok].astype(int).values; v=v[ok].astype(int).values
    key=pd.Series([tuple(sorted(x)) for x in zip(u,v)]); dup=key.duplicated().values
    if dup.any(): rep["warnings"].append(f"{int(dup.sum())} duplicate link(s) merged."); con=con[~dup].reset_index(drop=True); u=u[~dup]; v=v[~dup]
    N=len(dev); deg=np.bincount(np.concatenate([u,v]),minlength=N)
    con["source"]=dev.device_id.values[u]; con["target"]=dev.device_id.values[v]
    # ---- roles etc.
    if "role" not in dev: dev["role"]=[infer_role(n,d) for n,d in zip(dev["name"],deg)]; rep["inferred"].append("role (from names + connections)")
    else: dev["role"]=[infer_role(r,d) for r,d in zip(dev.role,deg)]
    if "zone" not in dev: dev["zone"]="unknown"; rep["inferred"].append("zone")
    if "os" not in dev:
        dev["os"]=[("network" if r=="gateway" else "n/a" if r=="entry_point" else "linux" if re.search("linux|ubuntu|unix",n.lower()) or r in("critical_asset","control_plane","public_facing_service") else "windows") for r,n in zip(dev.role,dev["name"])]; rep["inferred"].append("os")
    dev["os"]=dev.os.astype(str).str.lower().map(lambda x:x if x in OSES else ("windows" if "win" in x else "linux" if "lin" in x or "unix" in x else "network" if x in("cisco","ios") else "windows"))
    if "criticality" in dev: dev["criticality"]=pd.to_numeric(dev.criticality,errors="coerce")
    if "criticality" not in dev or dev.criticality.isna().all(): dev["criticality"]=dev.role.map(CRIT); rep["inferred"].append("criticality (by role)")
    dev["criticality"]=dev.criticality.fillna(dev.role.map(CRIT)).clip(0,10)
    if "is_transit" not in dev: dev["is_transit"]=(dev.role=="gateway").astype(int); rep["inferred"].append("is_transit")
    dev["is_transit"]=pd.to_numeric(dev.is_transit,errors="coerce").fillna(0).astype(int)
    if "exposed_to_internet" not in dev: dev["exposed_to_internet"]=dev.role.isin(["public_facing_service","entry_point"]).astype(int); rep["inferred"].append("exposed_to_internet")
    dev["exposed_to_internet"]=pd.to_numeric(dev.exposed_to_internet,errors="coerce").fillna(0).astype(int)
    if "ip_type" not in dev: dev["ip_type"]=np.where(dev.exposed_to_internet==1,"public","private")
    if "ip_address" not in dev: dev["ip_address"]="n/a"
    # ---- entry point
    if not (dev.role=="entry_point").any():
        j=len(dev); tgt=np.where((dev.role=="public_facing_service")|(dev.exposed_to_internet==1))[0]
        if len(tgt)==0:
            g=np.where(dev.role=="gateway")[0]; tgt=[g[np.argmax(deg[g])]] if len(g) else [int(np.argmax(deg))]
        row={c:"" for c in dev.columns}; row.update(device_id=f"D{j+1:04d}" if f"D{j+1:04d}" not in set(dev.device_id) else "INET",name="Internet",role="entry_point",zone="external",os="n/a",criticality=0,is_transit=0,exposed_to_internet=1,ip_type="public",ip_address="n/a")
        dev=pd.concat([dev,pd.DataFrame([row])],ignore_index=True)
        extra=pd.DataFrame({"source":row["device_id"],"target":dev.device_id.values[list(tgt)]}); con=pd.concat([con,extra],ignore_index=True)
        rep["warnings"].append(f"No Internet/entry node: added one connected to {len(tgt)} exposed device(s)."); rep["inferred"].append("Internet entry node")
    # ---- vulnerabilities
    tag=lambda r:("net" if r.role=="gateway" else "web" if r.role=="public_facing_service" else "linux" if r.os=="linux" else "winsrv" if r.role in("internal_service","critical_asset","control_plane") else "win")
    cv=pd.to_numeric(dev["cvss"],errors="coerce") if "cvss" in dev else pd.Series(np.nan,index=dev.index)
    if "patch_status" in dev:
        ps=dev.patch_status.astype(str).str.lower().str.strip(); st=np.where(ps.isin(["patched","1","true","yes","y","up-to-date","uptodate"]),"patched",np.where(ps.isin(["unpatched","0","false","no","n","vulnerable","outdated"]),"unpatched","?"))
    elif cv.notna().any(): st=np.where(cv.fillna(0)>0,"unpatched","patched")
    else: st=np.array(["?"]*len(dev))
    cves=dev["cve_id"].astype(str).tolist() if "cve_id" in dev else [""]*len(dev); out=[]; est=0
    for i,r in enumerate(dev.itertuples()):
        if r.role=="entry_point": out.append(("n/a","",0.0,"")); continue
        s=st[i]; 
        if s=="?": s="patched" if rng.random()<.6 else "unpatched"; est+=1
        if s=="patched": out.append(("patched","",0.0,""))
        else:
            c=cves[i] if cves[i] not in("","nan","None") else ""; m=[x for x in POOL if x[0]==c]
            if m: x=m[0]
            else: x=pick_cve(rng,tag(r)) if np.isnan(cv.iloc[i]) or not c else (c,"",cv.iloc[i],"T1190",[]) 
            if not np.isnan(cv.iloc[i]) and cv.iloc[i]>0: out.append(("unpatched",x[0],float(cv.iloc[i]),x[3]))
            else: out.append(("unpatched",x[0],x[2],x[3]))
    dev["patch_status"],dev["cve_id"],dev["cvss"],dev["attack_technique"]=zip(*out)
    if est or "patch_status" not in dev.columns or "cvss" not in dg: rep["inferred"].append("patch status / CVE / CVSS (estimated from the real 26-CVE pool)")
    # ---- link columns
    fw=con["fw_rule"].astype(str).str.lower() if "fw_rule" in con else pd.Series("allow",index=con.index)
    con["fw_rule"]=np.where(fw.str.contains("restrict|deny|block|filter|acl|drop"),"restricted","allow")
    if "fw_rule" not in cg: rep["inferred"].append("fw_rule (all 'allow')")
    ri=dict(zip(dev.device_id,dev.role)); ti=con.target.map(ri); si=con.source.map(ri)
    pt=[PORT[b] if b not in("gateway","entry_point") else PORT.get(a,443) for a,b in zip(si,ti)]
    con["port"]=pd.to_numeric(con["port"],errors="coerce").fillna(pd.Series(pt,index=con.index)).astype(int) if "port" in con else pt
    if "port" not in cg: rep["inferred"].append("port")
    if "protocol" not in con: con["protocol"]=np.where(con.port.isin([80,443]),"https","tcp")
    if "connection_type" not in con: con["connection_type"]="wired"
    dev=dev[["device_id","name","role","zone","ip_type","ip_address","os","criticality","exposed_to_internet","patch_status","cve_id","cvss","attack_technique","is_transit"]]
    con=con[["source","target","protocol","port","connection_type","fw_rule"]]
    import networkx as nx; g=nx.Graph(); g.add_nodes_from(dev.device_id); g.add_edges_from(zip(con.source,con.target)); inet=dev.device_id[dev.role=="entry_point"].iloc[0]
    unreach=len(g)-len(nx.node_connected_component(g,inet))
    if unreach: rep["warnings"].append(f"{unreach} device(s) are not connected to the Internet entry node; they cannot be attacked in the model.")
    rep["inferred"]=list(dict.fromkeys(rep["inferred"])); return dev.reset_index(drop=True),con.reset_index(drop=True),rep
