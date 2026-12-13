"""Network generator + the real college topology -> standard devices.csv / connections.csv"""
import numpy as np, pandas as pd
from cves import pick_cve
ROLES = ["entry_point","gateway","public_facing_service","endpoint_low_priv",
         "endpoint_high_priv","internal_service","critical_asset","control_plane"]
OSES = ["windows","linux","network","embedded","n/a"]
PORT = {"endpoint_low_priv":445,"endpoint_high_priv":3389,"public_facing_service":443,
        "internal_service":445,"critical_asset":1433,"control_plane":22,"gateway":443,"entry_point":443}

class Net:
    def __init__(s): s.d=[]; s.l=[]
    def add(s,name,role,zone,os_,crit,src="generated",exposed=0,transit=0,ip="private"):
        s.d.append(dict(device_id=f"D{len(s.d)+1:04d}",name=name,role=role,zone=zone,ip_type=ip,os=os_,
                        criticality=crit,exposed_to_internet=exposed,is_transit=transit,data_source=src))
        return len(s.d)-1
    def link(s,a,b,ctype="wired",fw="allow",src="assumed"):
        s.l.append(dict(a=a,b=b,connection_type=ctype,fw_rule=fw,data_source=src))

def finalize(n, rng, patch):
    d = pd.DataFrame(n.d); L = pd.DataFrame(n.l)
    ids = d.device_id.values
    con = pd.DataFrame(dict(source=ids[L.a], target=ids[L.b], connection_type=L.connection_type,
                            fw_rule=L.fw_rule, data_source=L.data_source))
    def port(r):
        a,b = d.iloc[L.a[r]], d.iloc[L.b[r]]
        x = b if (b.is_transit==0 and b.role!="entry_point") else a
        return PORT[x.role]
    con["port"] = [port(i) for i in range(len(con))]
    con["protocol"] = np.where(con.port.isin([443,80]),"https","tcp")
    con.loc[con.connection_type=="wan","protocol"]="ip"
    ips=[]; c=[0,0]
    for r in d.itertuples():
        if r.ip_type=="public": c[0]+=1; ips.append(f"203.0.113.{c[0]%250+1}")
        else: c[1]+=1; ips.append(f"10.{abs(hash(r.zone))%200}.{(c[1]//250)%250}.{c[1]%250+1}")
    d["ip_address"]=ips
    st,cv,cs,te,sv=[],[],[],[],[]
    for r in d.itertuples():
        if r.role=="entry_point": st.append("n/a");cv.append("");cs.append(0.0);te.append("");sv.append("n/a");continue
        pp = min(1,patch+.15) if r.is_transit else patch
        if r.os=="embedded": pp*=.5
        if rng.random()<pp: st.append("patched");cv.append("");cs.append(0.0);te.append("");sv.append("estimated");continue
        tag = ("net" if r.role=="gateway" else "web" if r.role=="public_facing_service" else
               "linux" if r.os=="linux" else "winsrv" if r.role in("internal_service","critical_asset","control_plane") else "win")
        x=pick_cve(rng,tag); st.append("unpatched");cv.append(x[0]);cs.append(x[2]);te.append(x[3]);sv.append("estimated")
    d["patch_status"]=st; d["cve_id"]=cv; d["cvss"]=cs; d["attack_technique"]=te; d["vuln_source"]=sv
    return d, con

def build(spec, rng, seg=False, patch=.6):
    n=Net(); S=spec.get("src","generated")
    inet=n.add("Internet","entry_point","external","n/a",0,S,1,0,"public")
    er=n.add("EdgeRouter","gateway","perimeter","network",3,S,1,1,"public")
    fw=n.add("Firewall","gateway","perimeter","network",4,S,0,1)
    core=n.add("CoreSwitch","gateway","core","network",5,S,0,1)
    n.link(inet,er,"wan",src=S); n.link(er,fw,src=S); n.link(fw,core,src=S)
    dmz=n.add("DMZ-Switch","gateway","dmz","network",3,"assumed",0,1); n.link(fw,dmz)
    sr=n.add("ServerRoom-Switch","gateway","server_room","network",4,"assumed",0,1)
    n.link(core,sr,fw="restricted" if seg else "allow")
    srv={}
    for nm,role,crit,os_,zone,*s in spec["servers"]:
        src=s[0] if s else "assumed"
        if zone=="dmz": v=n.add(nm,role,"dmz",os_,crit,src,1,0,"public"); n.link(dmz,v)
        else: v=n.add(nm,role,"server_room",os_,crit,src); n.link(sr,v)
        srv[nm]=v
    mon=[v for k,v in srv.items() if k.startswith("Monitoring")]
    if mon:
        n.link(core,mon[0],"management")
        for k,v in srv.items():
            if v!=mon[0] and n.d[v]["zone"]=="server_room": n.link(mon[0],v,"management")
    wings={}; endpoints=[]; admins=[]
    for u in spec["units"]:
        w=u.get("wing",0); src=u.get("src","generated")
        if w not in wings:
            ws=n.add(f"WingSwitch-{w}","gateway",f"wing_{w}","network",3,src,0,1); n.link(core,ws,src=u.get("wsrc","assumed")); wings[w]=ws
        per=u.get("per",48); k=int(np.ceil(u["n"]/per)); counts=np.array_split(np.arange(u["n"]),k)
        for si,cn in enumerate(counts):
            sw=n.add(f"{u['zone']}-Switch{si+1}","gateway",u["zone"],"network",2,src,0,1); n.link(wings[w],sw,src=src)
            for j in cn:
                os_=u.get("os") or ("windows" if rng.random()<.85 else "linux")
                p=n.add(f"{u['zone']}-PC{j+1}" if u["role"].startswith("endpoint") else f"{u['zone']}-Dev{j+1}",u["role"],u["zone"],os_,
                        5 if u["role"]=="endpoint_high_priv" else 2,src,ip="public" if u["role"]=="endpoint_high_priv" and spec.get("pubadmin") else "private")
                n.link(sw,p,src=src); (admins if u["role"]=="endpoint_high_priv" else endpoints).append(p)
        for nm,role,crit,os_ in u.get("srv",[]):
            v=n.add(nm,role,u["zone"],os_,crit,src); n.link(sw,v,src=src)
    if rng.random()<spec.get("vpn_p",.3) and (admins or endpoints):
        n.link(int(rng.choice(admins or endpoints)),sr,"vpn","allow")
    web=[v for k,v in srv.items() if n.d[v]["zone"]=="dmz"]
    db=[v for v in srv.values() if n.d[v]["role"]=="critical_asset"]
    if web and db and rng.random()<spec.get("wb_p",.3): n.link(web[0],db[0],"wired","allow")
    for e in spec.get("extra_links",[]): n.link(*e)
    if spec.get("offcampus"): oc=n.add("OffCampus","gateway","offcampus","network",3,"to_confirm",0,1); n.link(core,oc,"vpn","restricted","to_confirm")
    return finalize(n,rng,patch)

# ---------------- 5 organisation templates ----------------
def spec_for(org,rng,sc):
    r=lambda a,b:int(rng.integers(a,b+1)); z=lambda a,b:max(3,int(r(a,b)*sc)); U=[]
    if org=="college":
        W=r(2,5)
        for w in range(W):
            for i in range(r(3,8)): U.append(dict(zone=f"lab{w}{i}",role="endpoint_low_priv",n=z(15,40),per=99,wing=w))
            U.append(dict(zone=f"faculty{w}",role="endpoint_high_priv",n=z(6,12),wing=w))
        S=[("ERP-Server","internal_service",7,"windows","sr"),("StudentRecords-DB","critical_asset",10,"linux","sr"),
           ("AuthServer-DC","critical_asset",9,"windows","sr"),("Monitoring-Server","control_plane",8,"linux","sr"),
           ("Web-Server","public_facing_service",6,"linux","dmz"),("LMS-Server","public_facing_service",5,"linux","dmz")]
    elif org=="hospital":
        for i in range(r(4,12)): U.append(dict(zone=f"ward{i}",role="endpoint_low_priv",n=z(8,20),wing=i%3))
        U.append(dict(zone="doctors",role="endpoint_high_priv",n=z(5,12),wing=0))
        U.append(dict(zone="medical",role="endpoint_low_priv",n=z(4,15),os="embedded",wing=1))
        S=[("EMR-DB","critical_asset",10,"linux","sr"),("PACS-Server","internal_service",8,"linux","sr"),
           ("Pharmacy-Server","internal_service",7,"windows","sr"),("AuthServer-DC","critical_asset",9,"windows","sr"),
           ("Monitoring-Server","control_plane",8,"linux","sr"),("Patient-Portal","public_facing_service",6,"linux","dmz")]
    elif org=="company":
        for i in range(r(4,12)): U.append(dict(zone=f"dept{i}",role="endpoint_low_priv",n=z(10,35),wing=i%3))
        U.append(dict(zone="admin",role="endpoint_high_priv",n=z(5,12),wing=0))
        S=[("Finance-DB","critical_asset",10,"linux","sr"),("ERP-Server","internal_service",8,"windows","sr"),
           ("File-Server","internal_service",7,"windows","sr"),("AuthServer-DC","critical_asset",9,"windows","sr"),
           ("Backup-Server","control_plane",8,"linux","sr"),("Monitoring-Server","control_plane",8,"linux","sr"),
           ("Mail-Server","public_facing_service",6,"windows","dmz"),("Web-Server","public_facing_service",5,"linux","dmz")]
    elif org=="bank":
        for i in range(r(3,9)): U.append(dict(zone=f"branch{i}",role="endpoint_low_priv",n=z(6,18),wing=i%3))
        U.append(dict(zone="atm",role="endpoint_low_priv",n=z(5,25),os="embedded",wing=3))
        U.append(dict(zone="treasury",role="endpoint_high_priv",n=z(4,10),wing=0))
        S=[("CoreBanking-DB","critical_asset",10,"linux","sr"),("CardSwitch","critical_asset",10,"linux","sr"),
           ("AuthServer-DC","critical_asset",9,"windows","sr"),("Backup-Server","control_plane",8,"linux","sr"),
           ("Monitoring-Server","control_plane",8,"linux","sr"),("WebBanking","public_facing_service",7,"linux","dmz")]
    else:
        for i in range(r(2,5)): U.append(dict(zone=f"lab{i}",role="endpoint_low_priv",n=z(10,30),wing=0))
        U.append(dict(zone="staff",role="endpoint_high_priv",n=z(5,12),wing=0))
        S=[("RecordsServer","critical_asset",10,"linux","sr"),("AuthServer-DC","internal_service",8,"windows","sr"),
           ("Monitoring-Server","control_plane",7,"linux","sr"),("Web-Server","public_facing_service",5,"linux","dmz")]
    S=[(a,b,c,d,"dmz" if e=="dmz" else "sr") for a,b,c,d,e in S]
    return dict(units=U,servers=S,vpn_p=.4,wb_p=.4,pubadmin=True)

def make_network(org,rng):
    sc=float(rng.uniform(.5,2.5))
    while True:
        seg=bool(rng.random()<.5); patch=float(rng.uniform(.3,.9))
        d,c=build(spec_for(org,rng,sc),rng,seg,patch)
        if len(d)<=1300: return d,c,dict(org=org,seg=seg,patch=round(patch,2))
        sc*=.7

# ---------------- the real college topology (from the sketch + team info) ----------------
def college_spec(extras=False):
    G,T,A="college_sketch","team_info","assumed"
    wings=[("H",7,227,10,"college_sketch"),("E",8,268,10,A),("E-Ext",6,188,8,A),("A",8,266,10,A),("D",4,125,8,A)]
    U=[]
    for w,labs,pcs,fac,_ in wings:
        for i,c in enumerate(np.array_split(np.arange(pcs),labs)):
            U.append(dict(zone=f"{w}-lab{i+1}",role="endpoint_low_priv",n=len(c),per=999,wing=w,src=A,wsrc=G))
        U.append(dict(zone=f"{w}-faculty",role="endpoint_high_priv",n=fac,wing=w,src=A,wsrc=G))
    U.append(dict(zone="D-Exam",role="endpoint_low_priv",n=8,wing="D",src=G,srv=[("Exam-Server","internal_service",8,"windows")]))
    U.append(dict(zone="D-Library",role="endpoint_low_priv",n=20,wing="D",src=T,srv=[("Library-Server","internal_service",5,"linux")]))
    U.append(dict(zone="D-CRPC",role="endpoint_low_priv",n=10,wing="D",src=T))
    S=[("Web-Server","public_facing_service",6,"linux","dmz",A),("ERP-Server","internal_service",7,"windows","sr",A),
       ("StudentRecords-DB","critical_asset",10,"linux","sr",A),("AuthServer-DC","critical_asset",9,"windows","sr",A),
       ("Monitoring-Server","control_plane",8,"linux","sr",A)]
    sp=dict(units=U,servers=S,vpn_p=0,wb_p=0,offcampus=True,src=G,pubadmin=False)
    if extras:   # gaps in the college sketch that we add as clearly-labelled assumptions
        X="added_by_us"
        U.append(dict(zone="WiFi-BYOD",role="endpoint_low_priv",n=120,per=40,wing="WiFi",src=X,os="embedded"))
        U.append(dict(zone="Hostel",role="endpoint_low_priv",n=60,per=30,wing="Hostel",src=X))
        U.append(dict(zone="AdminOffice",role="endpoint_high_priv",n=8,wing="Admin",src=X))
        U.append(dict(zone="Printers-CCTV",role="endpoint_low_priv",n=18,per=18,wing="IoT",src=X,os="embedded"))
        sp["vpn_p"]=1.0
    return sp

def college(seed=0, seg=False, patch=.6, extras=False):
    rng=np.random.default_rng(seed); return build(college_spec(extras),rng,seg,patch)
