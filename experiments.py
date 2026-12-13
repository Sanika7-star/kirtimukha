"""Runs Steps 3-6: generate data, simulate, train GCN/GraphSAGE/GAT, baselines, unseen-org test, fine-tune, real college."""
import os, json, time, pickle, numpy as np, pandas as pd, torch
from netgen import make_network, college
from sim import simulate
import gnn
os.makedirs("data/networks",exist_ok=True); os.makedirs("results",exist_ok=True); os.makedirs("models",exist_ok=True)
RUNS=300; PER_ORG=8; ORGS=["college","company","bank","school","hospital"]

def pack(d,c,y,meta):
    X,A=gnn.features(d,c); return dict(dev=d,con=c,X=X,A=A,y=torch.tensor(y,dtype=torch.float32),meta=meta)

if os.path.exists("data/cache.pkl"): G=pickle.load(open("data/cache.pkl","rb"))
else:
    rng=np.random.default_rng(42); G=[]; t=time.time()
    for org in ORGS:
        for i in range(PER_ORG):
            d,c,m=make_network(org,rng); y,ef=simulate(d,c,RUNS,seed=int(rng.integers(1e9)))
            d["compromise_prob"]=y; c["attack_freq"]=ef; m["name"]=f"{org}_{i:03d}"; G.append((d,c,y,m))
            d.to_csv(f"data/networks/{m['name']}_devices.csv",index=False); c.to_csv(f"data/networks/{m['name']}_connections.csv",index=False)
    pickle.dump(G,open("data/cache.pkl","wb")); print("generated",len(G),"networks, sizes",min(len(g[0]) for g in G),"-",max(len(g[0]) for g in G),round(time.time()-t),"s")
D=[pack(*g) for g in G]
trainval=[g for g in D if g["meta"]["org"]!="hospital"]; test=[g for g in D if g["meta"]["org"]=="hospital"]
rng=np.random.default_rng(0); perm=rng.permutation(len(trainval)); va=[trainval[i] for i in perm[:6]]; tr=[trainval[i] for i in perm[6:]]
print("split by NETWORK: train",len(tr),"val",len(va),"test (unseen org = hospital)",len(test))

def agg(rows): return pd.DataFrame(rows).mean(numeric_only=True).round(3).to_dict()
def evaluate(scorefn,graphs): return agg([gnn.metrics(g["dev"],g["y"].numpy(),scorefn(g)) for g in graphs])

res={}; models={}
lr=gnn.fit_logreg(tr)
base={"LogReg (no graph)":lambda g:lr.predict_proba(g["X"].numpy())[:,1],
      "Betweenness":lambda g:gnn.score_betweenness(g["dev"],g["con"]),
      "Closest-to-Internet":lambda g:gnn.score_shortest(g["dev"],g["con"])}
for k,f in base.items(): res[k]={"seen-org (val)":evaluate(f,va),"unseen-org (hospital)":evaluate(f,test)}
for kind in ["gcn","sage","gat"]:
    t=time.time(); m=gnn.train(kind,tr,va); models[kind]=m; f=lambda g,m=m:gnn.predict(m,g["X"],g["A"])
    res[kind.upper()]={"seen-org (val)":evaluate(f,va),"unseen-org (hospital)":evaluate(f,test),"train_s":round(time.time()-t)}
    print(kind,res[kind.upper()],flush=True)

# Step 6b: fine-tune last layer on 3 hospital graphs, test on the other 5
ft_tr,ft_te=test[:3],test[3:]
for kind,m in models.items():
    before=evaluate(lambda g:gnn.predict(m,g["X"],g["A"]),ft_te); m2=gnn.finetune(m,ft_tr)
    after=evaluate(lambda g:gnn.predict(m2,g["X"],g["A"]),ft_te); res[kind.upper()]["finetune"]={"before":before,"after":after}
auc={k:v["unseen-org (hospital)"]["AUC"] for k,v in res.items() if k in("GCN","SAGE","GAT")}; best=max(auc,key=auc.get)
torch.save(dict(kind=best.lower(),state=models[best.lower()].state_dict(),fin=tr[0]["X"].shape[1],
                Xmean=torch.cat([g["X"] for g in tr]).mean(0),Xstd=torch.cat([g["X"] for g in tr]).std(0)+1e-3),"models/best.pt")

# Step 6c: REAL college network (labels = simulator => demonstration, not validation)
cres={}
for tag,kw in {"flat":dict(seg=False),"segmented":dict(seg=True)}.items():
    d,c=college(0,patch=.6,**kw); t=time.time(); y,_=simulate(d,c,RUNS,seed=1); ts=time.time()-t
    g=pack(d,c,y,{}); t=time.time(); p=gnn.predict(models[best.lower()],g["X"],g["A"]); tg=time.time()-t
    r={k:gnn.metrics(d,y,f(g)) for k,f in {**base,**{kk.upper():(lambda g,m=m:gnn.predict(m,g["X"],g["A"])) for kk,m in models.items()}}.items()}
    y20,_=simulate(d,c,20,seed=2); r["Simulator(20 runs)"]=gnn.metrics(d,y,y20)
    a=d.role.isin(gnn.ASSET)&(d.role=="critical_asset"); cres[tag]=dict(metrics=r,sim_seconds=round(ts,2),gnn_ms=round(tg*1000,1),
        mean_crit_asset_risk_sim=round(float(y[a.values].mean()),3))
    d["compromise_prob"]=y; d["gnn_score"]=p; d.to_csv(f"data/college_{tag}_devices.csv",index=False); c.to_csv(f"data/college_{tag}_connections.csv",index=False)
res["_real_college"]=cres; res["_best_model"]=best
json.dump(res,open("results/results.json","w"),indent=1,default=float)
rows=[]
for k,v in res.items():
    if k.startswith("_"): continue
    for s in ["seen-org (val)","unseen-org (hospital)"]: rows.append(dict(model=k,split=s,**v[s]))
pd.DataFrame(rows).to_csv("results/model_comparison.csv",index=False); print(pd.DataFrame(rows).to_string()); print("best",best)
print(json.dumps(cres,indent=1,default=float)[:1500])
