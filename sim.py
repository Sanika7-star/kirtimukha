"""Random multi-stage attacker. Produces labels: compromise_prob (per device), attack_freq (per link)."""
import numpy as np, heapq

def prep(dev, con):
    idx={d:i for i,d in enumerate(dev.device_id)}; N=len(dev)
    u=con.source.map(idx).values; v=con.target.map(idx).values
    emult=np.where(con.fw_rule=="restricted",.4,1.0); eb=con.port.isin([445,3389,22]).values*.05
    p=np.where(dev.is_transit==1,.9,np.where(dev.patch_status=="patched",.04,.15+.8*dev.cvss.values/10))
    p=np.where(dev.name.str.startswith("Firewall"),.35,p)+(dev.role=="endpoint_high_priv").values*.05
    adj=[[] for _ in range(N)]
    for e,(a,b) in enumerate(zip(u,v)): adj[a].append((b,e)); adj[b].append((a,e))
    nb=[np.array([x[0] for x in a],int) for a in adj]; ne=[np.array([x[1] for x in a],int) for a in adj]
    return dict(N=N,u=u,v=v,emult=emult,eb=eb,p=np.clip(p,0,.97),nb=nb,ne=ne,
                value=.5+dev.criticality.values/10,inet=int(np.where(dev.role=="entry_point")[0][0]),
                low=np.where(dev.role=="endpoint_low_priv")[0])

def simulate(dev, con, runs=200, seed=0, max_turns=150, detect=.02, phish=.25):
    P=prep(dev,con); rng=np.random.default_rng(seed); N=P["N"]; p=P["p"]
    nodehits=np.zeros(N); edgehits=np.zeros(len(con))
    for _ in range(runs):
        owned=np.zeros(N,bool); q=np.zeros(N); w=np.zeros(N); se=np.zeros(N,int)
        def own(a):
            owned[a]=True; w[a]=0; nb,ne=P["nb"][a],P["ne"][a]
            if len(nb)==0: return
            qn=np.minimum(.97,p[nb]*P["emult"][ne]+P["eb"][ne]); better=(qn>q[nb])&~owned[nb]
            q[nb[better]]=qn[better]; se[nb[better]]=ne[better]; w[nb[better]]=qn[better]*P["value"][nb[better]]
        own(P["inet"] if rng.random()>phish else int(rng.choice(P["low"])))
        for _t in range(max_turns):
            c=np.cumsum(w); tot=c[-1]
            if tot<=0: break
            b=int(np.searchsorted(c,rng.random()*tot))
            if rng.random()<q[b]: edgehits[se[b]]+=1; own(b)
            if rng.random()<detect: break
        nodehits+=owned
    return nodehits/runs, edgehits/runs

def best_path(dev, con, score, target, prob_edge=None):
    """Most likely path Internet -> target using node scores (works with simulator or GNN output)."""
    P=prep(dev,con); cost=-np.log(np.clip(score,1e-3,1)); src=P["inet"]
    dist={src:0.0}; prev={}; pq=[(0.0,src)]
    while pq:
        d0,a=heapq.heappop(pq)
        if a==target: break
        if d0>dist.get(a,1e9): continue
        for b in P["nb"][a]:
            nd=d0+cost[b]+.01
            if nd<dist.get(b,1e9): dist[b]=nd; prev[b]=a; heapq.heappush(pq,(nd,b))
    path=[target]
    while path[-1]!=src and path[-1] in prev: path.append(prev[path[-1]])
    return path[::-1]
