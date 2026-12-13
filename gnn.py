"""Features, 3 dense GNNs (GCN / GraphSAGE / GAT), baselines, metrics."""
import numpy as np, torch, torch.nn as nn, torch.nn.functional as F, networkx as nx
from scipy.stats import spearmanr
from sklearn.metrics import roc_auc_score, f1_score
from sklearn.linear_model import LogisticRegression
from netgen import ROLES, OSES
torch.set_num_threads(1)
ASSET=["critical_asset","internal_service","control_plane","public_facing_service"]

def graph_arrays(dev,con):
    idx={d:i for i,d in enumerate(dev.device_id)}; N=len(dev)
    u=con.source.map(idx).values; v=con.target.map(idx).values
    w=np.where(con.fw_rule=="restricted",.4,1.0)
    A=np.zeros((N,N),np.float32); A[u,v]=w; A[v,u]=w
    return A

def features(dev,con):
    """Node features. NOTE: simulator parameters (patch rate, seg flag) are NOT features - only per-device facts."""
    A=graph_arrays(dev,con); N=len(dev); B=(A>0)
    g=nx.from_numpy_array(B.astype(int)); inet=int(np.where(dev.role=="entry_point")[0][0])
    dist=np.full(N,15.0)
    for k,x in nx.single_source_shortest_path_length(g,inet).items(): dist[k]=x
    X=np.column_stack([
        np.eye(len(ROLES))[dev.role.map(ROLES.index)], np.eye(len(OSES))[dev.os.map(OSES.index)],
        dev.criticality/10, dev.exposed_to_internet, dev.cvss/10, (dev.patch_status=="patched").astype(float),
        dev.is_transit, np.log1p(B.sum(1))/5, dist/10,
        (A*(A<1)).sum(1)/np.maximum(B.sum(1),1)*2.5,    # share of firewall-restricted links
        (dev.ip_type=="public").astype(float)]).astype(np.float32)
    return torch.tensor(X),torch.tensor(A)

class Layer(nn.Module):
    def __init__(s,kind,i,o,heads=2):
        super().__init__(); s.kind=kind; s.heads=heads
        if kind=="gcn": s.W=nn.Linear(i,o)
        elif kind=="sage": s.Ws=nn.Linear(i,o); s.Wn=nn.Linear(i,o,bias=False)
        else: s.W=nn.Linear(i,o,bias=False); s.a=nn.Parameter(torch.randn(2,heads,o//heads)*.1); s.b=nn.Parameter(torch.zeros(o))
    def forward(s,h,A):
        if s.kind=="gcn":
            At=A+torch.eye(len(A)); d=At.sum(1).pow(-.5); return s.W((d[:,None]*At*d[None,:])@h)
        if s.kind=="sage":
            return s.Ws(h)+s.Wn((A/A.sum(1,keepdim=True).clamp(min=1e-6))@h)
        N=len(h); z=s.W(h).view(N,s.heads,-1)
        es=(z*s.a[0]).sum(-1); ed=(z*s.a[1]).sum(-1)                      # N,H
        e=F.leaky_relu(es.T[:,:,None]+ed.T[:,None,:],.2)                   # H,N,N
        m=((A+torch.eye(N))>0)[None]; att=torch.softmax(e.masked_fill(~m,-1e9),-1)
        return torch.einsum("hij,jhd->ihd",att,z).reshape(N,-1)+s.b

class GNN(nn.Module):
    def __init__(s,kind,fin,hid=32,layers=3,drop=.1):
        super().__init__(); dims=[fin]+[hid]*layers
        s.layers=nn.ModuleList(Layer(kind,dims[i],dims[i+1]) for i in range(layers)); s.head=nn.Linear(hid,1); s.drop=drop
    def forward(s,X,A):
        h=X
        for L in s.layers: h=F.dropout(F.relu(L(h,A)),s.drop,s.training)
        return torch.sigmoid(s.head(h)).squeeze(-1)

def train(kind,tr,va,epochs=100,lr=5e-3,seed=0,verbose=False):
    torch.manual_seed(seed); rng=np.random.default_rng(seed)
    m=GNN(kind,tr[0]["X"].shape[1]); 
    opt=torch.optim.Adam(m.parameters(),lr=lr,weight_decay=1e-5)
    best,state=1e9,None
    for ep in range(epochs):
        m.train()
        for i in rng.permutation(len(tr)):
            g=tr[i]; opt.zero_grad(); loss=F.mse_loss(m(g["X"],g["A"]),g["y"]); loss.backward(); opt.step()
        if ep%5==4 or ep==epochs-1:
            m.eval()
            with torch.no_grad(): v=np.mean([F.mse_loss(m(g["X"],g["A"]),g["y"]).item() for g in va])
            if v<best: best,state=v,{k:x.clone() for k,x in m.state_dict().items()}
            if verbose: print(kind,ep,round(v,4))
    m.load_state_dict(state); return m

def finetune(m,tr,epochs=60,lr=3e-3):
    """Freeze everything but the output head ('last layer') and adapt to a few graphs from the new organisation."""
    import copy; m=copy.deepcopy(m)
    for p in m.parameters(): p.requires_grad=False
    for p in m.head.parameters(): p.requires_grad=True
    opt=torch.optim.Adam(m.head.parameters(),lr=lr); m.train()
    for _ in range(epochs):
        for g in tr: opt.zero_grad(); F.mse_loss(m(g["X"],g["A"]),g["y"]).backward(); opt.step()
    return m.eval()

def predict(m,X,A):
    m.eval()
    with torch.no_grad(): return m(X,A).numpy()

# ---------------- baselines ----------------
def score_betweenness(dev,con):
    g=nx.from_numpy_array((graph_arrays(dev,con)>0).astype(int)); b=nx.betweenness_centrality(g,k=min(100,len(g)),seed=0)
    return np.array([b[i] for i in range(len(dev))])
def score_shortest(dev,con):       # closer to the Internet = easier to reach
    X,_=features(dev,con); return 1-X[:,-3].numpy()
def fit_logreg(graphs):
    Xs=np.vstack([g["X"].numpy() for g in graphs]); ys=np.concatenate([g["y"].numpy()>=.25 for g in graphs])
    return LogisticRegression(max_iter=500).fit(Xs,ys)

# ---------------- metrics ----------------
def metrics(dev,y,s,thr=.25,k=5):
    y=np.asarray(y); s=np.asarray(s); keep=(dev.role!="entry_point").values; yb=y>=thr; out={}
    out["AUC"]=roc_auc_score(yb[keep],s[keep]) if 0<yb[keep].sum()<keep.sum() else np.nan
    n=int(yb[keep].sum()); pred=np.zeros(len(y),bool); order=np.argsort(-np.where(keep,s,-1)); pred[order[:n]]=True
    out["F1"]=f1_score(yb[keep],pred[keep]) if n else np.nan
    a=np.where(dev.role.isin(ASSET))[0]; kk=min(k,len(a))
    out["TopK"]=len(set(a[np.argsort(-s[a])[:kk]])&set(a[np.argsort(-y[a])[:kk]]))/kk
    out["Spearman"]=spearmanr(y[keep],s[keep])[0]
    return out
