"""KIRTIMUKHA dashboard:  streamlit run app.py
An Intelligent Graph-Based Cybersecurity Threat Detection and Attack Path Analysis System.
Attack paths are drawn as glowing routes: Internet -> ... -> critical asset."""
import os, glob, html, numpy as np, pandas as pd, torch, networkx as nx, streamlit as st, plotly.graph_objects as go
import gnn
from sim import simulate, best_path
from loader import normalize

FULL_NAME = "An Intelligent Graph-Based Cybersecurity Threat Detection and Attack Path Analysis System"
st.set_page_config(page_title=f"KIRTIMUKHA – {FULL_NAME}", page_icon="static/favicon.png", layout="wide")

# ---------------------------------------------------------------- design tokens
BG, INK, MUTE, EDGE, ROUTE = "#050A18", "#EAF0FF", "#8FA0C4", "rgba(140,170,255,.16)", "#4D8DFF"
FONT = "Archivo, 'Helvetica Neue', Arial, sans-serif"
# (upper bound, name, colour). Bright on dark, so one colour serves as fill and as text.
LEVELS = [(.15, "Low", "#34D3A7"), (.35, "Moderate", "#F5B93A"), (.6, "High", "#FF7A3D"), (9, "Critical", "#FF4D6D")]
def lvl(x): return next(i for i, L in enumerate(LEVELS) if x < L[0])
fill = lambda x: LEVELS[lvl(x)][2]
esc = html.escape

CSS = """
@font-face{font-family:"Archivo";src:url("app/static/Archivo.ttf") format("truetype");font-weight:100 900;font-stretch:62% 125%;font-display:swap}
:root{--bg:#050A18;--glass:rgba(255,255,255,.045);--glass2:rgba(255,255,255,.075);--edge:rgba(140,170,255,.16);--ink:#EAF0FF;--mute:#8FA0C4;--route:#4D8DFF}
.stApp *:not([data-testid="stIconMaterial"]){font-family:"Archivo","Helvetica Neue",Arial,sans-serif}
.stApp{background:radial-gradient(900px 620px at 72% 4%,rgba(37,99,235,.32),transparent 62%),radial-gradient(700px 520px at 6% 0%,rgba(30,64,175,.22),transparent 60%),#050A18}
.block-container{padding:1.6rem 2.4rem 4rem;max-width:1440px}
header[data-testid=stHeader]{background:transparent} footer,#MainMenu,.stDeployButton,[data-testid=stAppDeployButton]{display:none!important}

.bar{display:flex;justify-content:space-between;align-items:center;gap:20px;padding:0 4px 18px}
.mark{display:flex;align-items:center;gap:14px}.mark img{width:46px;height:46px;border-radius:12px;background:rgba(77,141,255,.1);border:1px solid var(--edge);padding:3px}
.mark b{display:block;font-size:20px;font-weight:700;font-stretch:118%;letter-spacing:.14em;line-height:1.1}
.mark span{display:block;color:var(--mute);font-size:12.5px;max-width:62ch;line-height:1.35;margin-top:3px}
.meta{color:var(--mute);font-size:13.5px;text-align:right;line-height:1.5}.meta b{color:var(--ink);font-weight:600}

.stage{position:relative;overflow:hidden;border:1px solid var(--edge);border-radius:30px;padding:46px 44px 34px;
  background:linear-gradient(180deg,rgba(30,64,175,.34),rgba(8,16,40,.78) 62%,rgba(5,10,24,.9));box-shadow:0 30px 80px rgba(20,60,200,.18),inset 0 1px 0 rgba(255,255,255,.08)}
.stage:before{content:"";position:absolute;inset:0;background:repeating-linear-gradient(115deg,transparent 0 22px,rgba(160,190,255,.035) 22px 24px);-webkit-mask-image:linear-gradient(90deg,transparent 55%,#000);mask-image:linear-gradient(90deg,transparent 55%,#000);pointer-events:none}
.wm{position:absolute;left:50%;bottom:118px;transform:translateX(-50%);font-size:clamp(80px,15.5vw,230px);font-weight:800;font-stretch:125%;letter-spacing:-.02em;color:rgba(110,150,255,.055);white-space:nowrap;pointer-events:none;user-select:none}
.cols{position:relative;display:grid;grid-template-columns:minmax(0,1.5fr) minmax(280px,.9fr);gap:56px;align-items:center}
.cols h1{font-size:clamp(30px,3.8vw,58px);line-height:1.08;font-weight:300;font-stretch:108%;letter-spacing:-.02em;margin:0 0 18px;color:var(--ink);padding:0}
.lede{color:#B8C6E6;font-size:16px;line-height:1.55;max-width:44ch;margin:0 0 18px}
.name-note{color:var(--mute);font-size:13.5px;line-height:1.55;max-width:46ch;border-left:2px solid var(--route);padding-left:12px;margin:0}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin-top:22px}
.chip{border:1px solid var(--edge);background:var(--glass);border-radius:999px;padding:6px 14px;font-size:13px;color:#C9D6F2}
.glass{background:var(--glass);border:1px solid var(--edge);border-radius:20px;padding:18px 20px;backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px)}
.side{display:flex;flex-direction:column;gap:14px}
.tl{font-size:13px;color:var(--mute)}
.tv{font-size:44px;line-height:1.05;font-weight:700;font-stretch:118%;letter-spacing:-.01em;margin:4px 0 4px}
.ts{font-size:13px;color:var(--mute)}
.scale{display:grid;grid-template-columns:repeat(4,1fr);gap:3px;position:relative;height:8px;margin:16px 0 6px}
.scale i{display:block;height:100%;border-radius:4px}
.scale .pin{position:absolute;top:-6px;width:3px;height:20px;border-radius:2px;background:#fff;box-shadow:0 0 10px #fff;transform:translateX(-1px)}
.scale-l{display:grid;grid-template-columns:repeat(4,1fr);gap:3px;font-size:11.5px;color:var(--mute)}
.gate{display:grid;grid-template-columns:1fr auto;gap:2px 10px;font-size:13.5px;margin-top:11px}
.gate b{font-weight:600}.gate span{color:var(--mute);font-variant-numeric:tabular-nums}
.gate i{grid-column:1/-1;display:block;height:4px;border-radius:2px;background:rgba(255,255,255,.08);overflow:hidden}.gate i u{display:block;height:100%;border-radius:2px}

.statbar{position:relative;display:grid;grid-template-columns:repeat(4,1fr);margin-top:34px;border:1px solid var(--edge);border-radius:20px;background:rgba(10,20,50,.6);backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px)}
.statbar>div{padding:18px 12px;text-align:center}.statbar>div+div{border-left:1px solid var(--edge)}
.ic{width:30px;height:30px;margin:0 auto 10px;border-radius:9px;background:rgba(77,141,255,.16);border:1px solid rgba(120,160,255,.35);display:grid;place-items:center}
.ic:after{content:"";display:block;background:#9CC2FF}
.ic.a:after{width:10px;height:10px;border-radius:50%}.ic.b:after{width:10px;height:10px;border-radius:2px}
.ic.c:after{width:0;height:0;background:none;border:6px solid transparent;border-bottom:10px solid #9CC2FF;border-top:0}.ic.d:after{width:9px;height:9px;transform:rotate(45deg)}
.statbar .n{font-size:30px;line-height:1;font-weight:600;font-stretch:112%;font-variant-numeric:tabular-nums}
.statbar .k{font-size:13.5px;margin-top:6px;color:#C9D6F2}.statbar .s{font-size:12px;color:var(--mute);margin-top:2px}

.routebox{background:var(--glass);border:1px solid var(--edge);border-radius:22px;padding:22px 26px 18px;margin-top:6px}
.routebox .cap{font-size:13.5px;color:var(--mute);margin-bottom:14px}
.route{--cy:18px;--d:26px;--b:6px;--dl:36px;display:flex;overflow-x:auto;padding:0 4px 6px}
.route.sm{--cy:13px;--d:20px;--b:5px;--dl:28px}
.stn{position:relative;flex:1 0 100px;min-width:100px;display:flex;flex-direction:column;align-items:center;text-align:center}
.stn:not(:first-child)::before{content:"";position:absolute;top:calc(var(--cy) - 3px);left:-50%;width:100%;height:6px;border-radius:3px;background:var(--route);box-shadow:0 0 14px rgba(77,141,255,.7);transform-origin:left}
.route.anim .stn:not(:first-child)::before{animation:draw .35s ease-out both;animation-delay:calc(var(--i)*.16s)}
@keyframes draw{from{transform:scaleX(0)}to{transform:scaleX(1)}}
.dot{position:relative;z-index:1;box-sizing:border-box;width:var(--d);height:var(--d);margin-top:calc(var(--cy) - var(--d)/2);border-radius:50%;background:#071029;border:var(--b) solid var(--c);box-shadow:0 0 12px var(--c)}
.stn.first .dot{border-radius:4px;background:#fff;border-color:#fff;box-shadow:0 0 12px rgba(255,255,255,.6)}
.stn.last .dot{width:var(--dl);height:var(--dl);margin-top:calc(var(--cy) - var(--dl)/2);background:#fff}
.nm{margin-top:10px;font-weight:600;font-size:13px;line-height:1.2;max-width:112px;overflow-wrap:anywhere}
.pc{font-size:13px;margin-top:2px;font-variant-numeric:tabular-nums;font-weight:600}
.vn{font-size:11px;color:var(--mute);margin-top:1px}
.routerow{margin:20px 0 0}.routerow .t{font-weight:600;font-size:15px}.routerow .t span{color:var(--mute);font-weight:400}

.ledger{display:flex;flex-wrap:wrap;margin:14px 0 10px;border:1px solid var(--edge);border-radius:18px;background:var(--glass)}
.ledger>div{flex:1 1 150px;padding:16px 20px}.ledger>div+div{border-left:1px solid var(--edge)}
.ledger .n{font-size:30px;line-height:1;font-weight:600;font-stretch:112%;font-variant-numeric:tabular-nums}.ledger .k{font-size:13.5px;margin-top:7px;color:#C9D6F2}
.h{font-size:20px;font-weight:600;font-stretch:112%;margin:30px 0 4px}
.hs{color:var(--mute);font-size:14px;margin:0 0 12px;max-width:70ch;line-height:1.5}
.key{display:flex;flex-wrap:wrap;gap:8px 22px;align-items:center;font-size:13px;color:var(--mute);margin:2px 0 10px}
.key .ramp{display:inline-flex;vertical-align:middle;margin-right:6px}.key .ramp i{width:16px;height:8px;display:block}
.key .ring{display:inline-block;width:12px;height:12px;border:2px solid #fff;vertical-align:-2px;margin-right:6px}
.key .ln{display:inline-block;width:22px;height:5px;border-radius:3px;background:var(--route);box-shadow:0 0 8px var(--route);vertical-align:2px;margin-right:6px}
.tag{display:inline-block;margin:2px 6px 2px 0;padding:4px 12px;border:1px solid var(--edge);background:var(--glass);border-radius:999px;font-size:13px}
.cmp{display:grid;grid-template-columns:1fr 1fr;gap:20px;margin-top:6px}
.cmp .v{font-size:42px;font-weight:700;font-stretch:118%;line-height:1;letter-spacing:-.01em;font-variant-numeric:tabular-nums}
.cmp .v small{font-size:15px;font-weight:600;font-stretch:100%;letter-spacing:0;margin-left:10px}
.empty{color:var(--mute);font-size:15px;padding:6px 0}

.stTabs [data-baseweb=tab-list]{gap:30px;border-bottom:1px solid var(--edge)}
.stTabs [data-baseweb=tab]{padding:12px 0;height:auto;background:transparent}
.stTabs [data-baseweb=tab] p{font-size:16px;font-weight:600;color:var(--mute)}
.stTabs [aria-selected=true] p{color:var(--ink)}
.stTabs [data-baseweb=tab-highlight]{background:var(--route);height:3px;box-shadow:0 0 12px var(--route)}
[data-testid=stVerticalBlockBorderWrapper]:has(.js-plotly-plot){border-color:var(--edge);border-radius:22px;background:var(--glass)}
.stButton>button,.stDownloadButton>button{border-radius:999px;font-weight:600;border-color:var(--edge)}
[data-testid=stBaseButton-primary]{background:var(--route);border-color:var(--route);color:#04102e;box-shadow:0 0 18px rgba(77,141,255,.45)}
[data-testid=stSidebar] .sbh{font-weight:600;font-stretch:112%;font-size:15px;margin:22px 0 6px}
[data-testid=stSidebar] .sbh:first-child{margin-top:4px}
@media (max-width:1100px){.cols{grid-template-columns:1fr;gap:26px}.wm{bottom:200px}}
@media (max-width:900px){.block-container{padding:1rem 1rem 3rem}.stage{padding:28px 20px 22px}.statbar{grid-template-columns:1fr 1fr}.statbar>div:nth-child(3){border-left:0}.statbar>div:nth-child(n+3){border-top:1px solid var(--edge)}.cmp{grid-template-columns:1fr}.bar{flex-direction:column;align-items:flex-start}.meta{text-align:left}}
@media (prefers-reduced-motion:reduce){.route.anim .stn::before{animation:none!important}}
"""
st.html(f"<style>{CSS}</style>")

# ---------------------------------------------------------------- small html helpers
def head(t, sub=""): st.html(f'<div class="h">{t}</div>' + (f'<div class="hs">{sub}</div>' if sub else ""))

def scale(v):
    cur = lvl(v); lo = [0, .15, .35, .6, 1][cur]; hi_ = [0, .15, .35, .6, 1][cur + 1]; pos = (cur + min(max((v - lo) / (hi_ - lo), 0), 1)) / 4 * 100
    segs = "".join(f'<i style="background:{L[2]};opacity:{1 if i <= cur else .18}"></i>' for i, L in enumerate(LEVELS))
    labs = "".join(f"<span>{L[1]}</span>" for L in LEVELS)
    return f'<div class="scale">{segs}<b class="pin" style="left:{pos:.1f}%"></b></div><div class="scale-l">{labs}</div>'

def route(d, s, path, small=False, anim=False):
    out = []
    for k, i in enumerate(path):
        r = float(s[i]); cls = "first" if k == 0 else "last" if k == len(path) - 1 else ""
        cve = d["cve_id"].iloc[i]
        sub = "" if k == 0 else f'<div class="pc" style="color:{fill(r)}">{r:.0%}</div>' + (f'<div class="vn">{esc(str(cve))}</div>' if cve else "")
        out.append(f'<div class="stn {cls}" style="--c:{fill(r)};--i:{k}"><div class="dot"></div><div class="nm">{esc(str(d["name"].iloc[i]))}</div>{sub}</div>')
    return f'<div class="route{" sm" if small else ""}{" anim" if anim else ""}">{"".join(out)}</div>'

def paper(fig, h=340):
    fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", height=h, margin=dict(l=4, r=12, t=6, b=6), showlegend=False,
                      font=dict(family=FONT, size=13, color=INK), hoverlabel=dict(bgcolor="#0C1633", bordercolor=ROUTE, font=dict(family=FONT, color="#fff", size=13)))
    fig.update_xaxes(gridcolor="rgba(140,170,255,.10)", zeroline=False, linecolor="rgba(140,170,255,.18)", ticks="", tickfont=dict(color=MUTE), title_font=dict(color=MUTE, size=12))
    fig.update_yaxes(gridcolor="rgba(140,170,255,.10)", zeroline=False, linecolor="rgba(140,170,255,.18)", ticks="", tickfont=dict(color=INK), title_font=dict(color=MUTE, size=12))
    return fig
def plot(fig, h=340, **kw): st.plotly_chart(paper(fig, h), width="stretch", config={"displayModeBar": False}, **kw)

# ---------------------------------------------------------------- model + data
@st.cache_resource
def get_model():
    ck = torch.load("models/best.pt", weights_only=False); m = gnn.GNN(ck["kind"], ck["fin"]); m.load_state_dict(ck["state"]); m.eval(); return m, ck
model, ck = get_model()
KIND = {"gcn": "GCN", "sage": "GraphSAGE", "gat": "GAT"}.get(ck["kind"], str(ck["kind"]).upper())
rd = lambda p: pd.read_csv(p, keep_default_na=False)

sb = st.sidebar; sb.html('<div class="sbh">Data</div>')
samples = sorted({os.path.basename(f).rsplit("_edges.csv", 1)[0] for f in glob.glob("test_datasets/*_edges.csv")})
mode = sb.radio("Load", ["Sample dataset", "Upload my files"], horizontal=True, label_visibility="collapsed")
if mode == "Sample dataset":
    pick = sb.selectbox("Dataset", samples, index=samples.index("7_small_office_demo") if "7_small_office_demo" in samples else 0)
    nf = f"test_datasets/{pick}_nodes.csv"; raw_n = rd(nf) if os.path.exists(nf) else None; raw_e = rd(f"test_datasets/{pick}_edges.csv"); label = pick
else:
    un = sb.file_uploader("Devices / nodes CSV (optional)", type="csv"); ue = sb.file_uploader("Connections / edges CSV (required)", type="csv")
    sb.caption("Any column names work. Missing columns are inferred. Minimum: one file listing who connects to whom.")
    if ue is None: st.info("Upload an edges file (two columns: source, target), or pick a sample dataset in the sidebar."); st.stop()
    raw_n = rd(un) if un else None; raw_e = rd(ue); label = ue.name
try: dev, con, rep = normalize(raw_n, raw_e)
except Exception as ex: st.error(f"Could not read the files: {ex}"); st.stop()

sb.html('<div class="sbh">What if we…</div>')
names = dev.name.tolist(); links = (con.source.map(dict(zip(dev.device_id, dev.name))) + "  →  " + con.target.map(dict(zip(dev.device_id, dev.name)))).tolist()
sb.multiselect("Patch these devices", names, key="patch"); sb.multiselect("Block these links", links, key="block")

d2, c2 = dev.copy(), con.copy()
for n in st.session_state.get("patch", []): i = d2.index[d2.name == n]; d2.loc[i, ["patch_status", "cve_id", "cvss"]] = ["patched", "", 0.0]
if st.session_state.get("block"): c2 = c2[~pd.Series(links).isin(st.session_state["block"]).values].reset_index(drop=True)

def score_of(d, c): X, A = gnn.features(d, c); return gnn.predict(model, X, A), X
def expo(d, s):
    m = (d.role == "critical_asset").values
    if not m.any(): m = d.role.isin(gnn.ASSET).values
    if not m.any(): m = (d.role != "entry_point").values; return float(np.sort(s[m])[-5:].mean())
    return float(s[m].mean())
base, Xb = score_of(dev, con); s, X = score_of(d2, c2); d2["risk"] = s; d2["risk_before"] = base
z = ((Xb - ck["Xmean"]) / ck["Xstd"]).abs().mean().item()
ei, eb = expo(d2, s), expo(dev, base); li = lvl(ei); lvl_name, lvl_col = LEVELS[li][1], LEVELS[li][2]
hi = int(((s >= .25) & (d2.role != "entry_point")).sum()); unp = float((d2.patch_status == "unpatched").mean() * 100)
crit = d2[d2.role == "critical_asset"]

@st.cache_data(show_spinner=False)
def layout(edges, n, seed=1):
    g = nx.Graph(); g.add_nodes_from(range(n)); g.add_edges_from(edges); return nx.spring_layout(g, seed=seed, iterations=30, k=1.2 / max(n, 1) ** .5)
idx = {x: i for i, x in enumerate(dev.device_id)}; pos = layout(tuple(zip(con.source.map(idx), con.target.map(idx))), len(dev))
P = np.array([pos[i] for i in range(len(d2))])

assets = d2[d2.role.isin(gnn.ASSET)]
targets = crit["name"].tolist() or assets["name"].tolist()
paths = {t: best_path(d2.reset_index(drop=True), c2, s, int(d2.index[d2["name"] == t][0])) for t in targets[:12]}
likely = {t: float(np.prod(s[p[1:]])) if len(p) > 1 else 0.0 for t, p in paths.items()}
targets = sorted(paths, key=lambda t: -likely[t]) + [t for t in targets if t not in paths]
if st.session_state.get("route_to") not in paths: st.session_state["route_to"] = targets[0] if paths else None
sel = st.session_state["route_to"]
RISKY = d2[d2.role != "entry_point"]

# ---------------------------------------------------------------- top bar + hero stage
st.html(f'<div class="bar"><div class="mark"><div><b>KIRTIMUKHA</b><span>{FULL_NAME}</span></div></div>'
        f'<div class="meta"><b>{esc(label[:40])}</b><br>Risk scored by a {KIND} graph model</div></div>')

if sel:
    p = paths[sel]; hops = len(p) - 1; kv = int((d2.patch_status.iloc[p[1:]] == "unpatched").sum())
    h1 = f"An attacker can reach {esc(sel)} in {hops} hop{'s' if hops != 1 else ''}."
    lede = (f"{kv} of the {hops} device{'s' if hops != 1 else ''} on the most likely route {'has' if kv == 1 else 'have'} a known vulnerability." if kv
            else f"None of the {hops} device{'s' if hops != 1 else ''} on the most likely route has a known vulnerability, so the risk comes from how they connect.")
else:
    h1, lede = "No critical asset found in this network.", "The panels show the riskiest devices instead."
was = f' (was {eb:.2f})' if abs(ei - eb) > 1e-4 else ""
gates = "".join(f'<div class="gate"><b>{esc(str(r["name"]))}</b><span>{r.risk:.0%}</span><i><u style="width:{r.risk * 100:.0f}%;background:{fill(r.risk)}"></u></i></div>'
                for _, r in RISKY.sort_values("risk", ascending=False).head(3).iterrows())
st.html(f'''<div class="stage"><div class="wm" aria-hidden="true">KIRTIMUKHA</div>
<div class="cols">
 <div><h1>{h1}</h1><p class="lede">{lede}</p>
  <p class="name-note">Like the Kirtimukha that guards the entrance of a temple, this system guards the entry points and valuable assets of a digital network.</p>
  <div class="chips"><span class="chip">{len(d2):,} devices mapped</span><span class="chip">{KIND} model</span><span class="chip">{len(paths)} critical route{'s' if len(paths) != 1 else ''}</span></div></div>
 <div class="side">
  <div class="glass"><div class="tl">Threat level</div><div class="tv" style="color:{lvl_col};text-shadow:0 0 24px {lvl_col}66">{lvl_name}</div>
   <div class="ts">Average risk across critical assets: {ei:.2f}{was}</div>{scale(ei)}</div>
  <div class="glass"><div class="tl">Gates to harden first</div>{gates}</div>
 </div></div>
<div class="statbar">
 <div><div class="ic a"></div><div class="n">{len(d2):,}</div><div class="k">Devices</div></div>
 <div><div class="ic b"></div><div class="n">{len(c2):,}</div><div class="k">Connections</div><div class="s">{int((c2.fw_rule == "restricted").sum())} behind a firewall rule</div></div>
 <div><div class="ic c"></div><div class="n">{unp:.0f}%</div><div class="k">Unpatched</div><div class="s">{int((d2.patch_status == "unpatched").sum())} devices with a known CVE</div></div>
 <div><div class="ic d"></div><div class="n">{hi}</div><div class="k">High-risk devices</div><div class="s">predicted risk of 25% or more</div></div>
</div></div>''')

st.write("")
if z > 1.0: st.warning(f"This network looks different from the training data (feature shift {z:.2f}). Treat scores as a rough guide, or fine-tune the model on this organisation.")
if sel:
    c1, _ = st.columns([1, 1.6])
    c1.selectbox("Show the most likely route to", targets, key="route_to", format_func=lambda t: f"{t}  ·  {len(paths[t]) - 1} hops" if t in paths else t)
    st.html(f'<div class="routebox"><div class="cap">Route from the Internet. Ring colour is predicted compromise risk at each device.</div>{route(d2, s, paths[sel], anim=True)}</div>')

tabs = st.tabs(["Network map", "Attack paths", "Devices", "Fixes"])

# ---------------------------------------------------------------- tab: map
def graph_fig(path=None):
    ex, ey = [], []
    for a, b in zip(c2.source.map(idx), c2.target.map(idx)): ex += [P[a, 0], P[b, 0], None]; ey += [P[a, 1], P[b, 1], None]
    f = go.Figure(go.Scatter(x=ex, y=ey, mode="lines", line=dict(width=.8, color="rgba(150,180,255,.25)"), hoverinfo="skip"))
    hov = [f"<b>{esc(str(n))}</b><br>{r}<br>{pt}{' · ' + cv if cv else ''}<br>risk {k:.0%}" for n, r, pt, cv, k in zip(d2["name"], d2.role, d2.patch_status, d2.cve_id, s)]
    f.add_trace(go.Scatter(x=P[:, 0], y=P[:, 1], mode="markers", text=hov, hoverinfo="text",
                           marker=dict(size=7 + d2.criticality.values * 1.6, color=[fill(v) for v in s], line=dict(width=1.5, color=BG))))
    a = np.where(d2.role == "critical_asset")[0]
    f.add_trace(go.Scatter(x=P[a, 0], y=P[a, 1], mode="markers+text", text=[str(n) for n in d2["name"].values[a]], textposition="top center", textfont=dict(color=INK, size=12),
                           marker=dict(size=24, symbol="square-open", color="#fff", line=dict(width=2)), hoverinfo="skip"))
    e = np.where(d2.role == "entry_point")[0]
    f.add_trace(go.Scatter(x=P[e, 0], y=P[e, 1], mode="markers+text", text=["Internet"] * len(e), textposition="top right", textfont=dict(color=INK, size=12),
                           marker=dict(size=16, symbol="square", color="#fff"), hoverinfo="skip"))
    if path is not None and len(path) > 1:
        f.add_trace(go.Scatter(x=P[path, 0], y=P[path, 1], mode="lines", line=dict(width=16, color="rgba(77,141,255,.28)"), hoverinfo="skip"))
        f.add_trace(go.Scatter(x=P[path, 0], y=P[path, 1], mode="lines+markers", line=dict(width=5, color=ROUTE), marker=dict(size=12, color="#071029", line=dict(width=3, color="#9CC2FF")), hoverinfo="skip"))
    px_, py_ = (P[:, 0].max() - P[:, 0].min()) * .12 + .02, (P[:, 1].max() - P[:, 1].min()) * .12 + .02
    f.update_xaxes(visible=False, range=[P[:, 0].min() - px_, P[:, 0].max() + px_]); f.update_yaxes(visible=False, range=[P[:, 1].min() - py_, P[:, 1].max() + py_])
    return paper(f, 560).update_layout(margin=dict(l=0, r=0, t=0, b=0))

KEY = ('<div class="key"><span><span class="ramp">' + "".join(f'<i style="background:{L[2]}"></i>' for L in LEVELS) + '</span>Predicted risk, low to critical</span>'
       '<span><span class="ring"></span>Critical asset</span><span><span class="ln"></span>Most likely route</span><span>Bigger dot, more important device</span></div>')

with tabs[0]:
    a, b = st.columns([1.7, 1], gap="large")
    with a:
        head("How the network connects", "Each dot is a device. Hover for its role, patch state and risk.")
        st.html(KEY)
        with st.container(border=True): st.plotly_chart(graph_fig(paths.get(sel)), width="stretch", config={"displayModeBar": False})
    with b:
        head("Protect these first", "The ten devices with the highest predicted risk.")
        top = RISKY.sort_values("risk", ascending=False).head(10).iloc[::-1]
        f = go.Figure(go.Bar(x=top.risk, y=top["name"], orientation="h", marker_color=[fill(v) for v in top.risk], text=[f"{v:.0%}" for v in top.risk], textposition="outside", cliponaxis=False, hoverinfo="skip"))
        plot(f.update_layout(xaxis=dict(range=[0, 1.15], visible=False), yaxis=dict(gridcolor="rgba(0,0,0,0)"), bargap=.35), 520)
    a, b = st.columns(2, gap="large")
    with a:
        head("How risk is spread", "Most devices sit near zero. A few carry most of the danger.")
        cnt, edg = np.histogram(RISKY.risk, bins=20, range=(0, 1)); mid = (edg[:-1] + edg[1:]) / 2
        f = go.Figure(go.Bar(x=mid, y=cnt, marker_color=[fill(v) for v in mid], width=.045, hovertemplate="%{x:.0%} risk: %{y} devices<extra></extra>"))
        plot(f.update_layout(xaxis=dict(title="Predicted risk", tickformat=".0%", range=[0, 1]), yaxis=dict(title="Devices")), 300)
    with b:
        head("Which kinds of device are most exposed", "Average predicted risk by role.")
        rr = RISKY.groupby("role").risk.mean().sort_values().reset_index()
        f = go.Figure(go.Bar(x=rr.risk, y=rr.role, orientation="h", marker_color=[fill(v) for v in rr.risk], text=[f"{v:.0%}" for v in rr.risk], textposition="outside", cliponaxis=False, hoverinfo="skip"))
        plot(f.update_layout(xaxis=dict(range=[0, max(rr.risk.max() * 1.2, .1)], visible=False), yaxis=dict(gridcolor="rgba(0,0,0,0)"), bargap=.35), 300)

# ---------------------------------------------------------------- tab: attack paths
with tabs[1]:
    head("Most likely attack paths", "Each route runs from the Internet to a critical asset. Fewer hops and more red rings mean an easier attack.")
    if not targets: st.html('<div class="empty">No critical asset found in this network.</div>')
    for t in targets[:5]:
        p = paths[t]; k = int((d2.patch_status.iloc[p[1:]] == "unpatched").sum())
        st.html(f'<div class="routerow"><div class="t">{esc(t)} <span>· {len(p) - 1} hops, {k} unpatched</span></div></div>' + route(d2, s, p, small=True))
    if sel:
        p = paths[sel]; t = d2.iloc[p][["name", "role", "zone", "patch_status", "cve_id", "cvss", "attack_technique", "risk"]].reset_index(drop=True)
        t["risk"] = (t.risk * 100).round(0); t.insert(0, "hop", range(len(t)))
        head(f"Inspect the route to {esc(sel)}", "Change the target with the selector at the top of the page.")
        st.dataframe(t, hide_index=True, width="stretch", column_config={"hop": "Hop", "name": "Device", "role": "Role", "zone": "Zone", "patch_status": "Patch status", "cve_id": "CVE", "cvss": "CVSS", "attack_technique": "ATT&CK technique",
                     "risk": st.column_config.ProgressColumn("Risk (%)", min_value=0, max_value=100, format="%d")})
        f = go.Figure(go.Scatter(x=t.hop, y=t.risk / 100, mode="lines+markers", line=dict(color=ROUTE, width=4), marker=dict(size=13, color="#071029", line=dict(width=3.5, color=[fill(v / 100) for v in t.risk])), text=t["name"], hovertemplate="%{text}: %{y:.0%}<extra></extra>"))
        head("Attacker success chance at each hop", "How likely the attacker is to get through each device on this route.")
        plot(f.update_layout(xaxis=dict(title="Hop", dtick=1), yaxis=dict(range=[0, 1.05], tickformat=".0%")), 300)
        tech = t[t.attack_technique != ""].attack_technique.value_counts()
        if len(tech): st.html('<div class="hs" style="margin-bottom:4px">MITRE ATT&amp;CK techniques on this route</div>' + "".join(f'<span class="tag">{esc(str(k))} × {v}</span>' for k, v in tech.items()))

# ---------------------------------------------------------------- tab: devices
with tabs[2]:
    head("Every device, ranked by risk", "Filter by role, or show only devices with a known vulnerability.")
    f1, f2 = st.columns(2); roles = f1.multiselect("Role", sorted(d2.role.unique()), default=[]); only = f2.checkbox("Only unpatched devices", False)
    tb = d2.copy()
    if roles: tb = tb[tb.role.isin(roles)]
    if only: tb = tb[tb.patch_status == "unpatched"]
    tb = tb.sort_values("risk", ascending=False)[["name", "role", "zone", "criticality", "patch_status", "cve_id", "cvss", "risk_before", "risk"]]
    show = tb.assign(risk_before=(tb.risk_before * 100).round(0), risk=(tb.risk * 100).round(0))
    cfg = {"name": "Device", "role": "Role", "zone": "Zone", "criticality": "Criticality", "patch_status": "Patch status", "cve_id": "CVE", "cvss": "CVSS",
           "risk_before": st.column_config.ProgressColumn("Risk before (%)", min_value=0, max_value=100, format="%d"),
           "risk": st.column_config.ProgressColumn("Risk now (%)", min_value=0, max_value=100, format="%d")}
    st.dataframe(show, hide_index=True, width="stretch", height=400, column_config=cfg)
    st.download_button("Download this ranking as CSV", tb.to_csv(index=False), "kirtimukha_risk_ranking.csv")
    zz = RISKY.groupby("zone").risk.agg(["mean", "max"]).sort_values("mean", ascending=False).head(12).reset_index()
    if len(zz) > 1:
        head("Risk by zone", "Average and highest predicted risk in each zone or VLAN.")
        f = go.Figure([go.Bar(x=zz.zone, y=zz["mean"], name="Average", marker_color="#5B7BC4"), go.Bar(x=zz.zone, y=zz["max"], name="Highest", marker_color="#EAF0FF")])
        plot(f.update_layout(barmode="group", showlegend=True, legend=dict(orientation="h", y=1.12, x=0), yaxis=dict(tickformat=".0%"), bargap=.3), 320)

# ---------------------------------------------------------------- tab: fixes
with tabs[3]:
    head("Which patch helps most?", "We patch each candidate device on its own, re-score the network, and rank by how many percentage points of critical-asset exposure disappear.")
    cand = d2[(d2.patch_status == "unpatched") & (d2.role != "entry_point")].copy()
    onp = {i for p in paths.values() for i in p}; cand["onpath"] = [i in onp for i in cand.index]
    cand = pd.concat([cand[cand.onpath], cand[~cand.onpath].sort_values("risk", ascending=False).head(15)]).head(30)
    gains = []
    for i in cand.index:
        t = d2.copy(); t.loc[i, ["patch_status", "cve_id", "cvss"]] = ["patched", "", 0.0]; gains.append(ei - expo(t, score_of(t, c2)[0]))
    cand["gain"] = gains; rec = cand[cand.gain >= .001].sort_values("gain", ascending=False).head(8)
    if len(rec):
        lab = [f"{n}  ({c})" if c else n for n, c in zip(rec["name"].iloc[::-1], rec.cve_id.iloc[::-1])]
        f = go.Figure(go.Bar(x=rec.gain.iloc[::-1] * 100, y=lab, orientation="h", marker_color=LEVELS[0][2], text=[f"−{v * 100:.1f} pts" for v in rec.gain.iloc[::-1]], textposition="outside", cliponaxis=False, hoverinfo="skip"))
        plot(f.update_layout(xaxis=dict(visible=False, range=[0, rec.gain.max() * 100 * 1.25]), yaxis=dict(gridcolor="rgba(0,0,0,0)"), bargap=.35), 340)
        st.button("Apply the top 3 fixes", type="primary", on_click=lambda: st.session_state.update(patch=rec["name"].head(3).tolist()))
    else: st.success("No single patch noticeably lowers exposure right now.")

    head("Before and after", "Critical-asset exposure for the original network and for your what-if changes.")
    changed = abs(ei - eb) > 1e-4 or bool(st.session_state.get("patch")) or bool(st.session_state.get("block"))
    if changed:
        dl = eb - ei; msg = f"Exposure {'drops' if dl > 0 else 'rises'} by {abs(dl):.2f}." if abs(dl) > 1e-4 else "Exposure is unchanged by these edits."
        st.html(f'<div class="cmp"><div class="glass"><div class="tl">Original network</div><div class="v">{eb:.2f}<small style="color:{LEVELS[lvl(eb)][2]}">{LEVELS[lvl(eb)][1]}</small></div>{scale(eb)}</div>'
                f'<div class="glass"><div class="tl">With your changes</div><div class="v">{ei:.2f}<small style="color:{lvl_col}">{lvl_name}</small></div>{scale(ei)}</div></div><div class="hs" style="margin-top:14px">{msg}</div>')
    else: st.html('<div class="empty">No changes yet. Pick devices to patch or links to block in the sidebar, or apply the top 3 fixes above.</div>')

    head("Check the model against the simulator", "The simulator is the reference the model learned from. It is not real attacker behaviour.")
    if st.button("Run the attack simulator (300 runs)"):
        yy, _ = simulate(d2, c2, 300); m = gnn.metrics(d2, yy, s)
        st.html('<div class="ledger">' + "".join(f'<div><div class="n">{float(v):.2f}</div><div class="k">{esc(str(k))}</div></div>' for k, v in m.items()) + '</div>'
                '<div class="hs">AUC and F1 near 1 mean the model ranks devices the way the simulator does. TopK is the overlap of the five riskiest devices.</div>')
