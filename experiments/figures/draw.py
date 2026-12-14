"""Draw the four paper panels from the included measurements or replayed CSVs."""
from pathlib import Path
import argparse
import csv
import json
from datetime import datetime
from decimal import Decimal, ROUND_HALF_UP
from html import escape

HERE = Path(__file__).resolve().parent
ink, blue, gray, rust, teal = "#132f45", "#005887", "#647f90", "#a9450b", "#00847d"


def inputs(folder):
    def rows(name):
        with (folder / name).open(encoding="utf-8-sig", newline="") as f:
            return list(csv.DictReader(f))
    lock = [r for r in rows("histories/results/summary.csv") if r["method"] == "Lock"]
    thresholds = [r for r in rows("histories/results/thresholds.csv") if r["metric"] == "total_s"]
    moj = rows("moj/S9.csv")
    tor = rows("tor/crossover.csv")
    return {
        "ratios": {r["N"]+"-"+r["rate"]:float(r["speedup_total"]) for r in lock},
        "bounds": {r["N"]+"-"+r["method"]:[int(r[k]) for k in (
            "first_possible_any_subset","first_all_subsets_and_trials")] for r in thresholds},
        "s9": {r["Workload"]:[float(r[k].split()[0].replace("−","-"))
                               for k in ("F − R","F − L","F − H")] for r in moj},
        "tor": {r["cohort"]+"-"+r["layout"]:
                [int(r["lock_wins"]), int(r["n"]), float(r["paired_pct"])] for r in tor}
    }


class Plot:
    def __init__(self, height, title):
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        from matplotlib.patches import Rectangle, Circle
        self.Rectangle, self.Circle = Rectangle, Circle
        self.plt, self.height = plt, height
        matplotlib.rcParams.update({"font.family":"DejaVu Sans","font.size":11,"svg.fonttype":"none"})
        self.fig = plt.figure(figsize=(9,height/100),dpi=100)
        self.ax = self.fig.add_axes([0,0,1,1])
        self.ax.set_xlim(0,900)
        self.ax.set_ylim(height,0)
        self.ax.axis("off")
        self.fig.set_facecolor("white")
        self.title=title

    def text(self,x,y,s,align="middle",color=ink,bold=False,size=15):
        align = {"middle":"center","start":"left","end":"right"}[align]
        self.ax.text(x,y,str(s),ha=align,va="baseline",color=color,
                     fontsize=size*.72,weight="bold" if bold else "normal")

    def line(self,x,y,u,v,color="#d2dce3",w=1):
        self.ax.plot([x,u],[y,v],color=color,lw=w*.72,zorder=1)

    def rect(self,x,y,w,h,color):
        self.ax.add_patch(self.Rectangle((x,y),w,h,facecolor=color,edgecolor="none",zorder=2))

    def dot(self,x,y,color,fill):
        self.ax.add_patch(self.Circle((x,y),5,edgecolor=color,facecolor=fill,lw=1.4,zorder=3))

    def save(self,folder,i):
        for ext in ("svg","pdf","png"):
            self.fig.savefig(folder/f"figure{i}.{ext}",dpi=180,metadata={"Title":self.title})
        self.plt.close(self.fig)


def histories(data,folder):
    p=Plot(378,"Cost of avoiding full proofs over 100 single-slot updates")
    p.text(15,25,"(a)  Lock speedup over Freeze","start",bold=True,size=18)
    p.text(550,25,"(b)  Break-even by edit position","start",bold=True,size=18)
    p.text(15,50,"Median paired total-time ratios, including initialization","start")
    p.text(550,50,"Range over positions and three trials","start")
    for x in range(1,5):
        p.line(535+77*x,70,535+77*x,270)
        p.text(535+77*x,291,x)
    for i,n in enumerate([256,512,1024,2048]):
        y=95+i*50
        for x in (67,586):
            p.text(x,y+5,n,"end")
        for j,rate in enumerate([0,1,2,5,10,20]):
            x=110+70*j
            v=data["ratios"][f"{n}-{rate}"]
            p.rect(x-34,y-24,68,48,"#dcedf6" if v>1 else "#fbe6d8")
            p.text(x,y+5,f"{v:.3f}",color=blue if v>1 else rust,bold=v>1)
            if i==3: p.text(x,291,rate)
        a,b=data["bounds"][f"{n}-Lock"]
        lo,hi=data["bounds"][f"{n}-Hybrid"]
        if lo!=hi: raise ValueError("Hybrid thresholds diverged")
        p.line(535+77*a,y-7,535+77*b,y-7,blue,3)
        p.dot(535+77*a,y-7,blue,"white")
        p.dot(535+77*b,y-7,blue,blue)
        p.text(535+77*lo,y+15,"◆",color=teal)
    for x in (275,718): p.text(x,318,"Eligible weakenings per 100 updates")
    p.text(258,356,"ACL slots by row      < 1  Freeze faster      > 1  Lock faster",bold=True)
    p.text(710,356,"○ Lock, any      ● Lock, all      ◆ Hybrid-FL",bold=True)
    p.save(folder,3)


def chronology(m,folder):
    p=Plot(235,"MoJ inbound ACLs and correction of rule 5000")
    p.text(12,25,"(a)  Inbound ACLs at the pinned revision","start",bold=True,size=17)
    p.text(455,25,"(b)  Rule 5000 in pull request #6919","start",bold=True,size=17)
    s=m["P_admin_rdp"]
    d=s["shadowed_safe_tables"]
    for i,(name,num) in enumerate(zip(["Safe, relies on deny","Safe, no overlap","Unsafe"],
                                      [d,s["safe_tables"]-d,s["unsafe_tables"]])):
        y=64+45*i
        p.text(160,y+5,name,"end")
        p.rect(170,y-12,num*1.9,24,[blue,gray,rust][i])
        p.text(179+num*1.9,y+5,num,"start",bold=True)
    p.line(170,43,170,175,ink)
    p.text(220,213,f'ACL count ({s["safe_tables"]+s["unsafe_tables"]} total)')
    t=[datetime.fromisoformat(e["utc"]) for e in m["commits"]]
    minutes=[Decimal(int((u-t[0]).total_seconds()))/60 for u in t]
    x=[485+float(v)*16 for v in minutes]
    p.line(x[0],111,x[1],111,rust,3)
    p.line(x[1],111,x[2],111,blue,3)
    for i,(v,label,color) in enumerate(zip(minutes,["ALLOW","DENY","Merged"],[rust,blue,ink])):
        y=156 if i==1 else 58
        p.line(x[i],y-15 if i==1 else y+29,x[i],111,gray)
        p.dot(x[i],111,color,color)
        p.text(x[i],y,label,color=color,bold=True)
        p.text(x[i],y+20,str(v.quantize(Decimal("0.1"),rounding=ROUND_HALF_UP) if v else 0)+" min")
    p.text(666,213,"Minutes since the first incorrect revision")
    p.save(folder,4)


def savings(data,folder):
    p=Plot(446,"Median time saved relative to Freeze on 32-slot MoJ ACLs")
    for i,(label,color) in enumerate(zip(["Freeze-Replace","Lock","Hybrid-FL"],[gray,blue,rust])):
        p.rect(226+i*180,11,24,13,color)
        p.text(258+i*180,24,label,"start",bold=True)
    for value in range(-200,801,200):
        x=350+value*.62
        p.line(x,40,x,390,gray if not value else "#d2dce3")
        p.text(x,410,value)
    for i,(label,values) in enumerate(data["s9"].items()):
        y=74+i*70
        a,_,b=label.partition(", ")
        p.text(10,y,a,"start",bold=True)
        p.text(10,y+19,b or ["4 histories","9 ACLs"][i],"start")
        for j,(v,c) in enumerate(zip(values,[gray,blue,rust])):
            end=350+v*.62
            yc=y+19*(j-1)
            p.rect(min(end,350),yc-7,abs(v*.62),14,c)
            p.text(end+(7 if v>=0 else -7),yc+5,f"{v:.1f}","start" if v>=0 else "end")
    p.text(530,437,"Median time saved relative to Freeze (ms)",bold=True)
    p.save(folder,5)


def slots(data,folder):
    p=Plot(288,"Tor exit policies under two slot assignments")
    p.text(390,24,"(a)  Sequences favoring Lock",bold=True,size=17)
    p.text(716,24,"(b)  Median time saved by Lock",bold=True,size=17)
    for v in (0,30,60,90):
        p.line(245+3*v,40,245+3*v,229)
        p.text(245+3*v,248,v)
    for v in (-30,-20,-10,0,10):
        p.line(775+v*5.8,40,775+v*5.8,229,ink if v==0 else "#d2dce3")
        p.text(775+v*5.8,248,v)
    for i,key in enumerate(["first-ordinal","first-stable","four-ordinal","four-stable"]):
        wins,n,pct=data["tor"][key]
        y=[60,100,164,204][i]
        color=gray if i%2==0 else blue
        if i%2==0: p.text(9,y+24,"First update" if i==0 else "Four updates","start",bold=True)
        p.text(222,y+5,"Stable" if i%2 else "Line number","end")
        p.rect(245,y-13,wins*3,26,color)
        p.text(253+3*wins,y+5,f"{wins}/{n}","start",bold=True)
        w=pct*5.8
        p.rect(775+min(w,0),y-13,abs(w),26,color)
        p.text(775+w/2,y+5,f"{pct:+.1f}",color="white",bold=True)
    p.line(5,132,890,132)
    p.text(380,277,"Number of sequences",bold=True)
    p.text(715,277,"Saving relative to Freeze (%)",bold=True)
    p.save(folder,6)


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("output",type=Path)
    cli.add_argument("--replayed",type=Path,help="CSV output directory from verify_all.py")
    args=cli.parse_args()
    data=json.loads((HERE/"measurements.json").read_bytes())
    if args.replayed:
        actual=inputs(args.replayed)
        if data!=actual or list(data["s9"])!=list(actual["s9"]):
            raise ValueError("Replayed CSV values or S9 row order differ from this release")
        data=actual
    args.output.mkdir(parents=True,exist_ok=True)
    histories(data,args.output)
    chronology(json.loads((HERE/"moj.json").read_bytes()),args.output)
    savings(data,args.output)
    slots(data,args.output)
    print("Wrote Figures 3–6 as SVG, PDF and PNG.")
