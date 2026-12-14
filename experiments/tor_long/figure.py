"""Plot directly from observed cumulative paired differences, including initialization."""
from pathlib import Path
import csv,math,os
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import matplotlib.font_manager as fm
from matplotlib.lines import Line2D
rows=list(csv.DictReader(open('summary/long_curves.csv',encoding='utf8')))
assert len(rows)==198
if 'WINDIR' in os.environ and (Path(os.environ['WINDIR']) / 'Fonts' / 'arial.ttf').is_file():
 for font in ['arial.ttf','arialbd.ttf']:fm.fontManager.addfont(str(Path(os.environ['WINDIR']) / 'Fonts' / font))
 plt.rcParams['font.family']='Arial'
plt.rcParams.update({'pdf.fonttype':42,'ps.fonttype':42,'axes.unicode_minus':True,'font.size':7.4,
 'xtick.labelsize':7.1,'ytick.labelsize':7.1,'axes.linewidth':.5,'axes.spines.right':False,'axes.spines.top':False})
fig,axes=plt.subplots(2,3,figsize=(6.20,2.70),facecolor='white')
fig.subplots_adjust(left=.069,bottom=.166,right=.986,top=.805,hspace=.57,wspace=.245)
colors=['#1B526E','#BD5215']
xx=list(range(33))
bottom=min(-2,2*math.floor(min(float(r[k])/2000 for r in rows for k in ['F_L_ms','F_H_ms'])))
top=max(6,2*math.ceil(max(float(r[k])/2000 for r in rows for k in ['F_L_ms','F_H_ms'])))
for i,ax in enumerate(axes.flat,1):
 a=[r for r in rows if int(r['stratum'])==i]
 assert [int(r['updates'])for r in a]==xx
 ax.set_xlim(-.3,32.6);ax.set_ylim(bottom-.18,top+.2)
 ax.set_axisbelow(True)
 ax.set_xticks([0,8,16,24,32]);ax.set_yticks(list(range(bottom,top+1,2)))
 ax.tick_params(which='both',pad=1.8,length=1.5,width=.5,colors='#243943')
 ax.spines['bottom'].set_color('#768890');ax.spines['left'].set_color('#768890')
 ax.grid(axis='y',lw=.35,color='#dce3e6')
 ax.axhline(0,linewidth=.6,color='#64747e')
 if i%3!=1:ax.tick_params(labelleft=False)
 for j,k in enumerate(['F_L_ms','F_H_ms']):
  ys=[float(r[k])/1000 for r in a]
  ax.plot(xx,ys,color=colors[j],linewidth=1.15 if j==0 else .95,linestyle='-' if j==0 else (0,(3,1.6)),marker='o'if j==0 else 's',markersize=2.55,markevery=(4 if j==0 else 8,8),markeredgewidth=.65,markerfacecolor=colors[j] if j==0 else 'white',clip_on=False)
 ax.set_title(f"{i}    Jan {a[0]['month'][:4]}",fontweight='bold',loc='left',fontsize=7.8,color='#142F40',pad=3)
fig.text(.50,.014,'Observed updates',ha='center',va='bottom',fontsize=7.8)
fig.text(.005,.49,'Time saved (s)',ha='left',va='center',rotation='vertical',fontsize=7.8)
handles=[Line2D([0],[0],color=colors[0],lw=1.2,marker='o',ms=3,label='Lock'),Line2D([0],[0],color=colors[1],lw=1.1,linestyle=(0,(3,1.6)),marker='s',markerfacecolor='white',ms=3,label='Hybrid-FL')]
fig.legend(handles=handles,ncol=2,loc='upper center',frameon=False,bbox_to_anchor=(.5,1.025),handlelength=2.5,handletextpad=.6,columnspacing=2.8,fontsize=8)
for ext in ['png','pdf']:fig.savefig('figure_s2.'+ext,dpi=500)
