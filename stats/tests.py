import csv, json, numpy as np, itertools
from scipy import stats
from statsmodels.stats.multitest import multipletests
from statsmodels.stats.proportion import proportion_confint
import statsmodels.api as sm
import os, sys
# Dossier de l'outil (contenant results/vague-1/). Usage : python stats/tests.py [dossier]
B=os.path.join(sys.argv[1] if len(sys.argv)>1 else '.', '')
R=list(csv.DictReader(open(B+'results/vague-1/indicateurs-et-scores.csv',encoding='utf-8-sig')))
f=lambda x: float(x) if x not in ('',None) else np.nan
for r in R:
    for k in ['criticite','score_E','score_V','score_M','score_I','score_D','score_G','IEG','IF','RE','nb_fragilites_critiques','e_sous_domaines']: r[k]=f(r[k])
V=[r for r in R if r['groupe'] in 'AB']; T=[r for r in R if r['groupe']=='C']
out={}
def cliff(a,b):
    a=np.array(a);b=np.array(b); return float(((a[:,None]>b).sum()-(a[:,None]<b).sum())/(len(a)*len(b)))
def mw(a,b): 
    u=stats.mannwhitneyu(a,b,alternative='two-sided'); return dict(n1=len(a),n2=len(b),med1=float(np.median(a)),med2=float(np.median(b)),moy1=float(np.mean(a)),moy2=float(np.mean(b)),p=float(u.pvalue),delta=cliff(a,b))
P={}
# H1
k=sum(1 for r in V if r['nb_fragilites_critiques']>0); kt=sum(1 for r in T if r['nb_fragilites_critiques']>0)
lo,hi=proportion_confint(k,len(V),method='wilson')
fe=stats.fisher_exact([[k,len(V)-k],[kt,len(T)-kt]])
out['H1']=dict(vitales=f"{k}/{len(V)}",pct=100*k/len(V),ic95=[100*lo,100*hi],temoins=f"{kt}/{len(T)}",pct_t=100*kt/len(T),p_fisher=fe.pvalue,OR=fe.statistic)
from collections import Counter
out['H1_types']=Counter(x for r in V for x in (r['fragilites_critiques'] or '').split(';') if x)
# H2
dbl=lambda r: r['regulateur'] not in ('','—','-',None)
a=[r['IF'] for r in V if dbl(r)]; b=[r['IF'] for r in V if not dbl(r)]
out['H2']=mw(a,b); P['H2']=out['H2']['p']
# H2 robuste : seulement régulateurs forts (BAM, ACAPS, ANRT)
strong=lambda r: any(s in r['regulateur'] for s in ['BAM','ACAPS','ANRT'])
out['H2_fort']=mw([r['IF'] for r in V if strong(r)],[r['IF'] for r in V if not dbl(r)])
# H3
g={s:[r['IF'] for r in V if r['statut']==s] for s in ['Public','Mixte','Privé']}
kw=stats.kruskal(*g.values()); out['H3']=dict(kw_p=float(kw.pvalue),H=float(kw.statistic),moy={s:float(np.mean(v)) for s,v in g.items()},n={s:len(v) for s,v in g.items()},pub_vs_prive=mw(g['Public'],g['Privé'])); P['H3']=float(kw.pvalue)
# H4
x=[r['score_E'] for r in V]; y=[r['IF'] for r in V]; rho=stats.spearmanr(x,y); out['H4']=dict(rho=float(rho.statistic),p=float(rho.pvalue)); P['H4']=float(rho.pvalue)
# H5 : criticité et sosies suspects
sos=[r for r in V if f(r['m_sosies'])>0]
out['H5_sosies']=mw([r['criticite'] for r in sos],[r['criticite'] for r in V if r not in sos])
# H7
out['H7']=mw([r['IF'] for r in V],[r['IF'] for r in T]); P['H7']=out['H7']['p']
out['H7_IEG']=mw([r['IEG'] for r in V],[r['IEG'] for r in T])
dims={d:mw([r['score_'+d] for r in V if not np.isnan(r['score_'+d])],[r['score_'+d] for r in T if not np.isnan(r['score_'+d])]) for d in 'EVMDG'}
out['H7_dims']=dims
# indicateurs binaires : Fisher + Holm
inds=['v_tls_invalide','v_hsts_absent','v_dmarc','v_spf','v_pas_redirection_https','v_versions_divulguees','v_redondance_ns','d_rpki_non_valide','g_protection_donnees','e_noms_sensibles']
res=[]
for i in inds:
    a=[f(r[i]) for r in V if not np.isnan(f(r[i]))]; b=[f(r[i]) for r in T if not np.isnan(f(r[i]))]
    ka=sum(1 for v in a if v>=0.5); kb=sum(1 for v in b if v>=0.5)
    p=stats.fisher_exact([[ka,len(a)-ka],[kb,len(b)-kb]]).pvalue; res.append([i,100*ka/len(a),100*kb/len(b),p])
adj=multipletests([x[3] for x in res],method='holm')[1]
out['indicateurs']=[[*x,float(q)] for x,q in zip(res,adj)]
# Holm sur H2,H3,H4,H7
ks=list(P); out['holm_hyp']=dict(zip(ks,[float(v) for v in multipletests([P[k] for k in ks],method='holm')[1]]))
# régression bêta
try:
    from statsmodels.othermod.betareg import BetaModel
    yb=np.clip(np.array([r['IF'] for r in V])/100,0.001,0.999)
    X=np.column_stack([[1.0 if dbl(r) else 0 for r in V],[1.0 if r['statut']=='Public' else 0 for r in V],[1.0 if r['statut']=='Mixte' else 0 for r in V],[r['score_E']/10 for r in V],[1.0 if r['groupe']=='A' else 0 for r in V]])
    m=BetaModel(yb,sm.add_constant(X)).fit(disp=0)
    out['beta']=dict(noms=['const','double_regulation','public','mixte','E/10','groupe_A'],coef=m.params[:6].round(3).tolist(),p=m.pvalues[:6].round(3).tolist())
except Exception as e: out['beta']=str(e)
json.dump(out,open(B+'results/vague-1/publication/resultats-tests.json','w'),ensure_ascii=False,indent=1,default=float)
print(json.dumps(out,ensure_ascii=False,indent=1,default=float))
