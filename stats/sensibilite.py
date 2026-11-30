import csv,json,numpy as np
from scipy import stats
import statsmodels.api as sm
from statsmodels.othermod.betareg import BetaModel
import os, sys
# Dossier de l'outil (contenant results/vague-1/). Usage : python stats/sensibilite.py [dossier]
B=os.path.join(sys.argv[1] if len(sys.argv)>1 else '.', '')
R=list(csv.DictReader(open(B+'results/vague-1/indicateurs-et-scores.csv',encoding='utf-8-sig')))
f=lambda x: float(x) if x not in ('',None) else np.nan
V=[r for r in R if r['groupe'] in 'AB']; T=[r for r in R if r['groupe']=='C']
dbl=lambda r: r['regulateur'] not in ('','—','-',None)
out={}
# bêta
yb=np.clip(np.array([f(r['IF']) for r in V])/100,0.001,0.999)
X=np.column_stack([[1.0 if dbl(r) else 0 for r in V],[1.0 if r['statut']=='Public' else 0 for r in V],[1.0 if r['statut']=='Mixte' else 0 for r in V],[f(r['score_E'])/10 for r in V]])
m=BetaModel(yb,sm.add_constant(X)).fit(disp=0)
out['beta']=dict(noms=['const','double_regulation','public','mixte','E/10'],coef=m.params[:5].round(3).tolist(),p=m.pvalues[:5].round(4).tolist(),n=len(V))
# Monte-Carlo pondérations des dimensions dans IF (V,M,D,G)
def S(r,d): v=f(r['score_'+d]); return v
dims=['V','M','D','G']
base=np.array([np.nanmean([S(r,d) for d in dims]) for r in V])
rng=np.random.default_rng(42); rhos=[];h2=[];h7=[];red=[]
MV=np.array([[S(r,d) for d in dims] for r in V]); MT=np.array([[S(r,d) for d in dims] for r in T])
crit=np.array([f(r['criticite']) for r in V]); D=np.array([dbl(r) for r in V])
def score(M,w):
    W=np.where(np.isnan(M),0,w); return np.nansum(np.nan_to_num(M)*W,1)/W.sum(1)
for _ in range(2000):
    w=rng.dirichlet(np.ones(4))
    iv=score(MV,w); it=score(MT,w)
    rhos.append(stats.spearmanr(base,iv).statistic); h2.append(iv[D].mean()-iv[~D].mean()); h7.append(iv.mean()-it.mean())
    red.append(int(((iv>=50)&(crit>=15)).sum()))
q=lambda a:[round(float(np.percentile(a,p)),2) for p in (2.5,50,97.5)]
out['montecarlo']=dict(rho_rang=q(rhos),ecart_H2=q(h2),part_H2_negatif=float(np.mean(np.array(h2)<0)),ecart_H7=q(h7),part_H7_negatif=float(np.mean(np.array(h7)<0)),zone_rouge=q(red))
# seuils de la matrice
IF=np.array([f(r['IF']) for r in V])
out['seuils']={f'IF>={a}|C>={c}':int(((IF>=a)&(crit>=c)).sum()) for a in (40,45,50,55) for c in (13,14,15,16)}
# criticité moyenne vs médiane des juges
X5=np.load(B+'data/notes-juges.npy'); ids=json.load(open(B+'data/notes-juges-ids.json'))  # notes des 5 juges : juges x entités x critères (confidentiel, non publié)
mean_c={v:float(X5[:,i,:].mean(0).sum()) for i,v in enumerate(ids)}; med_c={v:float(np.median(X5[:,i,:],0).sum()) for i,v in enumerate(ids)}
ids_v=[r['id'] for r in V]
RE_med=np.array([f(r['IF'])*med_c.get(r['id'],np.nan)/18 for r in V]); RE_mean=np.array([f(r['IF'])*mean_c.get(r['id'],np.nan)/18 for r in V])
ok=~np.isnan(RE_med)&~np.isnan(RE_mean)
out['criticite_moy_vs_med']=dict(rho=float(stats.spearmanr(RE_med[ok],RE_mean[ok]).statistic),incl_moy=sum(1 for v in ids if (X5[:,ids.index(v),0].mean()>=2.5 or mean_c[v]>=12)),incl_med=sum(1 for v in ids if (np.median(X5[:,ids.index(v),0])==3 or med_c[v]>=12)))
# top 10 RE stabilité : combien du top 10 restent top 10 en moyenne
t10=lambda a:set(np.argsort(-a)[:10]); out['criticite_moy_vs_med']['top10_commun']=len(t10(np.nan_to_num(RE_med))&t10(np.nan_to_num(RE_mean)))
# matrice détaillée (seuil de base)
out['matrice']=dict(rouge=int(((IF>=50)&(crit>=15)).sum()),fragile=int(((IF>=50)&(crit<15)).sum()),robuste=int(((IF<50)&(crit>=15)).sum()),residuel=int(((IF<50)&(crit<15)).sum()))
out['zone_rouge_secteurs']=[(r['secteur'],r['statut']) for r in V if f(r['IF'])>=50 and f(r['criticite'])>=15]
print(json.dumps(out,ensure_ascii=False,indent=1))
json.dump(out,open(B+'results/vague-1/publication/sensibilite.json','w'),ensure_ascii=False,indent=1)
