import sys,json,re; sys.path.insert(0,'C:/Users/laksh/OneDrive/Desktop/A3')
import numpy as np,collections as C,hidden as m
acc=json.load(open('real/acc.json',encoding='utf-8')); F=m.load('real'); R=[r for r in F if not r['says']]
g=lambda k,l:[r for r in R if r['g']==k and (r['reg']>=m.SPLIT)==l]
H0,H1,O0,O1,S0,S1=g('H',0),g('H',1),g('O',0),g('O',1),g('S',0),g('S',1)
y=[1]*len(H0); mo=m.model('0.01').fit(m.mat(H0+O0,m.FAM),y+[0]*len(O0)); ms=m.model('0.01').fit(m.mat(H0+S0,m.FAM),y+[0]*len(S0))
sc=lambda mod,G:mod.predict_proba(m.mat(G,m.FAM))[:,1]
p,q=sc(mo,H1),sc(mo,O1)
print('1. transfer WITHOUT accounts that say they use AI (vs O test, vs S test)')
for k in 'ALG':
    G=[r for r in R if r['g']==k]; T=[r for r in F if r['g']==k and r['says']]
    print('  ',k,len(G),m.auc_ci(sc(mo,G),q),m.auc_ci(sc(ms,G),sc(ms,S1)),'| open ones',len(T),m.auc_ci(sc(mo,T),q) if len(T)>4 else '')
A=[r for r in R if r['g']=='A']; print('   A: names',[r['n'] for r in A][:3],'temp names in O',sum(r['n'].startswith('~') for r in O1))
fam=['summary','text']; mm=m.model('0.01').fit(m.mat(H0+O0,fam),y+[0]*len(O0)); s2=lambda G:mm.predict_proba(m.mat(G,fam))[:,1]; print('   summary+text only: A',m.auc_ci(s2(A),s2(O1)),'H',m.auc_ci(s2(H1),s2(O1)))
src=lambda G:[np.mean([any('wikieditor' in t for t in e['tags']) for e in r['e']]) for r in G]; print('   source editor rate A %.2f L %.2f O %.2f'%tuple(np.mean(src(G)) for G in (A,[r for r in R if r['g']=='L'],O1)),'one rule on A',m.auc_ci(src(A),src(O1)))
print('2. deleted edits: total edits vs visible'); ec=lambda r:acc[r['n']].get('ec') or 0; nv=lambda r:acc[r['n']].get('nvis') or 0
for k,G in(('H',H1),('O',O1),('S',S1)): print('  ',k,'any hidden/deleted edit',round(np.mean([ec(r)>nv(r) for r in G]),2),'median total',np.median([ec(r) for r in G]))
full=lambda G:[r for r in G if ec(r)<=nv(r)]
for nm,mod,G in(('O',mo,O1),('S',ms,S1)): print('   nothing deleted: H',len(full(H1)),nm,len(full(G)),m.auc_ci(sc(mod,full(H1)),sc(mod,full(G))))
print('3. by number of edits seen (H vs O, H vs S)')
for k in(1,2,3):
    a=[r for r in H1 if len(r['e'])==k]; print('  ',k,len(a),[m.auc_ci(sc(mod,a),sc(mod,[r for r in G if len(r['e'])==k]))for mod,G in((mo,O1),(ms,S1))])
print('4. daily use'); sl=json.load(open('real/slices.json')); print('   slices',type(sl),len(sl),str(sl)[:400])
n=len(O1)
for share in(.01,.05): print('   flag',share,'caught',m.catch(p,q,share))
names=[f'{k}{i}' for k in m.FAM for i in range(len(F[0]['f'][k]))]; 
def why(r,mod=mo):
    z=mod[0].transform(m.mat([r],m.FAM))[0]*mod[1].coef_[0]; i=np.argsort(-abs(z))[:4]; return [(names[j],round(z[j],2)) for j in i]
def show(G,s,rev,k):
    for i in np.argsort(-s if rev else s)[:k]:
        r=G[i]; b=acc[r['n']].get('block'); print('  %.2f'%s[i],r['n'],'| total',ec(r),'visible',nv(r),'| block',str(b)[:110],'|',[(e['ns'],e['title'][:40],[t for t in e['tags'] if t[:2]!='mw'][:3],(e.get('comment') or '')[:90]) for e in r['e'][:2]],'| TEXT',re.sub(r'\s+',' ',r['x'])[:260])
print('5. ordinary accounts the model is most sure are AI'); show(O1,q,True,12)
print('6. hidden agents it misses most'); show(H1,p,False,8)
