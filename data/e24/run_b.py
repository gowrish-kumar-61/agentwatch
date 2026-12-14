import json,random,sys,collections as C
sys.path.insert(0,'.'); import agentwatch as aw, steer
from concurrent.futures import ThreadPoolExecutor
R=random.Random(20261213); out={}; skip={'T3pp31','baigojahanzaib','sjoedev','JackSwingle01','invig','ClickMechanic'}
for app in('devin-ai-integration','claude','cursor'):
    hrs=[(d,h) for d in(10,11,12) for h in range(24)]; R.shuffle(hrs); own=set(skip); S=[]
    for d,h in hrs:
        s=aw.gh('/search/issues',{'q':f'author:app/{app} type:pr created:2026-12-{d}T{h:02}:00:00Z..2026-12-{d}T{h:02}:59:59Z','per_page':100},search=True) or {}
        I=s.get('items',[]); R.shuffle(I); k=0
        for i in I:
            r=i['repository_url'][29:]; o=r.split('/')[0]
            if o in own or k==10: continue
            own.add(o); S.append((r,i['number'])); k+=1
        if len(S)>=100: break
    S=S[:100]
    def one(t):
        try: return [*t,steer.fetch(*t)]
        except Exception as e: return [*t,{'err':str(e)[:80]}]
    with ThreadPoolExecutor(6) as ex: out[app]=list(ex.map(one,S))
    L=[x[2] for x in out[app] if x[2] and 'err' not in x[2]]
    print(app,'sampled',len(S),'read',len(L),'| started',dict(C.Counter(r['started']['how'] for r in L)),'| steered',dict(C.Counter(r['steered']['how'] for r in L)),'| approved by another account',sum(bool(r['approved']['accounts']) for r in L),'| merged, nobody else',sum(r['approved']['how']=='recorded' and not r['approved']['accounts'] for r in L),flush=True)
json.dump(out,open('data/e24/b.json','w'))
