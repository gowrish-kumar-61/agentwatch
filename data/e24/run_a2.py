import json,random,sys,time,urllib.request,collections as C
sys.path.insert(0,'.'); import agentwatch as aw, steer
from concurrent.futures import ThreadPoolExecutor
U='https://datasets-server.huggingface.co/'; D='dataset=risenlab%2Fagentlogs&config=agent_tasks&split=train'
def get(u):
    for i in range(8):
        try: return json.load(urllib.request.urlopen(u,timeout=90))
        except Exception as e: time.sleep(5*(i+1))
    raise RuntimeError(u)
N=get(U+'size?dataset=risenlab%2Fagentlogs&config=agent_tasks')['size']['config']['num_rows']; print('tasks',N,flush=True)
R=random.Random(20261214); got={}; seen={x['repo'].split('/')[0] for x in json.load(open('data/e24/a.json'))}|{'connectbot','TheAlmostGreat','t-h-omy'}
while len(got)<300:
    o=R.randrange(0,N-100); rows=[x['row'] for x in get(f'{U}rows?{D}&offset={o}&length=100')['rows']]; R.shuffle(rows); k=0
    for r in rows:
        c=r.get('creator')or{}; p=r.get('pull_request_artifacts')or[]
        if not p or (c.get('type')or'').lower()!='user' or not (p[0].get('repository')or{}).get('full_name') or not p[0].get('number'): continue
        ow=p[0]['repository']['full_name'].split('/')[0]
        if ow in seen: continue
        seen.add(ow); got[r['id']]=dict(repo=p[0]['repository']['full_name'],n=p[0]['number'],cid=c['id'],clogin=c['login'],created=r['created_at'],automation=r.get('automation_id')); k+=1
        if k==6 or len(got)==300: break
    time.sleep(1)
print('sampled',len(got),flush=True)
def one(t):
    try:
        r=steer.fetch(t['repo'],t['n']); p=aw.gh(f"/repos/{t['repo']}/pulls/{t['n']}") if r else None
        if p: r['pr_made']=p['created_at']; r['author']=(p['user'] or {}).get('login')
    except Exception as e: r={'err':str(e)[:100]}
    return {**t,'r':r}
with ThreadPoolExecutor(6) as ex: out=list(ex.map(one,got.values()))
json.dump(out,open('data/e24/a2.json','w'))
def v(x):
    r=x['r']
    if not r: return 'gone'
    if 'err' in r: return 'error'
    s=r['started']
    return s['how'] if s['how']!='recorded' else 'right' if x['cid'] in s.get('ids',[]) else 'WRONG'
print(C.Counter(v(x) for x in out))
for x in out:
    if v(x)=='WRONG': print('WRONG',x['repo'],x['n'],'key',x['clogin'],x['created'][:10],'tool',x['r']['started'])
L=[x['r'] for x in out if x['r'] and 'err' not in x['r']]
print('approved',C.Counter(r['approved']['how']+('' if r['approved']['accounts'] or r['approved']['how']=='unknown' else ' by nobody else') for r in L),'steered',C.Counter(r['steered']['how'] for r in L))
