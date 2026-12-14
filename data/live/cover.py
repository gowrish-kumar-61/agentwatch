# Is the collector complete? Independent list = public events archive (GH Archive) hour 12 on 10 Dec, versus our stored 12:00-12:10 window.
import gzip,json,sqlite3,sys
sys.path.insert(0,'.'); import agentwatch as aw
A=set()
for l in gzip.open('data/raw/2026-12-10-12.json.gz','rt',encoding='utf-8'):
    e=json.loads(l)
    if e['type']=='PullRequestEvent' and e['payload'].get('action')=='opened':
        p=e['payload']; A.add((e['created_at'],e['repo']['name'].lower(),p.get('number') or p['pull_request']['number']))
c=sqlite3.connect('file:data/dev.db?mode=ro',uri=True); w=c.execute('select min(start),max(end),sum(total),sum(stored),count(*) from windows').fetchone(); print('our windows',w)
lo,hi=c.execute('select min(created_at),max(created_at) from prs').fetchone()
D={(r.lower(),n) for r,n in c.execute('select repo,number from prs')}
X=[a for a in A if lo<=a[0]<=hi]; miss=[a for a in X if (a[1],a[2]) not in D]
print('archive opened in hour',len(A),'in our window',len(X),'missing from ours',len(miss))
for t,r,n in miss[:40]:
    p=aw.gh(f'/repos/{r}/pulls/{n}'); print(' ',t,r,n,p and (p['created_at'],p['user']['login'],p['base']['repo']['private']) or 'page gone or not readable')
