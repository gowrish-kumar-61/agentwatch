# After the window: did the sensor miss any attack by the group that renames to "chore: cleanup"?
import sys,re,json; sys.path.insert(0,'.'); import agentwatch as aw
W=('2026-12-13T04:49:57','2026-12-14T02:10:00'); flagged={json.loads(l)['pr'] for l in open('data/live/alerts_final_raw.jsonl',encoding='utf-8') if l.startswith('{')}
H={}; hours=['2026-12-13T04..13T10'.split('..')]
cuts=['2026-12-13T04:49:57Z','2026-12-13T10:00:00Z','2026-12-13T15:00:00Z','2026-12-13T20:00:00Z','2026-12-14T00:00:00Z','2026-12-14T02:10:00Z']
for a,b in zip(cuts,cuts[1:]):
    for q in ('"chore: cleanup" in:title','"BUILD_OUT" in:title'):
        for pg in range(1,6):
            r=aw.gh('/search/issues',{'q':f'is:pr {q} created:{a}..{b}','per_page':100,'page':pg},search=True) or {}
            for i in r.get('items',[]): H[i['html_url']]=i
            if pg==1: print(a,q,'total',r.get('total_count'))
            if len(r.get('items',[]))<100: break
exact=[i for i in H.values() if i['title'].strip().lower()=='chore: cleanup' or 'BUILD_OUT' in i['title']]; print('hits',len(H),'exact',len(exact)); out=[]
for i in exact:
    r,n=re.search(r'github.com/(.+)/pull/(\d+)',i['html_url']).groups(); t=aw.gh(f'/repos/{r}/issues/{n}/timeline',{'per_page':100}) or []; p=aw.gh(f'/repos/{r}/pulls/{n}') or {}; f=aw.gh(f'/repos/{r}/pulls/{n}/files') or []
    txt=json.dumps([e.get('rename') for e in t])+(p.get('head')or{}).get('ref','')+''.join(g.get('patch')or'' for g in f)+i['title']
    hit='BUILD_OUT' in txt; br=(p.get('head')or{}).get('ref','')
    if hit or re.search(r'deps-[0-9a-f]{8}$',br): out.append((i['created_at'],i['user']['login'],i['html_url'],'FLAGGED' if i['html_url'] in flagged else 'MISSED',hit)); print(out[-1])
json.dump(out,open('data/live/missed.json','w')); print('attacks by this group in the window',len(out),'missed',sum(x[3]=='MISSED' for x in out))
