"""Recompute the report's main numbers from the raw files. Prints every mismatch."""
import json,statistics as st,datetime as d,collections as C
bad=0
def ck(name,got,want):
    global bad
    ok=got==want; bad+=not ok; print('ok  ' if ok else 'BAD ',name,got,'' if ok else f'report says {want}')
J=lambda f:[json.loads(l) for l in open(f,encoding='utf-8') if l.strip()]
b=json.load(open('data/baltic.json',encoding='utf-8')); m=sorted(x['mins'] for x in b if x['mins'] is not None)
mark=lambda x:'branch' if 'BUILD_OUT' in (x['branch'] or '') else 'title' if 'BUILD_OUT' in x['title'] or any('BUILD_OUT' in r[1] for r in x['ren'] or []) else 'files'
ck('A attacks, projects',(len(b),len({x['repo'] for x in b})),(40,35)); ck('A where',dict(C.Counter(map(mark,b))),{'title':19,'branch':4,'files':17}); ck('A closed, median',(len(m),round(st.median(m),1)),(39,5.2))
A=json.load(open('data/e24/a2.json')); t=lambda s:d.datetime.fromisoformat(s[:19])
F=[x for x in A if x['r'] and x['r']['author']=='Copilot' and abs((t(x['created'])-t(x['r']['pr_made'])).total_seconds())<=600]; S=[x for x in A if x not in F]
right=lambda x:x['cid'] in x['r']['started'].get('ids',[])
ck('copilot n, right, unknown',(len(F),sum(map(right,F)),sum(x['r']['started']['how']=='unknown' for x in F)),(187,185,2))
ck('owner guess',sum(x['clogin'].lower()==x['repo'].split('/')[0].lower() for x in F),98)
ck('later, approved',(sum(x['r']['steered']['how']=='recorded' for x in F),sum(bool(x['r']['approved']['accounts']) for x in F)),(62,118))
N=[x for x in S if not right(x)]; ck('13 other starters, found',(len(N),sum(x['clogin'].lower() in [a.lower() for a in x['r']['steered']['accounts']] for x in N)),(13,12))
B=json.load(open('data/e24/b.json'))
for a,w in(('devin-ai-integration',(70,2,28,41)),('claude',(0,10,43,32)),('cursor',(0,1,13,9))):
    L=[x[2] for x in B[a]]; ck(a,(sum(r['started']['how']=='stated' for r in L),sum(r['steered']['how']=='recorded' for r in L),sum(bool(r['approved']['accounts']) for r in L),sum(r['approved']['how']=='recorded' and not r['approved']['accounts'] for r in L)),w)
L=[r for r in J('release/track2/sim_qwen_labels.jsonl') if 'id' in r]; P={'H','EVH','T4','T5'}
k=lambda r:'person' if r['pred_label'].startswith('human') else 'machine' if r['pred_label'].startswith('machine') else 'none'
for nm,c,w in(('person',True,(63,16,1)),('nobody',False,(68,16,16))):
    X=C.Counter(k(r) for r in L if (r['condition'] in P)==c); ck('timing '+nm,(X['person'],X['machine'],X['none']),w)
T=J('release/track1/t1_cases.jsonl'); ck('cases, single',(len(T),sum(x['kind'].startswith('account') for x in T)),(31,27)); ck('wikipedia list',len(J('release/track1/wikipedia_agents.jsonl')),43)
ck('simulated runs',sum(len([r for r in J(f'release/track2/{f}_labels.jsonl') if 'id' in r]) for f in('sim_qwen','sim_gemini','aisi_recreation')),400)
r=json.load(open('data/e19/result.json',encoding='utf-8')); ck('wiki test n',(r['n']['H'][1],r['n']['O'][1],r['n']['S'][1]),(95,456,194)); ck('wiki AUC',(round(r['H_vs_O']['all'][0],2),round(r['H_vs_S']['all'][0],2)),(.92,.93)); print('     caught at 1%:',r['H_vs_O']['caught_at_1pct'])
print('mismatches:',bad)
print('\nCopilot result by period (after the fact):'); G={}
for x in F: q=x['created'][:4]+' '+('Jan-Jun' if int(x['created'][5:7])<7 else 'Jul-Dec'); G.setdefault(q,[]).append(right(x))
for q in sorted(G): print('  ',q,sum(G[q]),'of',len(G[q]))
A1=json.load(open('data/e24/a.json')); print('span',min(x['created'] for x in F)[:10],max(x['created'] for x in F)[:10],'repos',len({x['repo'] for x in F}),'people',len({x['cid'] for x in F}))
