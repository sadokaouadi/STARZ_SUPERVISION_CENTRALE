"""Collecte locale ASUS, lecture seule sur les machines."""
import datetime, sqlite3, threading, time, json, math, re
from contextlib import closing
from pathlib import Path
from urllib.parse import quote

DB=Path(__file__).with_name('rendements_asus.sqlite3')
STATE={}
def conn():
    return sqlite3.connect(DB,timeout=3)
def setup():
    with closing(conn()) as c:
        c.execute('CREATE TABLE IF NOT EXISTS rendement(machine TEXT, wo TEXT, signature TEXT, doc TEXT, due REAL, visible INTEGER, PRIMARY KEY(machine,wo))')
        c.execute('CREATE TABLE IF NOT EXISTS net_versions(version TEXT PRIMARY KEY)')
        if c.execute("INSERT OR IGNORE INTO net_versions VALUES('FOURCHETTE1')").rowcount:
            c.execute("UPDATE rendement SET due=0 WHERE visible=1 AND machine='m1' AND doc LIKE '%Temps actif non confirm%'")
        c.commit()

def number(v):
    try:
        x=float(str(v).replace(',','.'))
        return x if math.isfinite(x) and x>=0 else None
    except (ValueError,TypeError):return None

def stamp(*values):
    for v in values:
        try:return datetime.datetime.fromisoformat(str(v).replace('Z','+00:00')).isoformat()[:19]
        except ValueError:pass
    return ''

def plan(p,d=None):
    d=d or {}
    p={**p,**{k:v for k,v in (d.get('plan') or {}).items() if v is not None}}
    c=d.get('control') or {}
    m=d.get('metrics') or {}
    end=stamp(c.get('date_cloture'),p.get('date_cloture'),c.get('date_controle'),p.get('date_controle'))
    when=end or stamp(p.get('last_session_end'),p.get('last_activity'),p.get('last_activity_at'))
    qty=number(p.get('real'))
    elapsed=number(m.get('elapsed_seconds'))
    active=number(m.get('active_seconds'))
    reasons=[]
    if not end:reasons.append('Clôture non datée • dernière activité si disponible')
    if not d:reasons.append('Détail en attente')
    if qty is None:reasons.append('Quantité validée manquante')
    if not elapsed:reasons.append('Durée totale manquante')
    if not active or not elapsed or active>elapsed:
        active=None
        reasons.append('Temps actif non confirmé')
    gross=round(qty*3600/elapsed,4) if qty is not None and elapsed else None
    net=round(qty*3600/active,4) if qty is not None and active else None
    spread=None
    if m.get('net_method')=='FOURCHETTE' and active is None and qty and elapsed:
        pair=m.get('net_range')
        if isinstance(pair,list) and len(pair)==2:
            lo,hi=map(number,pair)
            if lo and hi and lo<=hi and qty*3600/lo<=elapsed+0.01:
                spread=dict(method='FOURCHETTE',net=[lo,hi],active=[qty*3600/hi,qty*3600/lo],
                            seconds=number(m.get('observed_physical_seconds')),count=number(m.get('observed_pauses')))
                reasons.remove('Temps actif non confirmé')
    if m.get('pause_quality'):reasons.append(str(m['pause_quality'])[:100])
    if m.get('reel_change_seconds') is not None:reasons.append('Bobine (s) '+str(m['reel_change_seconds'])[:20])
    typ=str(p.get('type_cable') or 'Inconnu').strip().upper() or 'Inconnu'
    if typ=='INCONNU':typ='Inconnu'
    return [typ,number(p.get('length')),str(p['wo']),when,qty,number(p.get('detected')),elapsed,active,
            number(m.get('physical_pause_seconds')),number(m.get('app_pause_seconds')),None,None,None,None,None,None,
            gross,net,'DIRECT' if gross is not None else 'A REVOIR','ASUS • quantité réelle validée si disponible',' · '.join(reasons),'ASUS',spread]

def cycle(machine,get):
    plans=get('/api/catalog').get('plans')
    if not isinstance(plans,list):raise ValueError('catalogue')
    todo=[]
    with closing(conn()) as db:
        with db:
            for p in plans:
                if not isinstance(p,dict) or not p.get('wo'):continue
                wo=str(p['wo'])
                status=str(p.get('status','')).strip().upper().replace('É','E')
                if status not in ('TERMINE','CLOTURE') or p.get('deleted') or p.get('archived'):
                    if status or p.get('deleted') or p.get('archived'):
                        db.execute('UPDATE rendement SET visible=0 WHERE machine=? AND wo=? AND visible=1',(machine,wo))
                    continue
                sig=json.dumps([p.get(k) for k in ('status','control_status','real','detected','length','type_cable','date_cloture','date_controle','last_activity','last_session_end','session_count','faults')],ensure_ascii=False)
                old=db.execute('SELECT signature,due,visible FROM rendement WHERE machine=? AND wo=?',(machine,wo)).fetchone()
                row=plan(p)
                if not old or old[0]!=sig or not old[2]:
                    db.execute('INSERT OR REPLACE INTO rendement VALUES(?,?,?,?,0,1)',(machine,wo,sig,json.dumps(row)))
                    due=0
                else:due=old[1]
                if due<=time.time() and re.fullmatch(r'[0-9A-Za-z][0-9A-Za-z/_.-]{0,99}',wo):
                    todo.append((due,row[3],wo,p))
        STATE[machine]='Catalogue lu à '+time.strftime('%H:%M:%S')
        todo.sort(key=lambda x:(x[2]=='49054-3',x[1],x[2]),reverse=True)
        fresh=[x for x in todo if not x[0]]
        retry=sorted((x for x in todo if x[0]),key=lambda x:x[0])
        todo=fresh[:8]+retry[:2]+fresh[8:]+retry[2:]
        start=time.monotonic()
        for _,_,wo,p in todo[:10]:
            if time.monotonic()-start>12:break
            try:
                d=get('/api/plan?wo='+quote(wo))
                detail=d['plan']
                if str(detail['wo'])!=wo:raise ValueError('plan')
                if str(detail.get('status',p['status'])).strip().upper() not in ('TERMINE','CLOTURE','TERMINÉ','CLÔTURÉ'):raise ValueError('statut')
                row=plan(p,d)
                delay=86400 if row[17] is not None or row[22] else 3600 if row[16] is not None else 600
                with db:db.execute('UPDATE rendement SET doc=?,due=? WHERE machine=? AND wo=?',(json.dumps(row),time.time()+delay,machine,wo))
            except Exception:
                with db:db.execute('UPDATE rendement SET due=? WHERE machine=? AND wo=?',(time.time()+120,machine,wo))
                STATE[machine]='Détails partiels • nouvel essai automatique'
            time.sleep(.35)

def read():
    with closing(conn()) as db:
        out={k:{'rows':[],'hidden':[],'state':STATE.get(k,'Démarrage')} for k in ('m1','m2')}
        for k,wo,s,visible in db.execute('SELECT machine,wo,doc,visible FROM rendement ORDER BY machine,wo'):
            if visible:out[k]['rows'].append(json.loads(s))
            else:out[k]['hidden'].append(wo)
        return out

def start(cfg,fetch):
    def run(k):
        while True:
            try:
                setup()
                cycle(k,lambda ep:fetch(cfg,k,ep,max_age=14 if ep=='/api/catalog' else 0,timeout=6))
            except Exception as e:STATE[k]='Synchronisation interrompue • historique conservé • '+type(e).__name__
            time.sleep(30)
    for k in ('m1','m2'):
        if cfg['machines'].get(k,{}).get('enabled'):
            threading.Thread(target=run,args=(k,),daemon=True).start()
        else:STATE[k]='Machine désactivée'
