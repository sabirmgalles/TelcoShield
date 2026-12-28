import csv,hashlib,hmac,io,json,math,os,re,time,random,secrets,sqlite3,threading,webbrowser
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
ECHECS={}
D=os.path.dirname(os.path.abspath(__file__));PORT=8765;SESS={}
# type: (réseau, taux initial de panne/h, coût TND hypothétique, prévention)
CAT={'Porteuse analogique instable':('1G',.002,1500,'Recalibrer l’émetteur'),'BTS hors service':('2G',.002,3500,'Contrôler énergie et batteries'),'Liaison Abis dégradée':('2G',.003,1800,'Vérifier le faisceau hertzien'),'NodeB en surchauffe':('3G',.003,4200,'Tester la climatisation'),'Congestion 3G':('3G',.005,800,'Ajouter une porteuse'),'RRU / VSWR élevé':('4G',.0025,6500,'Inspecter feeders et connecteurs'),'Saturation PRB':('4G',.006,1200,'Équilibrer la charge'),'Panne Massive MIMO':('5G',.002,14000,'Surveiller température et firmware'),'Perte de synchro PTP':('5G',.0025,2500,'Horloge de secours'),'Attaque API cœur 5G':('5G',.001,8000,'mTLS et filtrage NRF'),'Désalignement THz':('6G',.006,9000,'Recalibrage automatique'),'Liaison NTN perdue':('6G',.0015,12000,'Basculer vers le terrestre')}
F=['nom','lat','lon','alerte','age','temp','charge','batterie']
def db():
    c=sqlite3.connect(os.path.join(D,'telcoshield.db'));c.row_factory=sqlite3.Row
    c.executescript('create table if not exists users(email text primary key,salt blob,hash blob,role text);create table if not exists sites(id integer primary key,nom,lat real,lon real,alerte,age real,temp real,charge real,batterie real,unique(nom,alerte));create table if not exists pannes(id integer primary key,alerte,quand default current_timestamp,par)')
    return c
def hp(p,s):return hashlib.pbkdf2_hmac('sha256',p.encode(),s,200000)
def clean(r):
    v=[str(r['nom']).strip()[:60],float(r['lat']),float(r['lon']),r['alerte']]+[float(r[k]) for k in F[4:]]
    if not(-90<=v[1]<=90 and -180<=v[2]<=180):raise ValueError('Ligne invalide')
    if not v[0] or v[3] not in CAT or not all(math.isfinite(x) for x in v[1:3]+v[4:]):raise ValueError('Ligne invalide')
    return v
def save(c,rows):
    for r in rows:c.execute('insert or replace into sites(%s) values(?,?,?,?,?,?,?,?)'%','.join(F),clean(r))
def incidents():
    with open(os.path.join(D,'static','securite.html'),encoding='utf-8') as f:t=f.read()
    return json.loads(re.search(r'id="data-json"[^>]*>(.*?)</script>',t,re.S)[1])['top_incidents']
def apercu():
    with open(os.path.join(D,'static','securite.html'),encoding='utf-8') as f:t=f.read()
    d=json.loads(re.search(r'id="data-json"[^>]*>(.*?)</script>',t,re.S)[1])
    m=next(x for x in d['model_metrics'] if x['model'].startswith('Ensemble'));n=d['edge_node_status']
    return [d['dataset_summary']['total_flows'],d['dataset_summary']['attack_flows'],m['precision'],m['auc'],round(sum(x['avg_latency_ms'] for x in n)/len(n),1)]
def menaces(s,inc):
    # lien avec Edge Threat : nœud gNB-<ville> ou UPF-Edge-Nord/Sud
    ville=s['nom'].rsplit('-',1)[0]
    tn=30<s['lat']<38 and 7<s['lon']<12
    zone='' if not tn else 'UPF-Edge-Nord' if s['lat']>=35.5 else 'UPF-Edge-Sud' if s['lat']<34.5 else ''
    g=[i['ensemble_score'] for i in inc if i['edge_node'].startswith(f'gNB-{ville}-')]
    z=[i['ensemble_score'] for i in inc if i['edge_node']==zone]
    return len(g)+len(z),1+.5*max(g,default=0)+.2*max(z,default=0)
def state(c,h):
    inc=incidents()
    n={r[0]:r[1] for r in c.execute('select alerte,count(*) from pannes group by alerte')}
    parc={r[0]:r[1] for r in c.execute('select alerte,count(*) from sites group by alerte')}
    out=[]
    for r in c.execute('select * from sites'):
        s=dict(r);g,base,cout,prev=CAT[s['alerte']]
        # calibrage : le taux initial est corrigé par les pannes réellement saisies (exposition : 720 h/site)
        taux=(base*2000+n.get(s['alerte'],0))/(2000+720*parc[s['alerte']]*bool(n.get(s['alerte'])))
        taux*=(1+s['age']/12)*(1+max(0,s['temp']-38)/12)*(1+max(0,s['charge']-65)/35)*(1+max(0,60-s['batterie'])/40)
        nb,k=menaces(s,inc) if g in('4G','5G') else (0,1)
        taux*=k;s['menaces']=nb
        p=1-math.exp(-taux*h);s.update(reseau=g,p=p,delai=round(1/taux),perte=round(p*cout),prevention=prev,niveau='Critique' if p>.6 else 'Majeure' if p>.3 else 'Mineure')
        out.append(s)
    return sorted(out,key=lambda s:-s['perte'])
def km(a,b):
    la,lo,lb,lp=map(math.radians,(a['lat'],a['lon'],b['lat'],b['lon']))
    return 12742*math.asin(math.sqrt(math.sin((lb-la)/2)**2+math.cos(la)*math.cos(lb)*math.sin((lp-lo)/2)**2))
def tournee(sites,k=6):
    # départ : le site à la plus forte perte, puis les voisins à moins de 1500 km
    todo=[s for s in sites if s['niveau']!='Mineure']
    if not todo:return []
    route=[todo.pop(0)]
    while len(route)<k:
        pos=route[-1];proches=[s for s in todo if km(route[0],s)<1500]
        if not proches:break
        s=min(proches,key=lambda s:(km(pos,s)+20)/(1+s['perte']/3000));todo.remove(s);route.append(s)
    return route
class H(BaseHTTPRequestHandler):
    def log_message(self,*a):pass
    def send(self,body,code=200,type='application/json',cookie=None):
        b=body if isinstance(body,bytes) else json.dumps(body).encode()
        self.send_response(code);self.send_header('Content-Type',type+'; charset=utf-8');self.send_header('Content-Length',str(len(b)))
        if cookie is not None:self.send_header('Set-Cookie','sid=%s; HttpOnly; SameSite=Strict; Path=/'%cookie)
        self.end_headers();self.wfile.write(b)
    def sid(self):return dict(x.strip().split('=',1) for x in self.headers.get('Cookie','').split(';') if '=' in x).get('sid')
    def ok_host(self):return self.headers.get('Host','').split(':')[0] in('127.0.0.1','localhost')
    def do_GET(self):
        if not self.ok_host():return self.send({},403)
        path,_,q=self.path.partition('?');u=SESS.get(self.sid());c=db()
        if path in('/ml.js','/ml.css','/pays.json'):
            with open(os.path.join(D,'static',path[1:]),'rb') as f:return self.send(f.read(),type='text/css' if path.endswith('css') else 'text/javascript')
        if path in('/','/securite'):
            if path=='/securite' and not u:return self.send({'erreur':'Connexion requise'},401)
            with open(os.path.join(D,'static','index.html' if path=='/' else 'securite.html'),'rb') as f:return self.send(f.read(),type='text/html')
        if path=='/api/me':return self.send({'user':u,'vide':not c.execute('select 1 from users').fetchone(),'types':list(CAT)})
        if not u:return self.send({'erreur':'Connexion requise'},401)
        if path=='/api/journal':
            return self.send([dict(r) for r in c.execute('select quand,alerte,par from pannes order by id desc limit 8')])
        if path=='/api/etat':
            h=int(q[2:]) if q.startswith('h=') and q[2:].isdigit() else 24;s=state(c,max(1,min(h,168)))
            return self.send({'apercu':apercu(),'incidents':incidents(),'sites':s,'tournee':[x['id'] for x in tournee(s)],'pannes':c.execute('select count(*) from pannes').fetchone()[0]})
        self.send({},404)
    def do_POST(self):
        if not self.ok_host() or self.headers.get('Content-Type')!='application/json':return self.send({},403)
        c=db();u=SESS.get(self.sid())
        try:
            d=json.loads(self.rfile.read(min(int(self.headers.get('Content-Length',0)),2_000_000)))
            if self.path=='/api/compte':
                first=not c.execute('select 1 from users').fetchone()
                if not first and (not u or u['role']!='admin'):return self.send({'erreur':'Réservé à l’admin'},403)
                if '@' not in d['email'] or len(d['passe'])<8:raise ValueError('Email valide et mot de passe de 8 caractères minimum')
                s=os.urandom(16);c.execute('insert into users values(?,?,?,?)',(d['email'].lower(),s,hp(d['passe'],s),'admin' if first else 'technicien'))
            elif self.path=='/api/login':
                n,t0=ECHECS.get(d['email'].lower(),(0,0))
                if n>=5 and time.time()-t0<60:return self.send({'erreur':'Trop d’essais, réessayez dans une minute'},429)
                r=c.execute('select * from users where email=?',(d['email'].lower(),)).fetchone()
                if not r or not hmac.compare_digest(hp(d['passe'],r['salt']),r['hash']):ECHECS[d['email'].lower()]=(n+1,time.time());return self.send({'erreur':'Email ou mot de passe incorrect'},401)
                ECHECS.pop(d['email'].lower(),None)
                t=secrets.token_urlsafe(32);SESS[t]={'email':r['email'],'role':r['role']};return self.send({},cookie=t)
            elif not u:return self.send({'erreur':'Connexion requise'},401)
            elif self.path=='/api/logout':SESS.pop(self.sid(),None)
            elif self.path=='/api/quitter':
                self.send({'ok':1});return threading.Thread(target=self.server.shutdown).start()
            elif self.path=='/api/scenario':
                if d['nom'] not in('monde','normal','tempete','canicule'):raise ValueError('Scénario inconnu')
                with open(os.path.join(D,'data',d['nom']+'.csv'),encoding='utf-8') as f:rows=list(csv.DictReader(f))
                c.execute('delete from sites');save(c,rows)
            elif self.path=='/api/simuler':
                c.execute('update sites set temp=?,charge=?,batterie=?,age=? where id=?',[float(d[k]) for k in('temp','charge','batterie','age')]+[int(d['id'])])
                s=next(x for x in state(c,max(1,min(int(d['h']),168))) if x['id']==int(d['id']));c.rollback()
                return self.send({'p':s['p'],'perte':s['perte']})
            elif self.path=='/api/site':save(c,[d])
            elif self.path=='/api/import':save(c,csv.DictReader(io.StringIO(d['csv'].lstrip('\ufeff'))))
            elif self.path=='/api/panne':
                r=c.execute('select alerte from sites where id=?',(d['id'],)).fetchone();c.execute('insert into pannes(alerte,par) values(?,?)',(r[0],u['email']))
            else:return self.send({},404)
            c.commit();self.send({'ok':1})
        except sqlite3.IntegrityError:self.send({'erreur':'Existe déjà'},400)
        except Exception as e:self.send({'erreur':str(e) or 'Requête invalide'},400)
class Serveur(ThreadingHTTPServer):allow_reuse_address=False
if __name__=='__main__':
    url=f'http://127.0.0.1:{PORT}'
    try:s=Serveur(('127.0.0.1',PORT),H)
    except OSError:webbrowser.open(url);raise SystemExit
    threading.Timer(1,webbrowser.open,[url]).start();s.serve_forever()
