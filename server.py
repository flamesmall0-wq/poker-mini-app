"""Per-Telegram-user sessions, live snapshots and single-turn authorized controls."""
import os,json,time,hmac,hashlib,base64,re,threading,secrets
from urllib.parse import parse_qsl,urlsplit
from http.server import ThreadingHTTPServer,BaseHTTPRequestHandler
from pathlib import Path
BOT_TOKEN=os.environ.get('TELEGRAM_BOT_TOKEN','')
BOT_NAME=os.environ.get('TELEGRAM_BOT_USERNAME','').strip().lstrip('@')
SIGNING=hmac.digest(BOT_TOKEN.encode(),('poker-v06:'+os.environ.get('POKER_AUTH_EPOCH','1')).encode(),'sha256')
NICK=re.compile(r'^[A-Za-z0-9_]{3,24}$'); USERNAME=re.compile(r'^[a-z0-9_]{5,32}$'); CARD=re.compile(r'^[2-9TJQKA][cdhs]$'); ID=re.compile(r'^[A-Za-z0-9_-]{12,128}$'); TURN=re.compile(r'^[A-Za-z0-9_-]{1,128}$')
ACTIONS=('CHECK','FOLD','CALL','RAISE','BET','MODIFY'); PAGE=Path(__file__).with_name('index.html')
CV=threading.Condition(); PENDING={}; STATES={}; COMMANDS={}; REV=secrets.randbelow(2**31)*1000000

def username(v): return v.strip().lstrip('@').lower() if isinstance(v,str) else ''
def eq(a,b): return hmac.compare_digest(str(a).encode(),str(b).encode())
def b64(b): return base64.urlsafe_b64encode(b).decode().rstrip('=')
def token(kind,subject,lifetime):
    body=b64(json.dumps([kind,subject,int(time.time())+lifetime],separators=(',',':')).encode());return body+'.'+b64(hmac.digest(SIGNING,body.encode(),'sha256'))
def verify(t,kind):
    try:
        body,sig=t.split('.');
        if not eq(sig,b64(hmac.digest(SIGNING,body.encode(),'sha256'))):return None
        k,s,exp=json.loads(base64.urlsafe_b64decode(body+'='*(-len(body)%4)));return s if k==kind and exp>time.time() else None
    except Exception:return None

def telegram(raw):
    try:
        if not BOT_TOKEN or not isinstance(raw,str) or len(raw)>16000:return None
        pairs=parse_qsl(raw,strict_parsing=True,max_num_fields=40);d=dict(pairs)
        if len(d)!=len(pairs):return None
        got=d.pop('hash'); data='\n'.join(k+'='+v for k,v in sorted(d.items()));secret=hmac.digest(b'WebAppData',BOT_TOKEN.encode(),'sha256')
        if not eq(got,hmac.digest(secret,data.encode(),'sha256').hex()) or not -30<=time.time()-int(d['auth_date'])<=3600:return None
        u=json.loads(d['user']);uid=str(u['id']);account=username(u.get('username'))
        if not uid.isdigit():return None
        return uid,account
    except (ValueError,TypeError,KeyError,AttributeError):return None

def prune():
    now=time.monotonic()
    for k in list(PENDING):
        if PENDING[k]['expires']<=now:del PENDING[k]
    for k in list(STATES):
        if now-STATES[k]['at']>60:del STATES[k];COMMANDS.pop(k,None)
    for k in list(COMMANDS):
        if now-COMMANDS[k]['at']>4:del COMMANDS[k]

def money(v):return v if type(v) in (int,float) and 0<=v<=1e12 else None
def seconds(v):return v if type(v)==int and 0<=v<=99 else None
def cards(v,n):return v if isinstance(v,list) and len(v)<=n and all(isinstance(c,str) and CARD.fullmatch(c) for c in v) and len(set(v))==len(v) else []
def normalize(d):
    if not isinstance(d,dict) or not isinstance(d.get('nickname'),str) or not NICK.fullmatch(d['nickname']):raise ValueError('nickname')
    status=d.get('status');stamp=d.get('timestamp');account=username(d.get('telegramUsername'))
    if status not in ('idle','table','unavailable','paused') or not USERNAME.fullmatch(account) or type(stamp) not in (int,float) or not time.time()-8<=stamp<=time.time()+8:raise ValueError('snapshot')
    out={'nickname':d['nickname'],'status':status,'telegramUsername':account}
    rec=d.get('receipt')
    if isinstance(rec,dict) and isinstance(rec.get('id'),str) and ID.fullmatch(rec['id']) and rec.get('status') in ('queued','sending','sent','failed','rejected','cancelled'):out['receipt']={'id':rec['id'],'status':rec['status']}
    if status!='table':return out
    hero=cards(d.get('hero'),2);board=cards(d.get('board'),5)
    if set(hero)&set(board):hero=[];board=[]
    used=set(hero+board);players=[];seen=set();seats=d.get('seats');seats=seats if type(seats)==int and 1<=seats<=10 else None
    for p in d.get('players',[])[:10]:
        if not isinstance(p,dict) or not isinstance(p.get('name'),str) or not NICK.fullmatch(p['name']):continue
        k=p['name'].lower()
        if k in seen:continue
        seen.add(k);own=k==d['nickname'].lower();hand=cards(p.get('cards'),2) if not own and p.get('shared') is True else []
        if len(hand)!=2 or used.intersection(hand):hand=[]
        used.update(hand)
        players.append({'name':p['name'],'hero':own,'stack':money(p.get('stack')),'bet':money(p.get('bet')),'action':p.get('action') if p.get('action') in ACTIONS else '', 'folded':p.get('folded') is True,'x':money(p.get('x')),'y':money(p.get('y')),'cards':hand,'backs':p.get('backs') is True,'seconds':seconds(p.get('seconds'))})
    turn=d.get('turn');turn=turn if isinstance(turn,str) and TURN.fullmatch(turn) else None
    acts=[a for a in ACTIONS if a in d.get('actions',[])];prices={a:money(d.get('prices',{}).get(a)) for a in ('CALL','RAISE','BET','MODIFY')}
    out.update(hero=hero,board=board,boardKnown=d.get('boardKnown') is True and len(board) in (0,3,4,5),pot=money(d.get('pot')),call=money(d.get('call')),seats=seats,players=players,actions=acts,turn=turn,control=d.get('control') is True and bool(turn),prices=prices,stack=money(d.get('stack')),seconds=seconds(d.get('seconds')),estimated=d.get('estimated') is True)
    return out

def current(key):
    s=STATES.get(key)
    if s and time.monotonic()-s['at']<30:return s
    return None

def public_state(s):
    if time.monotonic()-s['at']>3:
        return {'nickname':s['data']['nickname'],'status':'paused','rev':s['rev'],'reason':'reconnecting'}
    return dict(s['data'],rev=s['rev'])

def update(key,device,data):
    global REV
    old=STATES.get(key)
    if old and old['device']!=device and time.monotonic()-old['at']<12:return False
    if old and old['data']==data and time.monotonic()-old['at']<=3:old['at']=time.monotonic();return True
    REV+=1;STATES[key]={'device':device,'data':data,'at':time.monotonic(),'rev':REV,'used':old.get('used') if old and old['data'].get('turn')==data.get('turn') else None}
    CV.notify_all();return True

class Handler(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    def setup(self):
        super().setup();self.connection.settimeout(15)
    def log_message(self,*args):pass
    def send(self,code,body,ctype):
        self.send_response(code);self.send_header('Content-Type',ctype);self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('Referrer-Policy','no-referrer');self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
    def reply(self,code,obj):return self.send(code,json.dumps(obj,ensure_ascii=False,separators=(',',':')).encode(),'application/json; charset=utf-8')
    def data(self):
        n=int(self.headers.get('Content-Length','0'))
        if not 0<n<=65536:raise ValueError('length')
        return json.loads(self.rfile.read(n))
    def auth(self):return self.headers.get('Authorization','').removeprefix('Bearer ')
    def view(self):
        s=verify(self.auth(),'view06');return tuple(s) if isinstance(s,list) and len(s)==3 else None
    def do_GET(self):
        u=urlsplit(self.path);path=u.path
        if path=='/health':return self.reply(200,{'ok':True,'version':8})
        if path in ('/','/index.html'):return self.send(200,PAGE.read_bytes(),'text/html; charset=utf-8')
        if path=='/api/state':
            key=self.view()
            if not key:return self.reply(401,{'error':'auth'})
            try:since=int(dict(parse_qsl(u.query)).get('since','-1'))
            except ValueError:since=-1
            with CV:
                end=time.monotonic()+5
                while True:
                    s=current(key)
                    if not s:out={'nickname':key[2],'status':'offline','rev':-1,'reason':'waiting_for_signal'};break
                    if s['rev']!=since or time.monotonic()-s['at']>3 or time.monotonic()>=end:out=public_state(s);break
                    CV.wait(min(1,max(0,end-time.monotonic())))
            return self.reply(200,out)
        return self.reply(404,{'error':'not_found'})
    def do_POST(self):
        try:
            path=urlsplit(self.path).path;d=self.data()
            if path=='/api/publish':
                s=verify(self.auth(),'relay06')
                if not isinstance(s,list) or len(s)!=4:return self.reply(403,{'error':'invalid_credential'})
                uid,account,nick,device=s;key=(uid,account,nick)
                with CV:
                    prune();old=STATES.get(key)
                    if d.get('offline') is True:
                        if old and old['device']==device:STATES.pop(key,None);COMMANDS.pop(key,None);CV.notify_all()
                        return self.reply(200,{'ok':True})
                    data=normalize(d)
                    if data['telegramUsername']!=account or data['nickname'].lower()!=nick:return self.reply(403,{'error':'identity_mismatch'})
                    if not update(key,device,data):return self.reply(409,{'error':'device_busy'})
                    cmd=COMMANDS.get(key)
                    if cmd and (d.get('ack')==cmd['id'] or cmd['turn']!=data.get('turn') or not data.get('control')):COMMANDS.pop(key,None);cmd=None
                    return self.reply(200,{'ok':True,'command':{k:cmd[k] for k in ('id','turn','action','amount','price')} if cmd and cmd['device']==device else None})
            if path=='/api/link/start':
                account=username(d.get('username'));nick=d.get('nickname','');digest=d.get('digest','');machine=d.get('machine','');device=d.get('device','')
                if not USERNAME.fullmatch(account) or not isinstance(nick,str) or not NICK.fullmatch(nick) or not isinstance(machine,str) or not isinstance(device,str) or not ID.fullmatch(device) or not isinstance(digest,str) or not re.fullmatch(r'[a-f0-9]{64}',digest):return self.reply(400,{'error':'invalid'})
                machine=re.sub(r'[^A-Za-z0-9_.-]','',machine)[:64] or 'PC'
                with CV:
                    prune()
                    for k,v in list(PENDING.items()):
                        if not v.get('uid') and v['device']==device:del PENDING[k]
                    if len(PENDING)>=200:return self.reply(429,{'error':'rate'})
                    ident=secrets.token_urlsafe(24);PENDING[ident]={'digest':digest,'expires':time.monotonic()+300,'username':account,'nickname':nick.lower(),'machine':machine,'device':device}
                return self.reply(200,{'id':ident})
            if path in ('/api/login','/api/link/approve'):
                auth=telegram(d.get('initData'));nick=d.get('nickname','')
                if not auth:return self.reply(403,{'error':'telegram'})
                uid,account=auth
                if not USERNAME.fullmatch(account):return self.reply(403,{'error':'username_missing'})
                if not isinstance(nick,str) or not NICK.fullmatch(nick):return self.reply(400,{'error':'nickname'})
                key=(uid,account,nick.lower())
                with CV:
                    prune()
                    if path.endswith('/approve'):
                        req=PENDING.get(d.get('id',''))
                        if not req:return self.reply(410,{'error':'link'})
                        if req['username']!=account or req['nickname']!=nick.lower() or req.get('uid') not in (None,uid):return self.reply(403,{'error':'username_mismatch'})
                        req['uid']=uid;return self.reply(200,{'ok':True})
                    s=current(key)
                    if s:return self.reply(200,{'token':token('view06',list(key),8*3600),'state':public_state(s)})
                    pending=[{'id':k,'machine':v['machine']} for k,v in PENDING.items() if v['username']==account and v['nickname']==nick.lower() and not v.get('uid')]
                    if len(pending)==1:return self.reply(200,{'link':pending[0]})
                    if len(pending)>1:return self.reply(409,{'error':'multiple_pc'})
                    return self.reply(409,{'error':'offline'})
            if path=='/api/link/finish':
                proof=d.get('proof','')
                if not isinstance(proof,str) or len(proof)>128:return self.reply(400,{'error':'invalid'})
                with CV:
                    prune();req=PENDING.get(d.get('id',''))
                    if not req:return self.reply(410,{'error':'link'})
                    if not eq(req['digest'],hashlib.sha256(proof.encode()).hexdigest()):return self.reply(403,{'error':'forbidden'})
                    if not req.get('uid'):return self.reply(200,{'pending':True})
                    if 'credential' not in req:req['credential']=token('relay06',[req['uid'],req['username'],req['nickname'],req['device']],365*86400)
                    return self.reply(200,{'credential':req['credential']})
            if path=='/api/refresh':
                key=self.view()
                if not key:return self.reply(401,{'error':'auth'})
                return self.reply(200,{'token':token('view06',list(key),8*3600)})
            if path=='/api/action':
                key=self.view()
                if not key:return self.reply(401,{'error':'auth'})
                with CV:
                    prune();s=current(key);data=s['data'] if s else {};a=d.get('action');turn=d.get('turn');amount=d.get('amount');price=d.get('price')
                    if not s or time.monotonic()-s['at']>2 or not data.get('control') or not turn or turn!=data.get('turn') or a not in data.get('actions',[]):return self.reply(409,{'error':'turn_changed'})
                    if a in ('CALL','RAISE','BET','MODIFY') and (price is None or price!=data['prices'].get(a)):return self.reply(409,{'error':'price_changed'})
                    if a=='MODIFY' and (type(amount)!=int or data.get('stack') is None or not max(1,price)<=amount<=data['stack']):return self.reply(400,{'error':'amount'})
                    if a!='MODIFY':amount=None
                    if key in COMMANDS or s.get('used')==turn:return self.reply(409,{'error':'already_sent'})
                    ident=secrets.token_urlsafe(16);COMMANDS[key]={'id':ident,'device':s['device'],'turn':turn,'action':a,'amount':amount,'price':price,'at':time.monotonic()};s['used']=turn
                    return self.reply(200,{'accepted':True,'id':ident})
            return self.reply(404,{'error':'not_found'})
        except (ValueError,TypeError,AttributeError,KeyError):return self.reply(400,{'error':'invalid'})

if __name__=='__main__':
    if not re.fullmatch(r'[0-9]+:[A-Za-z0-9_-]{20,}',BOT_TOKEN) or not re.fullmatch(r'[A-Za-z0-9_]{5,32}',BOT_NAME):raise SystemExit('Set TELEGRAM_BOT_TOKEN and TELEGRAM_BOT_USERNAME in Environment.')
    ThreadingHTTPServer(('0.0.0.0',int(os.environ.get('PORT','10000'))),Handler).serve_forever()
