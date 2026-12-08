"""Single-owner, read-only poker table relay. No game actions."""
import os, json, time, hmac, hashlib, base64, re, threading, secrets
from urllib.parse import parse_qsl, urlsplit
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from collections import deque

BOT_TOKEN=os.environ.get('TELEGRAM_BOT_TOKEN','')
OWNER=os.environ.get('TELEGRAM_OWNER_ID','').strip()
BOT_NAME=os.environ.get('TELEGRAM_BOT_USERNAME','').strip().lstrip('@')
EPOCH=os.environ.get('POKER_AUTH_EPOCH','1')
SIGNING=hmac.digest(BOT_TOKEN.encode(),('poker-v03:'+OWNER+':'+EPOCH).encode(),'sha256')
PENDING={}
NICK=re.compile(r'^[A-Za-z0-9_]{3,24}$')
USERNAME=re.compile(r'^[a-z0-9_]{5,32}$')
def username(v):
    return v.strip().lstrip('@').lower() if isinstance(v,str) else ''
CARD=re.compile(r'^[2-9TJQKA][cdhs]$')
LOCK=threading.Lock(); latest=None; received=0; attempts=deque()
PAGE=Path(__file__).with_name('index.html')

def eq(a,b): return hmac.compare_digest(str(a).encode(),str(b).encode())
def b64(b): return base64.urlsafe_b64encode(b).decode().rstrip('=')
def unb64(s): return base64.urlsafe_b64decode(s+'='*(-len(s)%4))
def token(kind, subject, lifetime):
    body=b64(json.dumps([kind,subject,int(time.time())+lifetime],separators=(',',':')).encode())
    return body+'.'+b64(hmac.digest(SIGNING,body.encode(),'sha256'))
def verify(t,kind):
    try:
        body,sig=t.split('.')
        if not eq(sig,b64(hmac.digest(SIGNING,body.encode(),'sha256'))): return None
        k,subject,expiry=json.loads(unb64(body))
        return subject if k==kind and expiry>time.time() else None
    except Exception: return None

def telegram(raw):
    try:
        if not BOT_TOKEN or not OWNER or not isinstance(raw,str) or len(raw)>16000: return None
        pairs=parse_qsl(raw,strict_parsing=True,max_num_fields=40)
        d=dict(pairs)
        if len(d)!=len(pairs): return None
        got=d.pop('hash'); data='\n'.join(k+'='+v for k,v in sorted(d.items()))
        secret=hmac.digest(b'WebAppData',BOT_TOKEN.encode(),'sha256')
        if not eq(got,hmac.digest(secret,data.encode(),'sha256').hex()): return None
        age=time.time()-int(d['auth_date'])
        if not -30<=age<=3600: return None
        user=json.loads(d['user'])
        if str(user['id'])!=OWNER: return None
        return d
    except (ValueError,TypeError,KeyError,AttributeError): return None

def prune_pending():
    now=time.monotonic()
    for k in list(PENDING):
        if PENDING[k]['expires']<=now: del PENDING[k]

def money(v): return v if type(v) in (int,float) and 0<=v<=1e12 else None
def normalize(d):
    if not isinstance(d,dict) or not isinstance(d.get('nickname'),str) or not NICK.fullmatch(d['nickname']): raise ValueError('nickname')
    status=d.get('status')
    if status not in ('idle','table','unavailable','paused'): raise ValueError('status')
    stamp=d.get('timestamp');now=time.time()
    if type(stamp) not in (int,float) or not now-8<=stamp<=now+8: raise ValueError('stale snapshot')
    account=username(d.get('telegramUsername'))
    if not USERNAME.fullmatch(account): raise ValueError('telegram username')
    out={'nickname':d['nickname'],'status':status,'telegramUsername':account}
    if status!='table': return out
    def cards(key,maxlen):
        v=d.get(key,[])
        if not isinstance(v,list) or len(v)>maxlen or any(not isinstance(c,str) or not CARD.fullmatch(c) for c in v) or len(set(v))!=len(v): return []
        return v
    hero,board=cards('hero',2),cards('board',5)
    if set(hero)&set(board): hero=[];board=[]
    seats=d.get('seats'); seats=seats if type(seats)==int and 1<=seats<=10 else None
    players=[];seen=set()
    for p in d.get('players',[])[:10]:
        if not isinstance(p,dict) or not isinstance(p.get('name'),str) or not NICK.fullmatch(p['name']): continue
        name=p['name'];k=name.lower()
        if k in seen: continue
        seen.add(k)
        players.append({'name':name,'hero':k==d['nickname'].lower(),'stack':money(p.get('stack')),'bet':money(p.get('bet')),'action':p.get('action') if p.get('action') in ('CHECK','FOLD','CALL','BET','RAISE') else '', 'folded':p.get('folded') is True, 'x':money(p.get('x')),'y':money(p.get('y'))})
    out.update(hero=hero,board=board,boardKnown=d.get('boardKnown') is True and len(board) in (0,3,4,5),pot=money(d.get('pot')),call=money(d.get('call')),seats=seats,players=players,actions=[a for a in ('CHECK','FOLD','CALL','RAISE','BET','MODIFY') if a in d.get('actions',[])])
    return out

def current():
    return latest if latest and time.monotonic()-received<15 else None

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args): pass # Never log secrets or table cards.
    def reply(self,code,obj):
        body=json.dumps(obj,ensure_ascii=False).encode();self.send_response(code);self.send_header('Content-Type','application/json; charset=utf-8');self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
    def data(self):
        n=int(self.headers.get('Content-Length','0'))
        if not 0<n<=65536: raise ValueError('length')
        return json.loads(self.rfile.read(n))
    def auth(self): return self.headers.get('Authorization','').removeprefix('Bearer ')
    def do_GET(self):
        path = urlsplit(self.path).path
        if path=='/health': return self.reply(200,{'ok':True})
        if path in ('/','/index.html'):
            body=PAGE.read_bytes();self.send_response(200);self.send_header('Content-Type','text/html; charset=utf-8');self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('Referrer-Policy','no-referrer');self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body);return
        if path=='/api/state':
            subject=verify(self.auth(),'view')
            if not isinstance(subject,list) or len(subject)!=2: return self.reply(401,{'error':'auth'})
            nick,account=subject
            with LOCK: data=current()
            if not data or data['nickname'].lower()!=nick or data.get('telegramUsername')!=account: return self.reply(200,{'nickname':nick,'status':'offline'})
            return self.reply(200,data)
        return self.reply(404,{'error':'not_found'})
    def do_POST(self):
        global latest,received
        try:
            if self.path=='/api/publish':
                subject=verify(self.auth(),'relay05')
                if not isinstance(subject,list) or len(subject)!=2 or subject[0]!=OWNER: return self.reply(403,{'error':'forbidden'})
                d=self.data()
                if isinstance(d,dict) and d.get('offline') is True:
                    with LOCK:
                        if latest and latest.get('telegramUsername')==subject[1]: latest=None;received=0
                else:
                    data=normalize(d)
                    if data['telegramUsername']!=subject[1]: return self.reply(403,{'error':'username_mismatch'})
                    with LOCK: latest=data;received=time.monotonic()
                return self.reply(200,{'ok':True})
            if self.path=='/api/link/start':
                d=self.data(); digest=d.get('digest',''); account=username(d.get('username'))
                nick=d.get('nickname',''); machine=d.get('machine','')
                if not USERNAME.fullmatch(account): return self.reply(400,{'error':'username_missing'})
                if not isinstance(nick,str) or not NICK.fullmatch(nick) or not isinstance(machine,str): return self.reply(400,{'error':'nickname'})
                machine=re.sub(r'[^A-Za-z0-9_.-]','',machine)[:64] or 'PC'
                if not isinstance(digest,str) or not re.fullmatch(r'[a-f0-9]{64}',digest): return self.reply(400,{'error':'invalid'})
                with LOCK:
                    prune_pending()
                    for k,v in list(PENDING.items()):
                        if not v['approved'] and (v['username'],v['nickname'],v['machine'])==(account,nick.lower(),machine): del PENDING[k]
                    if len(PENDING)>=60: return self.reply(429,{'error':'rate'})
                    ident=secrets.token_urlsafe(24)
                    PENDING[ident]={'digest':digest,'expires':time.monotonic()+300,'approved':False,'username':account,'nickname':nick.lower(),'machine':machine}
                return self.reply(200,{'id':ident})
            if self.path=='/api/link/approve':
                d=self.data(); auth=telegram(d.get('initData'))
                if not auth: return self.reply(403,{'error':'telegram'})
                ident=d.get('id',''); nick=d.get('nickname','')
                if not isinstance(ident,str) or not isinstance(nick,str) or not NICK.fullmatch(nick): return self.reply(400,{'error':'link'})
                with LOCK:
                    prune_pending(); req=PENDING.get(ident)
                    if not req: return self.reply(410,{'error':'link'})
                    if req['username']!=username(json.loads(auth['user']).get('username')) or req['nickname']!=nick.lower(): return self.reply(403,{'error':'username_mismatch'})
                    req['approved']=True
                return self.reply(200,{'ok':True})
            if self.path=='/api/link/finish':
                d=self.data(); ident=d.get('id',''); proof=d.get('proof','')
                if not isinstance(ident,str) or not isinstance(proof,str) or len(proof)>128: return self.reply(400,{'error':'invalid'})
                with LOCK:
                    prune_pending(); req=PENDING.get(ident)
                    if not req: return self.reply(410,{'error':'link'})
                    if not eq(req['digest'],hashlib.sha256(proof.encode()).hexdigest()): return self.reply(403,{'error':'forbidden'})
                    if not req['approved']: return self.reply(200,{'pending':True})
                    # Same proof can retrieve the same credential until expiry if the response was lost.
                    if 'credential' not in req: req['credential']=token('relay05',[OWNER,req['username']],365*86400)
                    credential=req['credential']
                return self.reply(200,{'credential':credential})
            if self.path=='/api/login':
                d=self.data(); nick=d.get('nickname','').strip()
                if not NICK.fullmatch(nick): return self.reply(400,{'error':'nickname'})
                auth=telegram(d.get('initData'))
                if not auth: return self.reply(403,{'error':'telegram'})
                account=username(json.loads(auth['user']).get('username'))
                if not USERNAME.fullmatch(account): return self.reply(403,{'error':'username_missing'})
                with LOCK:
                    data=current();prune_pending()
                    pending=[{'id':k,'machine':v['machine']} for k,v in PENDING.items() if v['username']==account and v['nickname']==nick.lower() and not v['approved']]
                    wrong_account=any(v['nickname']==nick.lower() and v['username']!=account and not v['approved'] for v in PENDING.values())
                if not data or data['nickname'].lower()!=nick.lower():
                    if len(pending)==1: return self.reply(200,{'link':pending[0]})
                    if len(pending)>1: return self.reply(409,{'error':'multiple_pc'})
                    if wrong_account: return self.reply(403,{'error':'username_mismatch'})
                    return self.reply(409,{'error':'offline'})
                if data.get('telegramUsername')!=account: return self.reply(403,{'error':'username_mismatch'})
                return self.reply(200,{'token':token('view',[nick.lower(),account],8*3600),'state':data})
            return self.reply(404,{'error':'not_found'})
        except (ValueError,TypeError,AttributeError,KeyError): return self.reply(400,{'error':'invalid'})

if __name__=='__main__':
    if not re.fullmatch(r'[0-9]+:[A-Za-z0-9_-]{20,}',BOT_TOKEN) or not OWNER.isdigit() or not re.fullmatch(r'[A-Za-z0-9_]{5,32}',BOT_NAME): raise SystemExit('Set TELEGRAM_BOT_TOKEN, TELEGRAM_OWNER_ID, TELEGRAM_BOT_USERNAME in Environment.')
    ThreadingHTTPServer(('0.0.0.0',int(os.environ.get('PORT','10000'))),Handler).serve_forever()
