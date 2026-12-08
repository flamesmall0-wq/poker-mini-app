"""Single-owner, read-only poker table relay. No game actions."""
import os, json, time, hmac, hashlib, base64, re, threading
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from collections import deque

BRIDGE=os.environ.get('POKER_BRIDGE_KEY','')
PAIR=os.environ.get('POKER_PAIR_CODE','')
NICK=re.compile(r'^[A-Za-z0-9_]{3,24}$')
CARD=re.compile(r'^[2-9TJQKA][cdhs]$')
LOCK=threading.Lock(); latest=None; received=0; attempts=deque()
PAGE=Path(__file__).with_name('index.html')

def eq(a,b): return hmac.compare_digest(str(a).encode(),str(b).encode())
def b64(b): return base64.urlsafe_b64encode(b).decode().rstrip('=')
def unb64(s): return base64.urlsafe_b64decode(s+'='*(-len(s)%4))
def token(nick):
    body=b64(json.dumps([nick.lower(),int(time.time())+30*86400]).encode())
    return body+'.'+b64(hmac.digest(BRIDGE.encode(),('viewer:'+PAIR+':'+body).encode(),'sha256'))
def verify(t):
    try:
        body, sig=t.split('.')
        if not eq(sig,b64(hmac.digest(BRIDGE.encode(),('viewer:'+PAIR+':'+body).encode(),'sha256'))): return None
        nick,expiry=json.loads(unb64(body))
        return nick if NICK.fullmatch(nick) and expiry>time.time() else None
    except Exception: return None

def money(v): return v if type(v) in (int,float) and 0<=v<=1e12 else None
def normalize(d):
    if not isinstance(d,dict) or not isinstance(d.get('nickname'),str) or not NICK.fullmatch(d['nickname']): raise ValueError('nickname')
    status=d.get('status')
    if status not in ('idle','table','unavailable'): raise ValueError('status')
    stamp=d.get('timestamp');now=time.time()
    if type(stamp) not in (int,float) or not now-8<=stamp<=now+8: raise ValueError('stale snapshot')
    out={'nickname':d['nickname'],'status':status}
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
    return latest if latest and time.monotonic()-received<8 else None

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
        if self.path=='/health': return self.reply(200,{'ok':True})
        if self.path in ('/','/index.html'):
            body=PAGE.read_bytes();self.send_response(200);self.send_header('Content-Type','text/html; charset=utf-8');self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('Referrer-Policy','no-referrer');self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body);return
        if self.path=='/api/state':
            nick=verify(self.auth())
            if not nick: return self.reply(401,{'error':'auth'})
            with LOCK: data=current()
            if not data or data['nickname'].lower()!=nick: return self.reply(200,{'nickname':nick,'status':'offline'})
            return self.reply(200,data)
        return self.reply(404,{'error':'not_found'})
    def do_POST(self):
        global latest,received
        try:
            if self.path=='/api/publish':
                if not eq(self.auth(),BRIDGE): return self.reply(403,{'error':'forbidden'})
                d=self.data()
                if isinstance(d,dict) and d.get('offline') is True:
                    with LOCK: latest=None;received=0
                else:
                    data=normalize(d)
                    with LOCK: latest=data;received=time.monotonic()
                return self.reply(200,{'ok':True})
            if self.path=='/api/login':
                d=self.data();nick=d.get('nickname','').strip();code=d.get('code','')
                if not NICK.fullmatch(nick): return self.reply(400,{'error':'nickname'})
                with LOCK:
                    now=time.monotonic()
                    while attempts and now-attempts[0]>60: attempts.popleft()
                    if len(attempts)>=15: return self.reply(429,{'error':'rate'})
                    attempts.append(now); data=current()
                if not eq(code,PAIR): return self.reply(403,{'error':'code'})
                if not data or data['nickname'].lower()!=nick.lower(): return self.reply(409,{'error':'offline'})
                return self.reply(200,{'token':token(nick),'state':data})
            return self.reply(404,{'error':'not_found'})
        except (ValueError,TypeError,AttributeError,KeyError): return self.reply(400,{'error':'invalid'})

if __name__=='__main__':
    if len(BRIDGE)<32 or len(PAIR)<20 or eq(BRIDGE,PAIR): raise SystemExit('Set different POKER_BRIDGE_KEY (32+ chars) and POKER_PAIR_CODE (20+ chars).')
    ThreadingHTTPServer(('0.0.0.0',int(os.environ.get('PORT','10000'))),Handler).serve_forever()
