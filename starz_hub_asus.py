# -*- coding: utf-8 -*-
"""STARZ supervision centrale ASUS, avec gestion des plans preparee.

Les modifications distantes restent DESACTIVEES tant que l agent de chaque
machine ne les autorise pas explicitement avec des identifiants admin distincts.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CONFIG = Path(os.environ.get('STARZ_HUB_CONFIG') or
              (Path(os.environ.get('LOCALAPPDATA') or str(Path.home())) / 'STARZ' / 'supervision_centrale.json'))
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # pas de proxy vers les IP de l'usine
CACHE = {}
LOCK = threading.RLock()
MACHINES = ('m1', 'm2')
ADMIN_CSRF = secrets.token_urlsafe(32)
ADMIN_PROTOCOL_VERSION = 1
# STARZ_V8_7_DIAGNOSTIC_M2 : report the actual machine and real remote HTTP status.
class RemoteAdminRejection(RuntimeError):
    def __init__(self, message, status):
        super().__init__(message)
        self.status = status if status in (400,409,423,503) else 503


def config():
    c = json.loads(CONFIG.read_text(encoding='utf-8-sig'))
    if c.get('listen_port', 8770) != 8770:
        raise ValueError('Le tableau de bord ASUS utilise seulement le port local 8770.')
    for k in MACHINES:
        m = c['machines'][k]
        if not m.get('enabled', False):
            continue
        url = urllib.parse.urlsplit(m['url'])
        if url.scheme != 'http' or url.username or url.password or url.path not in ('', '/') or url.query or url.fragment:
            raise ValueError('Adresse %s incorrecte' % k)
        host = ipaddress.ip_address(url.hostname or '')
        if not (host.is_private and host.version == 4 and host != ipaddress.IPv4Address('127.0.0.1')):
            raise ValueError('Le serveur %s doit utiliser une IP privee de l usine.' % k)
        if not (url.port and 1024 <= url.port <= 65535):
            raise ValueError('Port invalide pour %s.' % k)
        if not m.get('username') or not m.get('password'):
            raise ValueError('Identifiants manquants pour %s.' % k)
    return c


def fetch_machine(cfg, m_id, endpoint, max_age=0, timeout=4):
    mc = cfg['machines'][m_id]
    if not mc.get('enabled'):
        raise RuntimeError('Machine non configuree sur ASUS')
    cache_key = (m_id, endpoint)
    now = time.monotonic()
    if max_age:
        with LOCK:
            item = CACHE.get(cache_key)
            if item and now - item[0] < max_age:
                return item[1]
    url = mc['url'].rstrip('/') + endpoint
    secret = (mc['username'] + ':' + mc['password']).encode('utf-8')
    req = urllib.request.Request(url, headers={
        'Authorization': 'Basic ' + base64.b64encode(secret).decode('ascii'),
        'Accept': 'application/json',
        'Cache-Control': 'no-cache',
    })
    try:
        with OPENER.open(req, timeout=timeout) as response:
            # Eviter une lecture gigantesque en memoire sur le PC ASUS.
            payload = response.read(14_000_001)
            if len(payload) > 14_000_000:
                raise RuntimeError('Historique trop volumineux pour ce test')
            data = json.loads(payload.decode('utf-8-sig'))
        if isinstance(data, dict) and 'error' in data:
            raise RuntimeError(str(data['error'])[:150])
        with LOCK:
            CACHE[cache_key] = (time.monotonic(), data)
        return data
    except urllib.error.HTTPError as exc:
        if exc.code == 401:
            raise RuntimeError('Mot de passe incorrect pour %s' % m_id) from exc
        if exc.code == 403:
            raise RuntimeError('IP ASUS non autorisee sur %s : verifier l IP vue par la machine' % m_id) from exc
        raise RuntimeError('HTTP %s pour %s' % (exc.code, m_id)) from exc
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise RuntimeError('Machine indisponible sur le reseau (%s)' % m_id) from exc


def one_snapshot(cfg, m_id):
    if not cfg['machines'][m_id].get('enabled'):
        return {'id': m_id, 'ok': False, 'message': 'Non configuree'}
    try:
        data = fetch_machine(cfg, m_id, '/api/snapshot', max_age=.7, timeout=3.0)
        return {'id': m_id, 'ok': True, 'data': data, 'received_at': time.strftime('%Y-%m-%d %H:%M:%S')}
    except Exception as exc:
        return {'id': m_id, 'ok': False, 'message': str(exc)[:160]}


def overview(cfg):
    with ThreadPoolExecutor(max_workers=2) as pool:
        futs = {k: pool.submit(one_snapshot, cfg, k) for k in MACHINES}
        machines = {k: fut.result() for k, fut in futs.items()}
    return {'machines': machines, 'generated_at': time.strftime('%Y-%m-%d %H:%M:%S')}


def catalog(cfg):
    result = {}
    with ThreadPoolExecutor(max_workers=2) as pool:
        futs = {k: pool.submit(fetch_machine, cfg, k, '/api/catalog', 14, 6.0)
                for k in MACHINES if cfg['machines'][k].get('enabled')}
        for k in MACHINES:
            if k not in futs:
                result[k] = {'ok': False, 'message': 'Non configuree'}
                continue
            try:
                d = futs[k].result()
                result[k] = {'ok': True, 'data': {field: d.get(field, []) for field in ('commands','plans','reels','warnings')}}
            except Exception as exc:
                result[k] = {'ok': False, 'message': str(exc)[:160]}
    return {'machines': result, 'generated_at': time.strftime('%Y-%m-%d %H:%M:%S')}



def admin_settings(cfg, machine):
    # Les identifiants administrateur ne sont jamais lus des champs lecture seule.
    item = (cfg.get('admin') or {}).get(machine) or {}
    return item if isinstance(item, dict) else {}


def admin_call(cfg, machine, endpoint, data=None, timeout=5):
    item = admin_settings(cfg, machine)
    if not item.get('enabled') or not re.fullmatch(r'[0-9a-fA-F]{64}',str(item.get('signing_key',''))):
        raise RuntimeError('Administration distante non configuree pour '+machine)
    if not cfg['machines'][machine].get('enabled'):
        raise RuntimeError('Machine non configuree')
    url = cfg['machines'][machine]['url'].rstrip('/') + endpoint
    headers = {'Accept':'application/json', 'Cache-Control':'no-cache'}
    body = None
    if data is not None:
        body = json.dumps(data, ensure_ascii=False).encode('utf-8')
        headers['Content-Type'] = 'application/json'
    method = 'POST' if body is not None else 'GET'
    stamp = str(int(time.time()))
    nonce = secrets.token_hex(16)
    digest = hashlib.sha256(body or b'').hexdigest()
    payload = '\n'.join((method,endpoint,stamp,nonce,digest)).encode('ascii')
    sig = hmac.new(bytes.fromhex(item['signing_key']),payload,hashlib.sha256).hexdigest()
    headers.update({'X-STARZ-Admin-Timestamp':stamp,
                    'X-STARZ-Admin-Nonce':nonce,
                    'X-STARZ-Admin-Signature':sig})
    req = urllib.request.Request(url, data=body, headers=headers,
                                 method='POST' if body is not None else 'GET')
    try:
        with OPENER.open(req, timeout=timeout) as response:
            limit = 2_000_000 if endpoint == '/api/admin/full/catalog' else 65536
            raw = response.read(limit + 1)
            if len(raw) > limit: raise RuntimeError('Reponse distante trop volumineuse')
            result = json.loads(raw.decode('utf-8-sig'))
        if not isinstance(result,dict): raise RuntimeError('Reponse serveur invalide')
        if result.get('error'): raise RuntimeError(str(result['error'])[:150])
        return result
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise RuntimeError('Module administration absent sur la machine') from exc
        if exc.code in (401,403):
            raise RuntimeError('Acces administrateur refuse sur la machine') from exc
        # Preserve explicit business denials, including the chosen machine, rather than
        # misreporting M2 as M1 and converting every expected 409/423 into HTTP 503.
        if exc.code in (400,409,423,503):
            remote_error = None
            try:
                raw = exc.read(2049)
                if len(raw) <= 2048:
                    parsed = json.loads(raw.decode('utf-8-sig'))
                    remote_error = parsed.get('error') if isinstance(parsed,dict) else None
            except (UnicodeError, ValueError, AttributeError):
                pass
            if isinstance(remote_error,str) and 0 < len(remote_error) <= 170:
                raise RemoteAdminRejection(machine.upper() + ' : ' + remote_error, exc.code) from exc
            raise RemoteAdminRejection(machine.upper() + ' : HTTP ' + str(exc.code), exc.code) from exc
        raise RuntimeError('Machine '+machine.upper()+' : HTTP '+str(exc.code)) from exc
    except (urllib.error.URLError,OSError,TimeoutError) as exc:
        raise RuntimeError('Machine '+machine+' indisponible') from exc


def admin_status(cfg):
    result={}
    for m in MACHINES:
        if not admin_settings(cfg,m).get('enabled'):
            result[m]={'ready':False,'reason':'Administration distante non activee'}
            continue
        try:
            cap=admin_call(cfg,m,'/api/admin/capabilities')
            operations=set(cap.get('operations',[]) or [])
            protocol_ok=cap.get('protocol')==ADMIN_PROTOCOL_VERSION
            can_write=protocol_ok and cap.get('allow_write') is True
            if m in ('m1','m2') and cap.get('full_admin') is True:
                # M2 V8.5: the full API, not the legacy plan-only endpoints.
                live_edit=(protocol_ok and cap.get('live_edit') is True
                           and all(x in operations for x in ('plan_update','command_update')))
                plan_full=can_write and all(x in operations for x in ('plan_create','plan_update','plan_delete'))
                command_full=can_write and all(x in operations for x in ('command_create','command_update','command_delete'))
                plan_ready=plan_full or live_edit
                command_ready=command_full or live_edit
                reel_ready=(can_write or live_edit) and 'reel_update' in operations and cap.get('scanner_status_writes') is True
                fusion_ready=can_write and all(x in operations for x in ('command_merge','plan_merge','reel_merge'))
                ready=plan_ready or command_ready or fusion_ready
                result[m]={'ready':bool(ready),'plan':bool(plan_ready),'close_plan':False,
                           'command':bool(command_ready),'reel':bool(reel_ready),'quality':bool(can_write or live_edit),'archive':False,
                           'fusion':bool(fusion_ready),'full':bool(can_write and ready),
                           'live_edit':bool(live_edit),
                           'live_active_plan':(str(cap.get('live_active_plan')) if live_edit and cap.get('live_active_plan') else None),
                           'live_active_reel':(str(cap.get('live_active_reel')) if live_edit and cap.get('live_active_reel') else None),
                           'reason':('Edition controlee des AUTRES fiches pendant production '+m.upper() if live_edit
                            else 'Pret pour gestion complete '+m.upper() if ready
                            else str(cap.get('reason') or 'M2 momentanement indisponible')[:140])}
                continue
            plan_ready=(can_write and all(x in operations for x in ('update_plan','cancel_plan')))
            command_ready=can_write and 'update_command' in operations
            reel_ready=can_write and 'update_reel' in operations
            close_ready=can_write and 'close_plan' in operations
            archive_ready=can_write and all(x in operations for x in ('archive_command','restore_command'))
            valid=plan_ready or command_ready or reel_ready or archive_ready
            result[m]={'ready':bool(valid),'plan':bool(plan_ready),'close_plan':bool(close_ready),
                       'command':bool(command_ready),'reel':bool(reel_ready),'archive':bool(archive_ready),
                       'fusion':bool(valid),'full':bool(valid),
                       'reason':('Pret pour modifications controlees'
                       if valid else str(cap.get('reason') or 'Module distant incompatible ou en lecture seule')[:140])}
        except Exception as exc:
            result[m]={'ready':False,'reason':str(exc)[:180]}
    return {'machines':result, 'csrf':ADMIN_CSRF, 'protocol':ADMIN_PROTOCOL_VERSION}


def parse_admin_body(payload):
    if not isinstance(payload,dict):raise ValueError('Demande invalide')
    if set(payload) not in (
        {'machine','action','wo','reason','expected','changes'},
        {'machine','action','code','reason','expected','changes'},
        {'machine','action','reel','reason','expected','changes'},
    ):
        raise ValueError('Parametres de demande incomplets ou interdits')
    m=payload['machine'];action=payload['action']
    if m not in MACHINES or action not in ('update_plan','cancel_plan','close_plan','update_command','update_reel','archive_command','restore_command'):
        raise ValueError('Machine ou action invalide')
    if action in ('update_plan','cancel_plan','close_plan'):
        wo=payload['wo']
        if not isinstance(wo,str) or not re.fullmatch(r'[0-9]{5,}-[1-9][0-9]*',wo):
            raise ValueError('Identifiant du plan invalide')
    elif action in ('update_command','archive_command','restore_command'):
        code=payload['code']
        if not isinstance(code,str) or not re.fullmatch(r'[0-9A-Za-z][0-9A-Za-z/_.-]{0,99}',code.strip()):
            raise ValueError('Identifiant de commande invalide')
    else:
        reel=payload['reel']
        if not isinstance(reel,str) or not (1 <= len(reel.strip()) <= 100):
            raise ValueError('Identifiant de bobine invalide')
    reason=payload['reason']
    if not isinstance(reason,str) or not (5 <= len(reason.strip()) <= 500):
        raise ValueError('Motif obligatoire (5 a 500 caracteres)')
    expected=payload['expected'];changes=payload['changes']
    if not isinstance(expected,dict) or not isinstance(changes,dict):
        raise ValueError('Anciennes et nouvelles valeurs requises')
    if action=='update_plan':
        if set(expected)!={'length','target','status','detected','real'}:
            raise ValueError('Preconditions du plan manquantes')
        for key in ('length','target','detected','real'):
            value=expected[key]
            if isinstance(value,bool) or not isinstance(value,(int,float)):
                raise ValueError('Valeur initiale invalide : '+key)
        if not isinstance(expected['status'],str) or len(expected['status'])>50:
            raise ValueError('Statut initial invalide')
        if set(changes)!={'length','target'}:
            raise ValueError('Seules longueur et quantite cible sont modifiables')
        length=changes['length'];target=changes['target']
        import math
        if isinstance(length,bool) or not isinstance(length,(int,float)) or not math.isfinite(length) or not (0 < length <= 100000):
            raise ValueError('Longueur invalide')
        if isinstance(target,bool) or not isinstance(target,int) or not (1 <= target <= 5_000_000):
            raise ValueError('Objectif invalide')
    elif action in ('cancel_plan','close_plan'):
        if set(expected)!={'length','target','status','detected','real'}:
            raise ValueError('Preconditions du plan manquantes')
        if changes:
            raise ValueError('Cloture/annulation sans nouvelles valeurs')
    elif action=='update_command':
        if set(expected)!={'type_cable','couleur','total','taille','metrage','nb_plans'} or set(changes) not in ({'type_cable','couleur','total','taille','metrage'}, {'type_cable','couleur','total','taille','metrage','correction_historique'}):
            raise ValueError('Parametres de commande incomplets')
        if 'correction_historique' in changes:
            if changes['correction_historique'] is not True:
                raise ValueError('Correction historique non confirmee')
            if changes['total']!=expected['total'] or changes['taille']!=expected['taille'] or abs(float(changes['metrage'])-float(expected['metrage']))>1e-5:
                raise ValueError('Correction historique reservee au type et a la couleur')
        for key in ('type_cable','couleur'):
            if not isinstance(expected[key],str) or not isinstance(changes[key],str) or len(changes[key].strip())>80:
                raise ValueError('Type/couleur invalides')
        for key in ('total','taille'):
            if any(isinstance(obj[key],bool) or not isinstance(obj[key],int) or not (1 <= obj[key] <= 5000000) for obj in (expected,changes)):
                raise ValueError('Quantites de commande invalides')
        if isinstance(expected['nb_plans'],bool) or not isinstance(expected['nb_plans'],int) or not (1 <= expected['nb_plans'] <= 1000):
            raise ValueError('Nombre de plans invalide')
        import math
        for obj in (expected,changes):
            if isinstance(obj['metrage'],bool) or not isinstance(obj['metrage'],(int,float)) or not math.isfinite(obj['metrage']) or not (0 < obj['metrage'] <= 100000):
                raise ValueError('Metrage de commande invalide')
    elif action in ('archive_command','restore_command'):
        if set(expected)!={'status','nb_plans','completed','archived'}:
            raise ValueError('Preconditions d archivage incompletes')
        if changes:
            raise ValueError('Archivage/restauration sans nouvelles valeurs')
        for key in ('nb_plans','completed'):
            if isinstance(expected[key],bool) or not isinstance(expected[key],int) or expected[key]<0:
                raise ValueError('Preconditions d archivage invalides')
        if not isinstance(expected['status'],str) or not isinstance(expected['archived'],bool):
            raise ValueError('Etat d archivage invalide')
        if action=='archive_command' and (expected['archived'] or expected['nb_plans']<1 or expected['completed']!=expected['nb_plans'] or expected['status'] not in ('TERMINE','EN COURS')):
            raise ValueError('La commande doit etre active et terminee pour etre archivee')
        if action=='restore_command' and not expected['archived']:
            raise ValueError('La commande nest pas archivee')
    else:
        if set(changes)!={'status'}:
            raise ValueError('Seul le statut de bobine est modifiable')
        if set(expected)!={'status'}:
            raise ValueError('Ancien statut de bobine requis')
        if not isinstance(changes['status'],str) or not (1 <= len(changes['status'].strip()) <= 100):
            raise ValueError('Statut de bobine invalide')
        if not isinstance(expected['status'],str):
            raise ValueError('Ancien statut de bobine invalide')
    if action in ('cancel_plan','close_plan') and changes:
        raise ValueError('Annulation sans nouvelles valeurs')
    return payload


def parse_pro_body(payload):
    """ASUS V6 -> M1 V5. Le moteur M1 controle le contenu et l'etat de production."""
    required={'machine','action','key','reason','expected','changes'}
    allowed={'correct_quality','create_reel_profile','update_reel_profile',
             'delete_reel_profile','inspect_delete_plan','inspect_delete_command'}
    if not isinstance(payload,dict) or set(payload)!=required:
        raise ValueError('Format STARZ Admin Pro V5 invalide')
    if payload.get('machine')!='m1' or payload.get('action') not in allowed:
        raise ValueError('Action V5 autorisee uniquement pour M1')
    key=payload['key']; reason=payload['reason']
    if (not isinstance(key,str) or not (1<=len(key)<=120) or key!=key.strip()
            or any(ord(c)<32 for c in key) or '..' in key):
        raise ValueError('Identifiant de plan/commande/bobine invalide')
    if (not isinstance(reason,str) or not (5<=len(reason.strip())<=500)
            or any(ord(c)<32 for c in reason)):
        raise ValueError('Motif obligatoire (5 a 500 caracteres)')
    if not isinstance(payload['expected'],dict) or not isinstance(payload['changes'],dict):
        raise ValueError('Anciennes et nouvelles valeurs requises')
    if payload['action']=='correct_quality':
        if (set(payload['expected']) != {'quantite_reelle','defauts','compteur_detecte','etat'}
                or set(payload['changes']) != {'quantite_reelle','defauts','motif'}):
            raise ValueError('Preconditions de correction qualite incompletes')
    if payload['action'].startswith('inspect_') and (payload['expected'] or payload['changes']):
        raise ValueError('Inspection sans modification uniquement')
    return payload

class Handler(BaseHTTPRequestHandler):
    server_version = 'STARZ-Hub-ASUS/1.0'

    def log_message(self, *args):
        return

    def send_data(self, status, data, mimetype='application/json; charset=utf-8'):
        if isinstance(data, (dict, list)):
            payload = json.dumps(data, ensure_ascii=False, default=str).encode('utf-8')
        else:
            payload = data
        self.send_response(status)
        self.send_header('Content-Type', mimetype)
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'SAMEORIGIN')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; frame-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'")
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        try:
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass

    def do_GET(self):
        # Ce tableau de bord est reserve strictement au PC ASUS.
        if self.client_address[0] not in ('127.0.0.1', '::1'):
            return self.send_data(403, {'error':'Acces local uniquement'})
        # Lecture seule depuis le nom Tailscale Serve de cet ASUS ; jamais de joker *.ts.net.
        if self.headers.get('Host','') not in ('127.0.0.1:8770','localhost:8770',
                                             'desktop-u9t6peu.tailb3a463.ts.net',
                                             'desktop-u9t6peu.tailb3a463.ts.net:443'):
            return self.send_data(403,{'error':'Hote non autorise'})
        u = urllib.parse.urlsplit(self.path)
        p = u.path.rstrip('/') or '/'
        q = urllib.parse.parse_qs(u.query)
        try:
            cfg = self.server.cfg
            if p in ('/', '/index.html'):
                return self.send_data(200, (ROOT/'interface.html').read_bytes(), 'text/html; charset=utf-8')
            if p == '/gestion':
                return self.send_data(200, (ROOT/'gestion_complete.html').read_bytes(), 'text/html; charset=utf-8')
            if p == '/api/admin/full/catalog':
                machine=(q.get('machine') or ['m1'])[0]
                if machine not in MACHINES:
                    return self.send_data(400,{'error':'Machine invalide'})
                return self.send_data(200, admin_call(cfg,machine,'/api/admin/full/catalog', timeout=12))
            if p == '/favicon.ico':
                return self.send_data(204, b'')
            if p == '/api/overview':
                return self.send_data(200, overview(cfg))
            if p == '/api/rendements-asus':
                import starz_rendements_auto
                return self.send_data(200, starz_rendements_auto.read())
            if p == '/api/catalog':
                return self.send_data(200, catalog(cfg))
            if p == '/api/admin/status':
                return self.send_data(200, admin_status(cfg))
            if p in ('/api/plan','/api/events'):
                machine = (q.get('machine') or [''])[0]
                wo = (q.get('wo') or [''])[0]
                if machine not in MACHINES or not re.fullmatch(r'[0-9A-Za-z][0-9A-Za-z/_.-]{0,99}', wo):
                    return self.send_data(400, {'error':'Machine ou plan invalide'})
                ep = '/api/plan' if p.endswith('plan') else '/api/events'
                data = fetch_machine(cfg, machine, ep + '?wo=' + urllib.parse.quote(wo), max_age=0, timeout=12)
                return self.send_data(200, data)
            if p == '/health':
                return self.send_data(200, {'ok': True, 'local_only': True})
            return self.send_data(404, {'error':'Page inconnue'})
        except Exception as exc:
            return self.send_data(503, {'error': str(exc)[:180]})

    def do_POST(self):
        if self.client_address[0] not in ('127.0.0.1','::1'):
            return self.send_data(403,{'error':'Acces local uniquement'})
        if self.headers.get('Host','') not in ('127.0.0.1:8770','localhost:8770'):
            return self.send_data(403,{'error':'Hote non autorise'})
        origin=self.headers.get('Origin','')
        if origin not in ('http://127.0.0.1:8770','http://localhost:8770'):
            return self.send_data(403,{'error':'Origine non autorisee'})
        if not secrets.compare_digest(self.headers.get('X-STARZ-Admin-CSRF',''),ADMIN_CSRF):
            return self.send_data(403,{'error':'Jeton de session invalide'})
        path=urllib.parse.urlsplit(self.path).path
        if path not in ('/api/admin/plan','/api/admin/command','/api/admin/reel','/api/admin/pro','/api/admin/full'):
            return self.send_data(404,{'error':'Action inconnue'})
        if self.headers.get('Content-Type','').split(';')[0].strip().lower() != 'application/json':
            return self.send_data(415,{'error':'JSON requis'})
        try:
            size=int(self.headers.get('Content-Length','0'))
            if not 0 < size <= (16384 if path=='/api/admin/full' else 8192 if path=='/api/admin/pro' else 4096):
                raise ValueError('Requete trop volumineuse')
            raw_data=json.loads(self.rfile.read(size))
            cfg=self.server.cfg
            if path=='/api/admin/full':
                if not isinstance(raw_data,dict) or set(raw_data)!={'machine','action','key','expected','changes','confirmed'}:
                    raise ValueError('Format administration V7 invalide')
                if raw_data['machine'] not in MACHINES or raw_data['action'] not in (
                    'command_create','command_update','command_delete',
                    'plan_create','plan_update','plan_delete',
                    'reel_create','reel_update','reel_delete','reel_rename',
                    'quality_save','quality_delete',
                    'command_merge','plan_merge','reel_merge'):
                    raise ValueError('Action V7 non autorisee')
                if not isinstance(raw_data['expected'],dict) or not isinstance(raw_data['changes'],dict):
                    raise ValueError('Format des valeurs V7 invalide')
                if type(raw_data['confirmed']) is not bool:
                    raise ValueError('Confirmation V7 invalide')
                # V8.1 : contrat strict des trois fusions logiques (ASUS -> agent M1).
                if raw_data['action'] in ('command_merge','plan_merge','reel_merge'):
                    if raw_data['confirmed'] is not True:
                        raise ValueError('Confirmation explicite requise pour la fusion')
                    if (set(raw_data['expected']) != {'source_token','target_token'}
                            or any(not isinstance(raw_data['expected'][k],str)
                                   or not re.fullmatch(r'[0-9a-f]{64}',raw_data['expected'][k])
                                   for k in ('source_token','target_token'))):
                        raise ValueError('Previsualisation expiree : actualiser les references')
                    if set(raw_data['changes']) != {'target_key'}:
                        raise ValueError('Reference principale manquante')
                    src,dst=raw_data['key'],raw_data['changes']['target_key']
                    if (not isinstance(src,str) or not isinstance(dst,str)
                            or not src.strip() or not dst.strip() or src==dst
                            or len(src)>200 or len(dst)>200
                            or any(ord(c)<32 or ord(c)==127 for c in src+dst)):
                        raise ValueError('References source/cible de fusion invalides')
                    if raw_data['action']!='reel_merge' and (len(src)>120 or len(dst)>120):
                        raise ValueError('Reference de commande ou plan trop longue')
                # V7.2: no extra /capabilities round-trip before each write.
                # The signed M1 endpoint independently validates authorization,
                # machine idleness, active sessions, expected values, and writes.
                # The signed remote handler performs the final safety check. M2 cannot
                # change scanner status until Desktop M2 understands the lock.
                machine=raw_data['machine']
                result=admin_call(cfg,machine,'/api/admin/full',raw_data,timeout=25)
                if result.get('applied') is not True:
                    return self.send_data(409,{'error':'Modification non confirmee par la machine'})
                with LOCK:
                    for key in list(CACHE):
                        if key[0]==machine: CACHE.pop(key,None)
                return self.send_data(200,result)
            if path=='/api/admin/pro':
                data=parse_pro_body(raw_data)
                # Ne jamais renvoyer une action M1-V5 vers M2.
                ready=admin_status(cfg)['machines'].get('m1',{})
                if not ready.get('ready'):
                    return self.send_data(503,{'error':'Administration M1 indisponible : '+str(ready.get('reason','Non pret'))[:140]})
                result=admin_call(cfg,'m1','/api/admin/pro',data,timeout=15)
                if result.get('ok') is not True:
                    return self.send_data(409,{'error':'Operation Admin Pro non confirmee par M1'})
                if result.get('applied') is True:
                    with LOCK:
                        for key in list(CACHE):
                            if key[0]=='m1': CACHE.pop(key,None)
                return self.send_data(200,{'ok':True,'applied':result.get('applied') is True,
                                           'result':result})
            data=parse_admin_body(raw_data)
            m=data['machine']
            ready=admin_status(cfg)['machines'][m]
            if not ready['ready']:
                return self.send_data(503,{'error':'Modification bloquee : '+ready['reason']})
            action=data['action']
            entity_ready={
                'update_plan':ready.get('plan',ready['ready']),
                'cancel_plan':ready.get('plan',ready['ready']),
                'close_plan':ready.get('close_plan',False),
                'update_command':ready.get('command',False),
                'update_reel':ready.get('reel',False),
                'archive_command':ready.get('archive',False),
                'restore_command':ready.get('archive',False),
            }.get(action,False)
            if not entity_ready:
                return self.send_data(503,{'error':'Cette machine n autorise pas cette modification'})
            # L'agent de la machine devra assurer la transaction, verifier les
            # preconditions et conserver un historique, jamais supprimer les sessions.
            endpoint='/api/admin/command' if action in ('update_command','archive_command','restore_command') else ('/api/admin/reel' if action=='update_reel' else '/api/admin/plan')
            result=admin_call(cfg,m,endpoint,data,timeout=12)
            if result.get('applied') is not True:
                return self.send_data(409,{'error':'Modification non confirmee par la machine'})
            with LOCK:
                for key in list(CACHE):
                    if key[0]==m: CACHE.pop(key,None)
            return self.send_data(200,{'ok':True,'applied':True,'machine':m,
                    'identifier':data.get('wo') or data.get('code') or data.get('reel')})
        except RemoteAdminRejection as exc:
            return self.send_data(exc.status,{'error':str(exc)[:180]})
        except (ValueError,TypeError,KeyError,json.JSONDecodeError) as exc:
            return self.send_data(400,{'error':str(exc)[:180]})
        except Exception as exc:
            return self.send_data(503,{'error':str(exc)[:180]})
    def do_PUT(self):self.send_data(405,{'error':'Methode interdite'})
    do_DELETE=do_PATCH=do_PUT


def main():
    cfg = config()
    srv = ThreadingHTTPServer(('127.0.0.1', 8770), Handler)
    srv.daemon_threads = True
    srv.cfg = cfg
    try:
        import starz_rendements_auto
        def read_yield(cfg, machine, endpoint, **kw):
            result=fetch_machine(cfg,machine,endpoint,**kw)
            if endpoint.startswith('/api/plan?') and 'CACHE' in globals() and 'LOCK' in globals():
                with LOCK:
                    item=CACHE.get((machine,endpoint))
                    if isinstance(item,tuple) and len(item)==2 and item[1] is result:
                        CACHE.pop((machine,endpoint),None)
            return result
        starz_rendements_auto.start(cfg,read_yield)
    except Exception as exc:
        print('Rendements indisponibles',type(exc).__name__,flush=True)
    print('STARZ SUPERVISION CENTRALE - uniquement sur ASUS', flush=True)
    print('Ouvrir : http://127.0.0.1:8770/', flush=True)
    print('M1 :', cfg['machines']['m1']['url'], flush=True)
    print('M2 :', cfg['machines']['m2']['url'] if cfg['machines']['m2']['enabled'] else 'non configuree', flush=True)
    try:
        srv.serve_forever(poll_interval=.4)
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()

if __name__ == '__main__':
    main()
