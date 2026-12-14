"""
FG Shield – End-to-End-Tests gegen eine laufende WordPress-Instanz.

Umgebung:
  WP_URL   Basis-URL (Standard http://localhost:8088)
  WPCLI    Befehl, der tests/e2e/wpcli.php mit PHP-Code ausführt
           (Standard: "php tests/e2e/wpcli.php", in CI: "docker exec wp php /opt/wpcli.php")
  APACHE   "1" = zusätzlich echte .htaccess-Wirkung unter Apache prüfen
"""
import base64, hashlib, hmac, html, json, os, re, shlex, struct, subprocess, sys, time
import requests
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes

B = os.environ.get('WP_URL', 'http://localhost:8088').rstrip('/')
WPCLI = shlex.split(os.environ.get('WPCLI', 'php ' + os.path.join(os.path.dirname(os.path.abspath(__file__)), 'wpcli.php')))
APACHE = os.environ.get('APACHE') == '1'
_orig = requests.Session.request
def _req(self, method, url, **kw):
    h = kw.pop('headers', None) or {}
    h.setdefault('X-Forwarded-For', getattr(self, 'xff', '198.51.100.7'))
    return _orig(self, method, url, headers=h, **kw)
requests.Session.request = _req
def _mk(m):
    def f(url, **kw):
        with requests.Session() as ss: return getattr(ss, m)(url, **kw)
    return f
requests.get, requests.post = _mk('get'), _mk('post')
ADMIN, APW = 'freddy', 'Test-Passwort-2026!'
fails = 0
def check(c, label):
    global fails
    print(('  ok   ' if c else '  FAIL ') + label)
    if not c: fails += 1
def cli(code):
    r = subprocess.run(WPCLI + [code], capture_output=True, text=True)
    if r.returncode != 0 and r.stderr.strip():
        print('    [wpcli] ' + r.stderr.strip()[:300])
    return r.stdout
def fs_write(rel, content):
    cli('file_put_contents(ABSPATH . base64_decode("%s"), base64_decode("%s"));' % (base64.b64encode(rel.encode()).decode(), base64.b64encode(content.encode()).decode()))
def fs_read(rel):
    return base64.b64decode(cli('echo base64_encode((string) @file_get_contents(ABSPATH . base64_decode("%s")));' % base64.b64encode(rel.encode()).decode()) or '').decode()
def fs_exists(rel):
    return cli('echo (int) file_exists(ABSPATH . base64_decode("%s"));' % base64.b64encode(rel.encode()).decode()).strip() == '1'

# --- Ausgangszustand herstellen ---
cli('''
if ( ! username_exists( "freddy" ) ) { wp_create_user( "freddy", "Test-Passwort-2026!", "freddy@example.de" ); }
$f = get_user_by( "login", "freddy" ); $f->set_role( "administrator" ); wp_set_password( "Test-Passwort-2026!", $f->ID );
if ( ! username_exists( "micha" ) ) { wp_create_user( "micha", "Royals-Test-Pass-99!", "micha@example.de" ); }
$m = get_user_by( "login", "micha" ); $m->set_role( "editor" ); wp_set_password( "Royals-Test-Pass-99!", $m->ID );
foreach ( array( $f, $m ) as $u ) { FGShield\\Two_Factor::reset_user( $u->ID ); delete_user_meta( $u->ID, "fgs_tfa_grace_until" ); }
FGShield\\Settings::update( array( "ip_source" => "x_forwarded_for", "trusted_proxies" => "127.0.0.1\\n::1\\n172.16.0.0/12\\n10.0.0.0/8\\n192.168.0.0/16", "htaccess_hardening" => 0, "protect_uploads_php" => 0, "waf_mode" => "protect" ) );
FGShield\\Htaccess::apply_hardening();
global $wpdb; foreach ( array( "log", "counters", "blocks" ) as $t ) { $wpdb->query( "DELETE FROM {$wpdb->prefix}fgs_$t" ); }
delete_option( "fgs_htaccess_baseline" ); delete_option( "fgs_htaccess_status" ); delete_option( "fgs_htaccess_history" );
@unlink( WPMU_PLUGIN_DIR . "/wp-firewall-loader.php" );
''')
def reset_counters(): cli('global $wpdb; $wpdb->query("DELETE FROM {$wpdb->prefix}fgs_counters"); $wpdb->query("DELETE FROM {$wpdb->prefix}fgs_blocks");')

def totp(secret, t=None, offset=0):
    key = base64.b32decode(secret.replace(' ', '') + '=' * ((8 - len(secret.replace(' ', '')) % 8) % 8))
    step = int((t or time.time()) // 30) + offset
    h = hmac.new(key, struct.pack('>Q', step), hashlib.sha1).digest()
    o = h[-1] & 15
    return '%06d' % ((struct.unpack('>I', h[o:o+4])[0] & 0x7fffffff) % 1000000)

def session():
    s = requests.Session(); s.headers['User-Agent'] = 'Mozilla/5.0 (E2E-Test) Safari/605'
    s.get(B + '/wp-login.php'); return s
def login(s, u, p, redirect=B + '/wp-admin/'):
    return s.post(B + '/wp-login.php', data={'log': u, 'pwd': p, 'wp-submit': 'Anmelden', 'redirect_to': redirect, 'testcookie': '1'}, allow_redirects=False)
def logged_in(s):
    r = s.get(B + '/wp-admin/', allow_redirects=False); return r.status_code == 200
def ajax(s, action, **data):
    data['action'] = action
    r = s.post(B + '/wp-admin/admin-ajax.php', data=data)
    try: return r.status_code, r.json()
    except Exception: return r.status_code, {'raw': r.text[:300]}

reset_counters()
print('\n1) Login ohne 2FA + Admin-Oberfläche')
s = session(); r = login(s, ADMIN, APW)
check(r.status_code == 302 and '/wp-admin' in r.headers.get('Location', ''), 'Admin-Login (noch ohne 2FA) → Dashboard')
d = s.get(B + '/wp-admin/').text
check('Jetzt einrichten' in d, 'Hinweis: 2FA-Pflicht mit Schonfrist angezeigt')
for tab in ['dashboard', 'firewall', 'login', 'htaccess', 'hardening', 'blocks', 'log', 'tools']:
    r = s.get(B + '/wp-admin/admin.php?page=fg-shield&tab=' + tab)
    check(r.status_code == 200 and 'fgs-wrap' in r.text and 'Fatal error' not in r.text, f'Tab „{tab}“ lädt fehlerfrei')

print('\n2) TOTP einrichten (Profil)')
p = s.get(B + '/wp-admin/profile.php').text
nonce = re.search(r'id="fgs-profile" data-nonce="([a-f0-9]+)"', p).group(1)
check('fgs-security' in p and 'Passkey hinzufügen' in p, 'Profilbereich „Sicherheit“ vorhanden')
code, j = ajax(s, 'fgs_totp_begin', nonce=nonce, password='falsch')
check(code == 403, 'TOTP-Einrichtung mit falschem Passwort abgelehnt')
# Passwort mit ' " \ – so gehasht, wie WordPress es beim Setzen über das Profilformular tut (geslasht).
QPW = 'Zit"at\'s\\Pass-26'
cli('$p = wp_slash(base64_decode("%s")); $id = username_exists("zitat") ?: wp_create_user("zitat", "x", "zitat@example.de"); wp_set_password($p, $id); FGShield\\Two_Factor::reset_user($id);' % base64.b64encode(QPW.encode()).decode())
sq = session(); login(sq, 'zitat', QPW)
nq = re.search(r'id="fgs-profile" data-nonce="([a-f0-9]+)"', sq.get(B + '/wp-admin/profile.php').text)
check(bool(nq) and ajax(sq, 'fgs_totp_begin', nonce=nq.group(1), password=QPW)[0] == 200, 'Passwortbestätigung mit \' " \\ im Passwort akzeptiert')
code, j = ajax(s, 'fgs_totp_begin', nonce=nonce, password=APW)
secret = j['data']['secret'].replace(' ', ''); uri = j['data']['uri']
check(len(secret) == 32 and uri.startswith('otpauth://totp/'), 'Secret + otpauth-URI erhalten')
code, j = ajax(s, 'fgs_totp_confirm', nonce=nonce, code='000000')
check(code == 400, 'Falscher Bestätigungscode abgelehnt')
code, j = ajax(s, 'fgs_totp_confirm', nonce=nonce, code=totp(secret))
backup = j.get('data', {}).get('codes', [])
check(code == 200 and len(backup) == 10, f'TOTP aktiviert, 10 Backup-Codes erzeugt (z. B. {backup[0] if backup else "-"})')
reset_counters()

print('\n3) Login mit 2FA (TOTP)')
s2 = session(); r = login(s2, ADMIN, APW)
loc = r.headers.get('Location', '')
check(r.status_code == 302 and 'action=fgs_2fa' in loc, 'Nach Passwort → Weiterleitung zum 2FA-Schritt')
check(not logged_in(s2), 'KEINE gültige Sitzung vor dem zweiten Faktor')
leak = {}
for h in r.raw.headers.getlist('Set-Cookie'):
    k, v = h.split(';')[0].split('=', 1)
    if k.startswith('wordpress_') and not k.startswith('wordpress_test') and len(v) > 20:
        leak[k] = v
rx = requests.get(B + '/wp-admin/', cookies=leak, allow_redirects=False)
check(bool(leak) and rx.status_code != 200, 'Vor 2FA gesendetes Login-Cookie ist serverseitig wertlos (CVE-2024-10924-Klasse)')
pg = s2.get(loc).text
check('fgs_code' in pg and 'Bestätigen' in pg, '2FA-Formular angezeigt')
fnonce = re.search(r'name="_fgs_nonce" value="([a-f0-9]+)"', pg).group(1)
r = s2.post(B + '/wp-login.php?action=fgs_2fa', data={'_fgs_nonce': fnonce, 'fgs_do': 'verify', 'fgs_code': '123456'}, allow_redirects=False)
check(r.status_code == 200 and 'ungültig' in r.text, 'Falscher Code → Fehlermeldung, kein Login')
used_code = totp(secret, offset=1)
r = s2.post(B + '/wp-login.php?action=fgs_2fa', data={'_fgs_nonce': fnonce, 'fgs_do': 'verify', 'fgs_code': used_code}, allow_redirects=False)
check(r.status_code == 302 and '/wp-admin' in r.headers.get('Location', ''), 'Richtiger TOTP-Code → Weiterleitung ins Backend')
check(logged_in(s2), 'Sitzung nach 2FA gültig')
pass

print('\n4) Backup-Code & Replay')
reset_counters()
s3 = session(); r = login(s3, ADMIN, APW); pg = s3.get(r.headers['Location']).text
fnonce = re.search(r'name="_fgs_nonce" value="([a-f0-9]+)"', pg).group(1)
r = s3.post(B + '/wp-login.php?action=fgs_2fa', data={'_fgs_nonce': fnonce, 'fgs_do': 'verify', 'fgs_code': backup[0].lower()}, allow_redirects=False)
check(r.status_code == 302 and logged_in(s3), 'Backup-Code (Kleinschreibung) akzeptiert')
s4 = session(); r = login(s4, ADMIN, APW); pg = s4.get(r.headers['Location']).text
fnonce = re.search(r'name="_fgs_nonce" value="([a-f0-9]+)"', pg).group(1)
r = s4.post(B + '/wp-login.php?action=fgs_2fa', data={'_fgs_nonce': fnonce, 'fgs_do': 'verify', 'fgs_code': backup[0]}, allow_redirects=False)
check(r.status_code == 200 and not logged_in(s4), 'Derselbe Backup-Code ein zweites Mal abgelehnt')
r = s4.post(B + '/wp-login.php?action=fgs_2fa', data={'_fgs_nonce': fnonce, 'fgs_do': 'verify', 'fgs_code': used_code}, allow_redirects=False)
check(r.status_code == 200 and not logged_in(s4), 'Exakt derselbe, bereits verwendete TOTP-Code (Replay) abgelehnt')
s5 = requests.Session(); s5.headers['User-Agent'] = 'Other UA'
s5.cookies.update(s4.cookies)
r = s5.get(B + '/wp-login.php?action=fgs_2fa', allow_redirects=False)
check(r.status_code == 302 and 'fgs_expired' in r.headers.get('Location', ''), 'Gestohlenes 2FA-Cookie mit anderem Browser nutzlos')
reset_counters()

print('\n5) Passkeys (simulierter Authenticator, ES256)')
def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b'=').decode()
def ub64u(s): return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))
def cb_head(m, n):
    if n < 24: return bytes([m << 5 | n])
    if n < 256: return bytes([m << 5 | 24, n])
    return bytes([m << 5 | 25]) + struct.pack('>H', n)
def cb(v):
    if isinstance(v, bytes): return cb_head(2, len(v)) + v
    if isinstance(v, bool): return b'\xf5' if v else b'\xf4'
    if isinstance(v, int): return cb_head(0, v) if v >= 0 else cb_head(1, -1 - v)
    if isinstance(v, str): e = v.encode(); return cb_head(3, len(e)) + e
    if isinstance(v, dict): return cb_head(5, len(v)) + b''.join(cb(k) + cb(x) for k, x in v.items())
key = ec.generate_private_key(ec.SECP256R1()); nums = key.public_key().public_numbers()
cred_id = os.urandom(32); counter = [0]; handle = [None]
ORIGIN = B
def make_create(opts):
    handle[0] = opts['user']['id']
    cd = json.dumps({'type': 'webauthn.create', 'challenge': opts['challenge'], 'origin': ORIGIN}).encode()
    cose = {1: 2, 3: -7, -1: 1, -2: nums.x.to_bytes(32, 'big'), -3: nums.y.to_bytes(32, 'big')}
    ad = hashlib.sha256(opts['rp']['id'].encode()).digest() + bytes([0x45 | 0x08]) + struct.pack('>I', 0) + b'\0' * 16 + struct.pack('>H', 32) + cred_id + cb(cose)
    att = cb({'fmt': 'none', 'attStmt': {}, 'authData': ad})
    return json.dumps({'id': b64u(cred_id), 'rawId': b64u(cred_id), 'type': 'public-key', 'response': {'clientDataJSON': b64u(cd), 'attestationObject': b64u(att), 'transports': ['internal', 'hybrid']}})
def make_get(opts, origin=None):
    counter[0] += 1
    cd = json.dumps({'type': 'webauthn.get', 'challenge': opts['challenge'], 'origin': origin or ORIGIN}).encode()
    ad = hashlib.sha256(opts['rpId'].encode()).digest() + bytes([0x05]) + struct.pack('>I', counter[0])
    sig = key.sign(ad + hashlib.sha256(cd).digest(), ec.ECDSA(hashes.SHA256()))
    return json.dumps({'id': b64u(cred_id), 'rawId': b64u(cred_id), 'type': 'public-key', 'response': {'clientDataJSON': b64u(cd), 'authenticatorData': b64u(ad), 'signature': b64u(sig), 'userHandle': handle[0]}})

code, j = ajax(s, 'fgs_pk_reg_options', nonce=nonce, password='falsch')
check(code == 403, 'Passkey-Registrierung ohne korrektes Passwort abgelehnt')
code, j = ajax(s, 'fgs_pk_reg_options', nonce=nonce, password=APW)
opts = j['data']
check(opts['rp']['id'] == 'localhost' and opts['authenticatorSelection']['residentKey'] == 'required', 'Registrierungsoptionen korrekt (RP-ID, discoverable)')
code, j = ajax(s, 'fgs_pk_reg_verify', nonce=nonce, credential=make_create(opts), name='iPhone Freddy')
check(code == 200 and 'iPhone Freddy' in j['data']['html'], 'Passkey registriert und gelistet')

reset_counters()
s6 = session()
lp = s6.get(B + '/wp-login.php').text
check('data-fgs-passkey-login' in lp and 'passkeys.js' in lp, 'Button „Mit Passkey anmelden“ auf wp-login.php')
code, j = ajax(s6, 'fgs_pk_login_options')
pid, popts = j['data']['id'], j['data']['options']
check(popts['allowCredentials'] == [], 'Passwortlos: discoverable (keine allowCredentials)')
code, j = ajax(s6, 'fgs_pk_login_verify', id=pid, credential=make_get(popts), redirect_to=B + '/wp-admin/')
check(code == 200 and j['data']['redirect'].startswith(B + '/wp-admin'), 'Passwortlose Anmeldung erfolgreich')
check(logged_in(s6), 'Sitzung nach Passkey-Login gültig')
s7 = session(); code, j = ajax(s7, 'fgs_pk_login_options')
code, j = ajax(s7, 'fgs_pk_login_verify', id=j['data']['id'], credential=make_get(j['data']['options'], origin='https://royals-login.evil.example'))
check(code == 403 and not logged_in(s7), 'Phishing-Origin abgelehnt')
code, j2 = ajax(s7, 'fgs_pk_login_verify', id=pid, credential=make_get(popts))
check(code == 403, 'Verbrauchte Challenge (Replay) abgelehnt')

reset_counters()
s8 = session(); r = login(s8, ADMIN, APW); pg = s8.get(r.headers['Location']).text
m = re.search(r'data-fgs-passkey-2fa="([^"]+)"', pg)
check(m is not None, '2FA-Seite bietet Passkey an')
o2 = json.loads(html.unescape(m.group(1)))
check(len(o2['allowCredentials']) == 1, '2FA-Passkey: allowCredentials auf Benutzer beschränkt')
fnonce = re.search(r'name="_fgs_nonce" value="([a-f0-9]+)"', pg).group(1)
r = s8.post(B + '/wp-login.php?action=fgs_2fa', data={'_fgs_nonce': fnonce, 'fgs_do': 'passkey', 'fgs_passkey_response': make_get(o2)}, allow_redirects=False)
check(r.status_code == 302 and logged_in(s8), 'Passkey als zweiter Faktor erfolgreich')

print('\n6) Brute-Force-Schutz & Enumeration')
reset_counters()
sb = session()
for i in range(5): r = login(sb, 'micha', 'falsch%d' % i)
check('Benutzername/E-Mail oder Passwort ist falsch' in r.text, 'Einheitliche Fehlermeldung (keine Konto-Enumeration)')
r = login(sb, 'micha', 'Royals-Test-Pass-99!')
check('Zu viele fehlgeschlagene' in r.text and not logged_in(sb), 'Nach 5 Fehlversuchen gesperrt – auch mit richtigem Passwort')
reset_counters()
r = login(session(), 'admin', 'x')
check('Zu viele' in login(session(), 'micha', 'Royals-Test-Pass-99!').text, 'Benutzername „admin“ → Sofortsperre')
reset_counters()
r = requests.get(B + '/?author=1', allow_redirects=False)
check(r.status_code == 301, '?author=1 blockiert')
r = requests.get(B + '/?rest_route=/wp/v2/users')
check(r.status_code == 401, 'REST /wp/v2/users anonym gesperrt')
r = requests.post(B + '/xmlrpc.php', data='<methodCall><methodName>system.listMethods</methodName></methodCall>')
check(r.status_code == 403, 'XML-RPC gesperrt')
r = requests.get(B + '/')
check(r.headers.get('X-Frame-Options') == 'SAMEORIGIN' and r.headers.get('X-Content-Type-Options') == 'nosniff', 'Sicherheits-Header gesetzt')

print('\n7) Firewall')
reset_counters()
anon = requests.Session(); anon.headers['User-Agent'] = 'Mozilla/5.0'
check(anon.get(B + '/?s=Royals+Trikot').status_code == 200, 'Normale Suche erlaubt')
check(anon.get(B + '/?s=Hoodie+(select+size+from+the+list)').status_code == 200, 'Suche mit „(select … from …)“ erlaubt (Issue #5)')
check(anon.get(B + '/?s=javascript:+kurs+Trikot').status_code == 200, 'Suche „javascript: kurs“ erlaubt (Issue #5)')
r = anon.get(B + '/?s=<script>alert(1)</script>')
check(r.status_code == 403 and 'Firewall' in r.text, 'XSS blockiert (403 + Sperrseite)')
check(anon.get(B + "/?p=1'+UNION+SELECT+user_pass+FROM+wp_users--").status_code == 403, 'SQL-Injection blockiert')
check(anon.get(B + '/?file=../../../../etc/passwd').status_code == 403, 'Path Traversal blockiert')
check(anon.post(B + '/wp-comments-post.php', data={'comment': "Tolles Spiel! Wann ist das nächste Heimspiel? Ich bin 100% dabei & bringe 3 Freunde mit.", 'author': "O'Brien"}).status_code != 403, 'Normaler Kommentar nicht blockiert')
log = cli('foreach (FGShield\\Log::query(["event"=>"waf_block","per_page"=>5])["rows"] as $r) echo $r["message"], "\\n";')
check('XSS-001' in log and 'SQLI-001' in log, 'Treffer mit Regel-ID protokolliert')
reset_counters()
# Mitarbeiter (v1.4.0): nur XSS auf Redaktionspfaden gelockert; SQLi/LFI/RCE gelten auch für Admins; nie IP-Sperre
check(s8.get(B + '/wp-admin/post-new.php?x=<script>test</script>').status_code == 200, 'Angemeldeter Admin: XSS auf Redaktionspfad (post-new.php) nicht blockiert')
check(s8.get(B + '/wp-admin/?x=<script>test</script>').status_code == 403, 'Angemeldeter Admin: XSS außerhalb der Redaktionspfade weiter blockiert')
check(s8.get(B + "/wp-admin/post-new.php?p=1'+UNION+SELECT+user_pass+FROM+wp_users--").status_code == 403, 'Angemeldeter Admin: SQL-Injection blockiert (auch auf Redaktionspfad)')
for i in range(8): s8.get(B + "/wp-admin/?p=1'+UNION+SELECT+user_pass+FROM+wp_users--")
check(cli('echo count(FGShield\\Blocklist::active());').strip() == '0' and anon.get(B + '/').status_code == 200, 'Angemeldeter Admin wird trotz wiederholter Treffer nie per IP gesperrt')
reset_counters()
scan = requests.get(B + '/', headers={'User-Agent': 'sqlmap/1.8'})
check(scan.status_code == 403, 'sqlmap-User-Agent blockiert')
check(anon.get(B + '/').status_code == 403, 'Scanner-IP danach komplett gesperrt (Auto-Block)')
check('waf' in cli('foreach (FGShield\\Blocklist::active() as $b) echo $b["reason"];'), 'Sperre in Sperrliste eingetragen')
reset_counters()
check(anon.get(B + '/').status_code == 200, 'Nach Entsperren wieder erreichbar')
for i in range(45): anon.get(B + '/?p=%d' % (90000 + i))
check(anon.get(B + '/').status_code == 403, '404-Flut (Pfad-Scanner) → IP gesperrt')
reset_counters()

ip_logged = cli('echo FGShield\\Log::query(["per_page"=>1])["rows"][0]["ip"];')
check(ip_logged.strip() == '198.51.100.7', 'Proxy-Konfiguration: echte Client-IP aus X-Forwarded-For (' + ip_logged.strip() + ')')
spoof = requests.Session(); spoof.xff = '1.2.3.4, 198.51.100.99'
check(cli('echo (int) FGShield\\Blocklist::add("127.0.0.1","manual",60);').strip() == '0', 'Loopback-IP kann nicht gesperrt werden (Schutz vor Selbstaussperrung)')
reset_counters()

print('\n8) .htaccess-Kontrolle')
HT = '.htaccess'
orig = "# BEGIN WordPress\n<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteBase /\nRewriteRule ^index\\.php$ - [L]\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteCond %{REQUEST_FILENAME} !-d\nRewriteRule . /index.php [L]\n</IfModule>\n# END WordPress\n"
fs_write(HT, orig)
cli('delete_option("fgs_htaccess_baseline"); delete_option("fgs_htaccess_status"); FGShield\\Htaccess::check(false);')
st = json.loads(cli('echo json_encode(FGShield\\Htaccess::check(false));'))
check(st['files']['root']['state'] == 'ok', 'Referenz angelegt, Status „unverändert“')
fs_write(HT, orig.replace('RewriteBase /', 'RewriteBase /shop/'))
st = json.loads(cli('echo json_encode(FGShield\\Htaccess::check(false));'))
check(st['files']['root']['state'] == 'ok', 'Änderung nur im WordPress-Block (Permalinks) automatisch freigegeben')
evil = orig + "<IfModule mod_fgs_nur_test.c>\nphp_value auto_prepend_file /tmp/evil.php\n</IfModule>\nRewriteCond %{HTTP_REFERER} google [NC]\nRewriteRule .* https://spam-casino.example/ [R=302,L]\n"
fs_write(HT, evil)
st = json.loads(cli('echo json_encode(FGShield\\Htaccess::check(false));'))
f = st['files']['root']
check(f['state'] == 'changed', 'Manipulation erkannt (Status „verändert“)')
descs = ' | '.join(x['desc'] for x in f['findings'])
check('auto_prepend' in descs and 'Referrer' in descs and 'fremde Domain' in descs, 'Schadmuster erkannt: ' + str(len(f['findings'])) + ' Funde')
pg = s8.get(B + '/wp-admin/admin.php?page=fg-shield&tab=htaccess').text
check('Änderung freigeben' in pg and 'diff' in pg and 'auto_prepend_file' in pg, 'Diff + Freigeben/Wiederherstellen im Admin sichtbar')
check('wurde verändert' in s8.get(B + '/wp-admin/').text, 'Warnhinweis auf allen Admin-Seiten')
hn = re.search(r'name="action" value="fgs_htaccess"><input type="hidden" name="do" value="restore"', pg) and re.findall(r'name="_wpnonce" value="([a-f0-9]+)"', pg.split('value="restore"')[0])[-1]
r = s8.post(B + '/wp-admin/admin-post.php', data={'action': 'fgs_htaccess', 'do': 'restore', 'file': 'root', '_wpnonce': hn, '_wp_http_referer': '/wp-admin/'}, allow_redirects=False)
check(fs_read(HT) == orig.replace('RewriteBase /', 'RewriteBase /shop/'), 'Wiederherstellung (mit Loopback-Test) erfolgreich')
hist = cli('echo count((array) get_option("fgs_htaccess_history")["root"]);')
check(int(hist or 0) >= 1, 'Manipulierter Stand im Verlauf gesichert')

print('\n9) Härtung & Werkzeuge')
pg = s8.get(B + '/wp-admin/admin.php?page=fg-shield&tab=hardening').text
sn = re.search(r'name="_wpnonce" value="([a-f0-9]+)"', pg).group(1)
form = {'action': 'fgs_save', 'tab': 'hardening', '_wpnonce': sn, '_wp_http_referer': '/wp-admin/'}
for k in ['headers_enabled', 'hide_wp_version', 'disable_file_editor', 'htaccess_monitor', 'htaccess_email', 'htaccess_hardening', 'protect_uploads_php']:
    form['fgs[%s]' % k] = '1'
r = s8.post(B + '/wp-admin/admin-post.php', data=form, allow_redirects=True)
ht = fs_read(HT)
check('# BEGIN FG Shield' in ht and 'wp-config' in ht and 'Options -Indexes' in ht, 'Härtungsblock in Haupt-.htaccess geschrieben')
check('php_flag engine off' in fs_read('wp-content/uploads/.htaccess'), 'PHP-Sperre in uploads/.htaccess')
st = json.loads(cli('echo json_encode(FGShield\\Htaccess::check(false));'))
check(st['files']['root']['state'] == 'ok' and st['files']['uploads']['state'] == 'ok', 'Eigene Änderungen automatisch als Referenz übernommen')
pg = s8.get(B + '/wp-admin/admin.php?page=fg-shield&tab=tools').text
mn = re.search(r'value="fgs_mu"><input type="hidden" name="do" value="install"', pg)
mnon = re.findall(r'name="_wpnonce" value="([a-f0-9]+)"', pg.split('value="fgs_mu"')[0])[-1]
s8.post(B + '/wp-admin/admin-post.php', data={'action': 'fgs_mu', 'do': 'install', '_wpnonce': mnon, '_wp_http_referer': '/wp-admin/'})
check('wp-firewall/wp-firewall.php' in fs_read('wp-content/mu-plugins/wp-firewall-loader.php'), 'Frühstart-Loader installiert')
check(requests.get(B + '/').status_code == 200 and requests.get(B + '/?q=<script>').status_code == 403, 'Website + Firewall laufen mit MU-Loader')
r = s8.get(B + '/wp-admin/plugin-editor.php')
check(r.status_code == 403 or 'nicht erlaubt' in r.text or 'not allowed' in r.text.lower() or 'Sorry' in r.text, 'Plugin-Editor gesperrt')

if APACHE:
    print('\n9b) Wirkung der .htaccess-Härtung unter Apache')
    fs_write('wp-content/uploads/fgs-test.php', '<?php echo "AUSGEFUEHRT";')
    for path, label in [('/wp-config.php', 'wp-config.php'), ('/readme.html', 'readme.html'), ('/.env', '.env'), ('/.git/config', '.git/config'), ('/debug.log', 'debug.log'), ('/wp-content/uploads/fgs-test.php', 'PHP im Upload-Ordner')]:
        r = requests.get(B + path)
        check(r.status_code == 403 and 'AUSGEFUEHRT' not in r.text, f'Apache sperrt {label} (HTTP {r.status_code})')
    check(requests.get(B + '/').status_code == 200, 'Website mit Härtung weiterhin erreichbar')
    check(requests.get(B + '/.well-known/acme-challenge/test').status_code != 403, '.well-known (Let\'s Encrypt) bleibt erreichbar')

print('\n10) Rollenpflicht nach Schonfrist')
cli('$u = get_user_by("login","micha"); update_user_meta($u->ID, "fgs_tfa_grace_until", time()-10);')
sm = session(); login(sm, 'micha', 'Royals-Test-Pass-99!')
r = sm.get(B + '/wp-admin/edit.php', allow_redirects=False)
check(r.status_code == 302 and 'profile.php?fgs_setup=1' in r.headers.get('Location', ''), 'Editor ohne 2FA nach Schonfrist → nur Profilseite')

print('\n11) WooCommerce-Login (nachgebildeter wp_signon-Ablauf)')
fs_write('wp-content/mu-plugins/fgs-wc-sim.php', """<?php
add_action( 'wp_loaded', function () {
	if ( empty( $_POST['wc_sim_login'] ) ) { return; }
	$user = wp_signon( array( 'user_login' => wp_unslash( $_POST['username'] ), 'user_password' => wp_unslash( $_POST['password'] ), 'remember' => ! empty( $_POST['rememberme'] ) ), is_ssl() );
	if ( is_wp_error( $user ) ) { echo 'WCERR:' . wp_strip_all_tags( $user->get_error_message() ); exit; }
	wp_redirect( wp_unslash( $_POST['redirect'] ) ); exit;
}, 20 );
""")
reset_counters()
SEC = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'
cli('$u = get_user_by("login","freddy"); update_user_meta($u->ID, FGShield\\Two_Factor::META_TOTP, FGShield\\Crypto::encrypt("%s")); update_user_meta($u->ID, FGShield\\Two_Factor::META_TOTP_LAST, 0);' % SEC)
MYACC = B + '/?page_id=99&mein-konto=1'
def wc_login(sx, u, p):
    return sx.post(B + '/?page_id=99', data={'wc_sim_login': 1, 'username': u, 'password': p, 'redirect': MYACC, 'rememberme': 'forever'}, allow_redirects=False)
sw = requests.Session(); sw.headers['User-Agent'] = 'Mozilla/5.0 Shop'; sw.xff = '198.51.100.20'
r = wc_login(sw, 'micha', 'falsch')
check('Benutzername/E-Mail oder Passwort ist falsch' in r.text, 'Generische Fehlermeldung auch im Shop-Formular')
r = wc_login(sw, 'micha', 'Royals-Test-Pass-99!')
check(r.status_code in (302, 303) and r.headers.get('Location') == MYACC, 'Konto ohne 2FA: normale Shop-Weiterleitung')
sw = requests.Session(); sw.headers['User-Agent'] = 'Mozilla/5.0 Shop'; sw.xff = '198.51.100.21'
r = wc_login(sw, 'freddy', APW)
check('action=fgs_2fa' in r.headers.get('Location', ''), 'Konto mit 2FA: Shop-Login führt zum 2FA-Schritt')
check(not logged_in(sw), 'Keine Sitzung vor dem zweiten Faktor')
pg = sw.get(r.headers['Location']).text
fn = re.search(r'name="_fgs_nonce" value="([a-f0-9]+)"', pg).group(1)
r = sw.post(B + '/wp-login.php?action=fgs_2fa', data={'_fgs_nonce': fn, 'fgs_do': 'verify', 'fgs_code': totp(SEC, offset=1)}, allow_redirects=False)
check(r.status_code == 302 and r.headers.get('Location') == MYACC, 'Nach 2FA zurück zu „Mein Konto“')
sc = [c for c in sw.cookies if c.name.startswith('wordpress_logged_in')]
check(bool(sc) and sc[0].expires and sc[0].expires > time.time() + 7 * 86400, '„Angemeldet bleiben“ aus dem Shop-Formular übernommen')
cli('@unlink( WPMU_PLUGIN_DIR . "/fgs-wc-sim.php" );')

print('\n12) Regressionstests aus dem Vergleich mit fremden Plugins')
import threading
fs_write('wp-content/mu-plugins/fgs-mail-capture.php', """<?php
add_filter( 'pre_wp_mail', function ( $r, $atts ) { $l = (array) get_option( 'fgs_test_mails', array() ); $l[] = $atts; update_option( 'fgs_test_mails', array_slice( $l, -20 ), false ); return true; }, 10, 2 );
""")
def last_mail():
    return json.loads(cli('$m = (array) get_option("fgs_test_mails", array()); echo json_encode(end($m) ?: null);') or 'null')
reset_counters()
cli('delete_option("fgs_test_mails"); $u = get_user_by("login","freddy"); update_user_meta($u->ID, FGShield\\Two_Factor::META_TOTP, FGShield\\Crypto::encrypt("%s")); update_user_meta($u->ID, FGShield\\Two_Factor::META_TOTP_LAST, 0);' % SEC)

def pending_login(ip):
    sx = requests.Session(); sx.headers['User-Agent'] = 'Mozilla/5.0 Regress'; sx.xff = ip
    sx.get(B + '/wp-login.php')
    rr = login(sx, ADMIN, APW)
    pg = sx.get(rr.headers['Location']).text
    return sx, re.search(r'name="_fgs_nonce" value="([a-f0-9]+)"', pg).group(1), pg

# Konto-Limit über mehrere IPs (miniOrange / TML-2FA-Klasse)
for n, ip in enumerate(['203.0.113.11', '203.0.113.12']):
    sx, fn, _ = pending_login(ip)
    for k in range(5):
        sx.post(B + '/wp-login.php?action=fgs_2fa', data={'_fgs_nonce': fn, 'fgs_do': 'verify', 'fgs_code': '%06d' % (111111 * (k + 1 + n * 5) % 1000000)}, allow_redirects=False)
sx, fn, pg = pending_login('203.0.113.13')
r = sx.post(B + '/wp-login.php?action=fgs_2fa', data={'_fgs_nonce': fn, 'fgs_do': 'verify', 'fgs_code': totp(SEC, offset=1)}, allow_redirects=False)
check(r.status_code == 200 and 'vorübergehend gesperrt' in r.text and not logged_in(sx), '10 Fehlcodes über 2 IPs → Code-Eingabe kontoweit gesperrt, auch mit richtigem Code')
m = last_mail()
check(bool(m) and 'freddy@example.de' in json.dumps(m) and 'missbraucht' in json.dumps(m, ensure_ascii=False), 'Kontoinhaber per E-Mail gewarnt')
mp = re.search(r'data-fgs-passkey-2fa="([^"]+)"', r.text)  # aktuelle Seite (neue Challenge)
if mp:
    o3 = json.loads(html.unescape(mp.group(1)))
    r = sx.post(B + '/wp-login.php?action=fgs_2fa', data={'_fgs_nonce': fn, 'fgs_do': 'passkey', 'fgs_passkey_response': make_get(o3)}, allow_redirects=False)
    check(r.status_code == 302 and logged_in(sx), 'Passkey funktioniert trotz Code-Sperre (kein Aussperren des Inhabers)')
cli('global $wpdb; $wpdb->query("DELETE FROM {$wpdb->prefix}fgs_counters"); $wpdb->query("DELETE FROM {$wpdb->prefix}fgs_blocks"); $u = get_user_by("login","freddy"); update_user_meta($u->ID, FGShield\\Two_Factor::META_TOTP_LAST, 0);')

# Race Condition: derselbe TOTP-Code parallel aus zwei Sitzungen
time.sleep(max(0, 31 - (time.time() % 30)))  # frischer Zeitschritt
pa = [pending_login('203.0.113.%d' % (20 + i)) for i in range(2)]
code = totp(SEC)
results = []
def fire(sx, fn):
    rr = sx.post(B + '/wp-login.php?action=fgs_2fa', data={'_fgs_nonce': fn, 'fgs_do': 'verify', 'fgs_code': code}, allow_redirects=False)
    results.append(rr.status_code == 302)
th = [threading.Thread(target=fire, args=(sx, fn)) for sx, fn, _ in pa]
[t.start() for t in th]; [t.join() for t in th]
check(sum(results) == 1, 'Gleichzeitige Doppel-Einlösung desselben TOTP-Codes: genau eine Anmeldung (%d)' % sum(results))
reset_counters()

# E-Mail-2FA nur mit bestätigtem Code
cli('delete_option("fgs_test_mails"); $u = get_user_by("login","freddy"); delete_user_meta($u->ID, FGShield\\Two_Factor::META_EMAIL);')
p8 = s8.get(B + '/wp-admin/profile.php').text
n8 = re.search(r'id="fgs-profile" data-nonce="([a-f0-9]+)"', p8).group(1)
code_, j = ajax(s8, 'fgs_email_toggle', nonce=n8, password=APW, enable='1')
check(code_ == 200 and j['data'].get('need_code') and cli('echo (int) get_user_meta(get_user_by("login","freddy")->ID, "fgs_email_otp", true);').strip() == '0', 'E-Mail-2FA wird nicht ohne Bestätigung aktiviert')
mc = re.search(r'(\d{6})', json.dumps(last_mail() or {}))
code_, j = ajax(s8, 'fgs_email_toggle', nonce=n8, password=APW, enable='1', code='000000' if not mc or mc.group(1) != '000000' else '111111')
check(code_ == 400, 'Falscher Bestätigungscode abgelehnt')
code_, j = ajax(s8, 'fgs_email_toggle', nonce=n8, password=APW, enable='1', code=mc.group(1) if mc else '')
check(code_ == 200 and cli('echo (int) get_user_meta(get_user_by("login","freddy")->ID, "fgs_email_otp", true);').strip() == '1', 'Mit zugeschicktem Code aktiviert')

# Vertrauenswürdiges Gerät nach Passwortänderung widerrufen
cli('FGShield\\Settings::update(array("tfa_remember_days" => 30)); $u = get_user_by("login","freddy"); update_user_meta($u->ID, FGShield\\Two_Factor::META_TOTP_LAST, 0);')
reset_counters()
time.sleep(max(0, 31 - (time.time() % 30)))
st_, fn_, _ = pending_login('203.0.113.30')
r = st_.post(B + '/wp-login.php?action=fgs_2fa', data={'_fgs_nonce': fn_, 'fgs_do': 'verify', 'fgs_code': totp(SEC), 'fgs_trust': '1'}, allow_redirects=False)
trust = {c.name: c.value for c in st_.cookies if c.name.startswith('fgs_trust_')}
def login_with_trust():
    sx = requests.Session(); sx.headers['User-Agent'] = 'Mozilla/5.0 Regress'; sx.xff = '203.0.113.31'
    sx.cookies.update(trust); sx.get(B + '/wp-login.php')
    return login(sx, ADMIN, APW).headers.get('Location', '')
check(bool(trust) and 'fgs_2fa' not in login_with_trust(), '„Diesem Gerät vertrauen“ überspringt 2FA')
cli('$u = get_user_by("login","freddy"); wp_update_user(array("ID" => $u->ID, "user_pass" => "Test-Passwort-2026!"));')
check('fgs_2fa' in login_with_trust(), 'Passwortänderung über Profil/wp_update_user widerruft vertrautes Gerät')
reset_counters()
cli('$u = get_user_by("login","freddy"); update_user_meta($u->ID, FGShield\\Two_Factor::META_TOTP_LAST, 0);')
time.sleep(max(0, 31 - (time.time() % 30)))
st_, fn_, _ = pending_login('203.0.113.32')
st_.post(B + '/wp-login.php?action=fgs_2fa', data={'_fgs_nonce': fn_, 'fgs_do': 'verify', 'fgs_code': totp(SEC), 'fgs_trust': '1'}, allow_redirects=False)
trust = {c.name: c.value for c in st_.cookies if c.name.startswith('fgs_trust_')}
check(bool(trust) and 'fgs_2fa' not in login_with_trust(), 'Gerät erneut vertraut')
cli('$u = get_user_by("login","freddy"); wp_set_password("Test-Passwort-2026!", $u->ID);')
check('fgs_2fa' in login_with_trust(), 'Passwortänderung über wp_set_password widerruft vertrautes Gerät')
cli('FGShield\\Settings::update(array("tfa_remember_days" => 0));')
reset_counters()

# Firewall: Datei-Upload, Ausnahme-Pfad per %2e%2e, übergroßer Body
an = requests.Session(); an.xff = '203.0.113.40'
r = an.post(B + '/wp-comments-post.php', files={'datei': ('rechnung.pdf.php', b'<?php echo 1;', 'application/pdf')}, data={'comment': 'Hallo'})
check(r.status_code == 403, 'Upload „rechnung.pdf.php“ von der Firewall blockiert')
cli('FGShield\\Settings::update(array("waf_allow_paths" => "/wc-api/"));')
import http.client, urllib.parse as up
u = up.urlparse(B); hc = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=20)
hc.request('GET', '/wc-api/%2e%2e/?s=%3Cscript%3Ealert(1)%3C/script%3E', headers={'X-Forwarded-For': '203.0.113.41'})
st = hc.getresponse().status
check(st == 403, 'Ausnahme-Pfad nicht per /wc-api/%%2e%%2e/ umgehbar (HTTP %d)' % st)
cli('FGShield\\Settings::update(array("waf_allow_paths" => ""));')
reset_counters()
big = '{"a":"' + 'x' * (9 * 1024 * 1024) + '"}'
r = an.post(B + '/?rest_route=/wp/v2/posts', data=big, headers={'Content-Type': 'application/json'})
check(r.status_code == 403, 'JSON-Body über 8 MB wird nicht ungeprüft durchgelassen (HTTP %d)' % r.status_code)
reset_counters()
def chunks():
    yield b'{"comment":"'
    yield b'a' * 70000
    yield b'<img alt=\\">\\" onerror=alert(1) src=x>"}'
r = an.post(B + '/?rest_route=/wp/v2/comments', data=chunks(), headers={'Content-Type': 'application/json'})
check(r.status_code == 403, 'Chunked-Request ohne Content-Length wird geprüft (HTTP %d)' % r.status_code)
reset_counters()
cli('@unlink( WPMU_PLUGIN_DIR . "/fgs-mail-capture.php" ); delete_option("fgs_test_mails");')

print('\n' + ('Alle End-to-End-Tests bestanden' if not fails else f'{fails} FEHLER'))
sys.exit(1 if fails else 0)
