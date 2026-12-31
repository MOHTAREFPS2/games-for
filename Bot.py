import base64
import hashlib
import hmac
import html
import json
import logging
import os
import secrets
import struct
import threading
import time
from collections import defaultdict

import telebot
from flask import Flask, Response, abort, jsonify, request, send_from_directory
from flask_cors import CORS

# ==========================================
# 1. Basic Setup & Configuration
# ==========================================

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S',
    handlers=[logging.FileHandler("bot_logs.txt", encoding="utf-8"), logging.StreamHandler()]
)

TOKEN = os.environ.get('BOT_TOKEN', 'PUT_TOKEN_HERE')  # ضع التوكن الخاص بك هنا أو في متغير البيئة BOT_TOKEN
bot = telebot.TeleBot(TOKEN)

ADMIN_ID = os.environ.get('ADMIN_ID', "5531978627")
VIP_USERS = {"5538627", "7532866008", "100000000", "5531978627"}

GAMES = {
    'Mathbattle': 'math/index.html',
    'basketball': 'basket/index.html',
    'fastbuilding': 'fast/index.html',
    'fast_typing': 'typing/index.html',
    'catch_balls': 'catch/index.html',
    'strop': 'strop/index.html',
    'deadly': 'deadly/index.html',
    'run': 'run/index.html',
    'drive': 'drive/index.html',
    'dodle': 'dod/index.html'
}

ALLOWED_GAME_DIRS = {path.split('/')[0] for path in GAMES.values()}

# Per-game anti-cheat validation rules (server-authoritative)
GAME_RULES = {
    'Mathbattle':   {'vip_mult': 1,  'max_ev_sec': 4.5, 'max_pts_ev': 1, 'min_ev_ms': 140, 'grace': 4},
    'basketball':   {'vip_mult': 1,  'max_ev_sec': 1.8, 'max_pts_ev': 3, 'min_ev_ms': 380, 'grace': 6},
    'fastbuilding': {'vip_mult': 1,  'max_ev_sec': 4.8, 'max_pts_ev': 1, 'min_ev_ms': 120, 'grace': 5},
    'fast_typing':  {'vip_mult': 10, 'max_ev_sec': 2.8, 'max_pts_ev': 1, 'min_ev_ms': 250, 'grace': 3},
    'catch_balls':  {'vip_mult': 5,  'max_ev_sec': 4.5, 'max_pts_ev': 2, 'min_ev_ms': 90,  'grace': 10},
    'strop':        {'vip_mult': 10, 'max_ev_sec': 4.8, 'max_pts_ev': 1, 'min_ev_ms': 130, 'grace': 3},
    'deadly':       {'vip_mult': 5,  'max_ev_sec': 2.8, 'max_pts_ev': 4, 'min_ev_ms': 260, 'grace': 8},
    'run':          {'vip_mult': 5,  'max_ev_sec': 5.5, 'max_pts_ev': 2, 'min_ev_ms': 80,  'grace': 10},
    'drive':        {'vip_mult': 1,  'max_ev_sec': 5.0, 'max_pts_ev': 1, 'min_ev_ms': 90,  'grace': 6},
    'dodle':        {'vip_mult': 1,  'max_ev_sec': 8.0, 'max_pts_ev': 2, 'min_ev_ms': 60,  'grace': 12},
}

TUNNEL_URL = os.environ.get('TUNNEL_URL', 'https://games.mohtarefps2.com').rstrip('/')

# Set to True in production to require a valid Telegram-signed ?st= token even to load HTML game files
STRICT_TELEGRAM_ONLY = os.environ.get('STRICT_TELEGRAM_ONLY', '0') == '1'

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
GAME_FILES_DIR = os.path.join(BASE_DIR, 'game_files')
TEAMS_DB_FILE = os.path.join(BASE_DIR, 'teams_db.json')
SECRET_KEY_FILE = os.path.join(BASE_DIR, '.secret_key')

SESSION_TTL_SEC = 4 * 3600
ROUND_TTL_SEC = 2 * 3600

# ==========================================
# 2. Cryptographic Core (Zero Extra Deps)
# ==========================================

def _load_or_create_secret() -> bytes:
    env_key = os.environ.get('GAME_SECRET_KEY')
    if env_key:
        return hashlib.sha256(env_key.encode('utf-8')).digest()
    if os.path.exists(SECRET_KEY_FILE):
        try:
            with open(SECRET_KEY_FILE, 'rb') as f:
                raw = f.read().strip()
                if len(raw) >= 32:
                    return hashlib.sha256(raw).digest()
        except Exception:
            pass
    new_key = secrets.token_bytes(32)
    try:
        with open(SECRET_KEY_FILE, 'wb') as f:
            f.write(new_key)
        os.chmod(SECRET_KEY_FILE, 0o600)
    except Exception:
        pass
    return new_key


SERVER_SECRET = _load_or_create_secret()


def _b64u_enc(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def _b64u_dec(text: str) -> bytes:
    pad = '=' * (-len(text) % 4)
    return base64.urlsafe_b64decode((text + pad).encode('ascii'))


def sign_session_token(sid: str, uid: str, game: str, is_vip: bool) -> str:
    now = int(time.time())
    payload = {
        'sid': sid,
        'uid': str(uid),
        'g': game,
        'v': 1 if is_vip else 0,
        'iat': now,
        'exp': now + SESSION_TTL_SEC
    }
    raw = json.dumps(payload, separators=(',', ':')).encode('utf-8')
    p_b64 = _b64u_enc(raw)
    sig = hmac.new(SERVER_SECRET, b'st:' + p_b64.encode('ascii'), hashlib.sha256).digest()[:16]
    return f"{p_b64}.{_b64u_enc(sig)}"


def verify_session_token(token: str, expected_uid: str = None, expected_game: str = None):
    if not token or '.' not in token:
        return None
    try:
        p_b64, sig_b64 = token.split('.', 1)
        expected_sig = hmac.new(SERVER_SECRET, b'st:' + p_b64.encode('ascii'), hashlib.sha256).digest()[:16]
        received_sig = _b64u_dec(sig_b64)
        if not hmac.compare_digest(expected_sig, received_sig):
            return None
        payload = json.loads(_b64u_dec(p_b64).decode('utf-8'))
        if int(payload.get('exp', 0)) < int(time.time()):
            return None
        if expected_uid is not None and str(payload.get('uid')) != str(expected_uid):
            return None
        if expected_game is not None and payload.get('g') != expected_game:
            return None
        return payload
    except Exception:
        return None


def obfuscate_round_key(rkey_bytes: bytes, rid: str, nonce_hex: str) -> str:
    mask = hashlib.sha256(f"{rid}:{nonce_hex}:k".encode('utf-8')).digest()
    out = bytes(b ^ mask[i % len(mask)] for i, b in enumerate(rkey_bytes))
    return out.hex()


def decrypt_aead(key_bytes: bytes, nonce_bytes: bytes, aad_bytes: bytes, ct_bytes: bytes, tag_bytes: bytes):
    k_enc = hmac.new(key_bytes, b'enc:' + nonce_bytes, hashlib.sha256).digest()
    k_mac = hmac.new(key_bytes, b'mac:' + nonce_bytes, hashlib.sha256).digest()
    expected_tag = hmac.new(k_mac, aad_bytes + nonce_bytes + ct_bytes, hashlib.sha256).digest()
    if not hmac.compare_digest(expected_tag, tag_bytes):
        return None
    pt = bytearray(len(ct_bytes))
    offset = 0
    block_idx = 0
    while offset < len(ct_bytes):
        ks = hashlib.sha256(k_enc + nonce_bytes + struct.pack('>I', block_idx)).digest()
        block_idx += 1
        take = min(32, len(ct_bytes) - offset)
        for i in range(take):
            pt[offset + i] = ct_bytes[offset + i] ^ ks[i]
        offset += take
    return bytes(pt)


# ==========================================
# 3. Flask App, Anti-AI & Rate Limiting
# ==========================================

app = Flask(__name__)
CORS(app, origins=[TUNNEL_URL, "http://localhost:5001", "http://127.0.0.1:5001"])

state_lock = threading.RLock()
teams_lock = threading.Lock()
active_sessions = {}   # sid -> session info
active_rounds = {}     # rid -> round state
rate_buckets = defaultdict(list)

BLOCKED_UA_SUBSTRINGS = (
    'gptbot', 'chatgpt', 'oai-searchbot', 'claudebot', 'claude-web', 'anthropic',
    'google-extended', 'ccbot', 'perplexity', 'bytespider', 'meta-externalagent',
    'applebot-extended', 'amazonbot', 'cohere-ai', 'diffbot', 'omgilibot',
    'scrapy', 'httrack', 'wget', 'python-requests', 'python-urllib', 'curl/',
    'aiohttp', 'httpx', 'go-http-client', 'libwww-perl', 'semrush', 'ahrefs',
    'mj12bot', 'dotbot', 'barkrowler', 'petalbot', 'yandexbot', 'bingbot',
    'googlebot', 'baiduspider', 'duckduckbot', 'facebookexternalhit'
)

ROBOTS_TXT = "\n".join([
    "User-agent: GPTBot",
    "Disallow: /",
    "",
    "User-agent: ChatGPT-User",
    "Disallow: /",
    "",
    "User-agent: OAI-SearchBot",
    "Disallow: /",
    "",
    "User-agent: ClaudeBot",
    "Disallow: /",
    "",
    "User-agent: Claude-Web",
    "Disallow: /",
    "",
    "User-agent: anthropic-ai",
    "Disallow: /",
    "",
    "User-agent: Google-Extended",
    "Disallow: /",
    "",
    "User-agent: PerplexityBot",
    "Disallow: /",
    "",
    "User-agent: CCBot",
    "Disallow: /",
    "",
    "User-agent: Bytespider",
    "Disallow: /",
    "",
    "User-agent: Meta-ExternalAgent",
    "Disallow: /",
    "",
    "User-agent: Applebot-Extended",
    "Disallow: /",
    "",
    "User-agent: Amazonbot",
    "Disallow: /",
    "",
    "User-agent: cohere-ai",
    "Disallow: /",
    "",
    "User-agent: *",
    "Disallow: /",
    ""
])

AI_TXT = (
    "# AI crawling, scraping, indexing, and code analysis are strictly prohibited.\n"
    "User-Agent: *\n"
    "Disallow: /\n"
)


def _is_ai_or_scraper_ua(ua: str) -> bool:
    if not ua:
        return True
    low = ua.lower()
    return any(sig in low for sig in BLOCKED_UA_SUBSTRINGS)


def _rate_limit(key: str, max_calls: int, window_sec: float) -> bool:
    now = time.time()
    with state_lock:
        bucket = rate_buckets[key]
        cutoff = now - window_sec
        while bucket and bucket[0] < cutoff:
            bucket.pop(0)
        if len(bucket) >= max_calls:
            return False
        bucket.append(now)
        return True


def _cleanup_expired_state():
    now = time.time()
    with state_lock:
        expired_sids = [sid for sid, s in active_sessions.items() if now - s.get('created_at', 0) > SESSION_TTL_SEC]
        for sid in expired_sids:
            active_sessions.pop(sid, None)
        expired_rids = [rid for rid, r in active_rounds.items() if now - r.get('started_at', 0) > ROUND_TTL_SEC]
        for rid in expired_rids:
            active_rounds.pop(rid, None)


def _clean_param(val) -> str:
    if val is None:
        return ''
    s = str(val).strip()
    return '' if s in ('None', 'null', 'undefined') else s


@app.after_request
def add_security_headers(resp):
    resp.headers['X-Robots-Tag'] = 'noindex, nofollow, noarchive, nosnippet, noai, noimageai'
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['Referrer-Policy'] = 'no-referrer'
    resp.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, private'
    resp.headers['Pragma'] = 'no-cache'
    return resp


# ==========================================
# 4. Database Setup (Thread-Safe Atomic JSON)
# ==========================================

def load_teams() -> dict:
    with teams_lock:
        if os.path.exists(TEAMS_DB_FILE):
            try:
                with open(TEAMS_DB_FILE, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    return data if isinstance(data, dict) else {}
            except Exception:
                return {}
        return {}


def save_team(uid: str, team: str):
    if team not in ('barca', 'madrid'):
        return
    with teams_lock:
        teams = {}
        if os.path.exists(TEAMS_DB_FILE):
            try:
                with open(TEAMS_DB_FILE, 'r', encoding='utf-8') as f:
                    loaded = json.load(f)
                    if isinstance(loaded, dict):
                        teams = loaded
            except Exception:
                teams = {}
        teams[str(uid)] = team
        tmp_path = TEAMS_DB_FILE + '.tmp'
        with open(tmp_path, 'w', encoding='utf-8') as f:
            json.dump(teams, f, ensure_ascii=False)
        os.replace(tmp_path, TEAMS_DB_FILE)


# ==========================================
# 5. Helper: Admin Alerts (HTML-Escaped)
# ==========================================

def notify_admin(alert_message: str):
    try:
        if TOKEN and TOKEN != 'PUT_TOKEN_HERE':
            bot.send_message(ADMIN_ID, alert_message, parse_mode="HTML")
    except Exception as e:
        logging.error(f"❌ Error sending alert to admin: {e}")


def alert_cheat(reason: str, uid: str, game: str = '', score=None, extra: str = ''):
    with state_lock:
        sess = next((s for s in active_sessions.values() if str(s.get('uid')) == str(uid)), None)
    p_name = html.escape(sess.get('name', 'Unknown')) if sess else 'Unknown'
    p_user = f"@{html.escape(sess['username'])}" if sess and sess.get('username') else 'No Username'
    safe_uid = html.escape(str(uid))
    safe_reason = html.escape(reason)
    safe_game = html.escape(str(game))
    safe_extra = html.escape(str(extra))
    profile_link = f'<a href="tg://user?id={safe_uid}">View Profile</a>'
    msg = (
        f"🚨 <b>[Anti-Cheat Alert]</b>\n"
        f"<b>Reason:</b> {safe_reason}\n"
        f"<b>Game:</b> {safe_game or 'N/A'}\n"
        f"<b>Player:</b> {p_name} ({p_user})\n"
        f"<b>ID:</b> <code>{safe_uid}</code>\n"
    )
    if score is not None:
        msg += f"<b>Score:</b> {html.escape(str(score))}\n"
    if safe_extra:
        msg += f"<b>Details:</b> {safe_extra}\n"
    msg += f"🔗 {profile_link}"
    logging.warning(f"ANTI-CHEAT [{reason}] uid={uid} game={game} score={score} {extra}")
    notify_admin(msg)


# ==========================================
# 6. Anti-AI & Static Game Routes
# ==========================================

@app.route('/robots.txt')
def robots_txt():
    return Response(ROBOTS_TXT, mimetype='text/plain')


@app.route('/ai.txt')
@app.route('/.well-known/ai.txt')
def ai_txt():
    return Response(AI_TXT, mimetype='text/plain')


@app.route('/health')
def health_check():
    return jsonify({"ok": True, "games": len(GAMES)})


@app.route('/<game_path>/<path:filename>')
def serve_game(game_path, filename):
    if game_path not in ALLOWED_GAME_DIRS:
        abort(404)
    if '..' in filename or filename.startswith('/') or filename.startswith('\\'):
        abort(403)
    ua = request.headers.get('User-Agent', '')
    if _is_ai_or_scraper_ua(ua):
        abort(403)
    if STRICT_TELEGRAM_ONLY and filename.endswith('.html'):
        st = _clean_param(request.args.get('st'))
        uid = _clean_param(request.args.get('uid'))
        if not verify_session_token(st, expected_uid=uid):
            abort(403)
    target_dir = os.path.join(GAME_FILES_DIR, game_path)
    return send_from_directory(target_dir, filename)


# ==========================================
# 7. Encrypted Anti-Cheat API Routes
# ==========================================

@app.route('/api/session/info', methods=['POST'])
def session_info():
    uid = _clean_param(request.form.get('uid'))
    st = _clean_param(request.form.get('st'))
    game = _clean_param(request.form.get('g'))
    payload = verify_session_token(st, expected_uid=uid, expected_game=game if game else None)
    if not payload:
        return jsonify({"ok": False}), 403
    g_name = payload['g']
    is_vip = str(uid) in VIP_USERS
    rule = GAME_RULES.get(g_name, {'vip_mult': 1})
    return jsonify({
        "ok": True,
        "v": is_vip,
        "m": rule['vip_mult'] if is_vip else 1
    })


@app.route('/api/round/start', methods=['POST'])
def round_start():
    _cleanup_expired_state()
    uid = _clean_param(request.form.get('uid'))
    st = _clean_param(request.form.get('st'))
    game = _clean_param(request.form.get('g'))

    if not uid or not _rate_limit(f"rs:{uid}", max_calls=45, window_sec=60.0):
        return jsonify({"ok": False, "error": "rate_limited"}), 429

    payload = verify_session_token(st, expected_uid=uid, expected_game=game)
    if not payload or game not in GAME_RULES:
        return jsonify({"ok": False, "error": "invalid_session"}), 403

    is_vip = str(uid) in VIP_USERS
    rule = GAME_RULES[game]
    vip_mult = rule['vip_mult'] if is_vip else 1

    rid = secrets.token_hex(12)
    nonce = secrets.token_hex(16)
    rkey = hmac.new(SERVER_SECRET, f"rk:{rid}:{nonce}:{uid}:{game}".encode('utf-8'), hashlib.sha256).digest()

    with state_lock:
        active_rounds[rid] = {
            'rid': rid,
            'sid': payload['sid'],
            'uid': str(uid),
            'game': game,
            'nonce': nonce,
            'rkey': rkey,
            'started_at': time.time(),
            'used': False,
            'is_vip': is_vip,
            'vip_mult': vip_mult
        }

    return jsonify({
        "ok": True,
        "rid": rid,
        "n": nonce,
        "k": obfuscate_round_key(rkey, rid, nonce),
        "m": vip_mult,
        "v": is_vip,
        "t": int(time.time() * 1000)
    })


@app.route('/api/setTeam', methods=['POST'])
def set_team_route():
    uid = _clean_param(request.form.get('uid'))
    st = _clean_param(request.form.get('st'))
    team = _clean_param(request.form.get('team'))
    if team not in ('barca', 'madrid'):
        return jsonify({"ok": False}), 400
    if not verify_session_token(st, expected_uid=uid):
        return jsonify({"ok": False}), 403
    save_team(uid, team)
    return jsonify({"ok": True, "team": team})


def _validate_decrypted_score(round_info: dict, data: dict) -> tuple:
    game = round_info['game']
    rule = GAME_RULES[game]
    vip_mult = round_info['vip_mult']

    score = data.get('sc')
    raw_count = data.get('raw')
    ev_count = data.get('ev')
    dur_ms = data.get('dur')
    min_dt = data.get('min_dt', 999999)
    skew = data.get('skew', 0)
    chain = data.get('ch', '')

    if not isinstance(score, int) or score < 0 or score > 500000:
        return False, "Invalid score range"
    if not isinstance(ev_count, int) or ev_count < 0:
        return False, "Invalid event count"
    if not isinstance(raw_count, int) or raw_count < 0:
        return False, "Invalid raw count"
    if not isinstance(dur_ms, (int, float)) or dur_ms < 0:
        return False, "Invalid duration"
    if skew:
        return False, "Clock tampering detected"

    if score == 0:
        return True, "ok"

    if ev_count <= 0 or not isinstance(chain, str) or len(chain) < 16:
        return False, "Missing gameplay integrity chain"

    # Server-measured real elapsed time (authoritative)
    server_elapsed = max(0.05, time.time() - round_info['started_at'])
    client_elapsed = dur_ms / 1000.0

    # Catch client timer acceleration (client claims much longer play than server wall clock)
    if client_elapsed > server_elapsed + 4.5:
        return False, f"Time dilation (client={client_elapsed:.1f}s vs server={server_elapsed:.1f}s)"

    # Catch impossible points per recorded event (blocks VIP spoofing & memory edits)
    max_per_ev = rule['max_pts_ev'] * vip_mult
    if score > (ev_count * max_per_ev) + (rule['grace'] * vip_mult):
        return False, f"Score/event mismatch (score={score}, ev={ev_count}, mult={vip_mult})"

    # Catch impossible event rate vs real server elapsed time
    max_events_possible = (server_elapsed * rule['max_ev_sec']) + rule['grace']
    if ev_count > max_events_possible:
        return False, f"Speed hack (ev={ev_count} in {server_elapsed:.1f}s)"

    # Catch macro/bot inhuman burst speed
    if ev_count >= 8 and isinstance(min_dt, (int, float)) and min_dt < rule['min_ev_ms'] * 0.45:
        return False, f"Bot-speed burst (min_dt={min_dt}ms)"

    # Final score cap vs server time
    max_score_possible = (server_elapsed * rule['max_ev_sec'] * max_per_ev) + (rule['grace'] * max_per_ev)
    if score > max_score_possible:
        return False, f"Score rate exceeded (score={score}, max={max_score_possible:.0f}, t={server_elapsed:.1f}s)"

    return True, "ok"


@app.route('/api/setScore', methods=['POST'])
def set_score():
    try:
        uid = _clean_param(request.form.get('uid'))
        st = _clean_param(request.form.get('st'))
        rid = _clean_param(request.form.get('rid'))
        ct_b64 = _clean_param(request.form.get('ct'))
        tag_b64 = _clean_param(request.form.get('tag'))
        iid = _clean_param(request.form.get('iid'))
        cid = _clean_param(request.form.get('cid'))
        mid = _clean_param(request.form.get('mid'))
        team = _clean_param(request.form.get('team'))

        if not uid or not uid.isdigit():
            return jsonify({"success": False, "error": "invalid_uid"}), 400

        if not _rate_limit(f"ss:{uid}", max_calls=30, window_sec=60.0):
            return jsonify({"success": False, "error": "rate_limited"}), 429

        sess_tok = verify_session_token(st, expected_uid=uid)
        if not sess_tok:
            alert_cheat("Invalid or missing session token", uid)
            return jsonify({"success": False, "error": "unauthorized"}), 403

        game = sess_tok['g']

        if not rid or not ct_b64 or not tag_b64:
            alert_cheat("Unencrypted or malformed score submission", uid, game)
            return jsonify({"success": False, "error": "encrypted_payload_required"}), 403

        # Atomically claim single-use round (prevents replay attacks)
        with state_lock:
            round_info = active_rounds.get(rid)
            if not round_info:
                alert_cheat("Unknown or expired round ID", uid, game)
                return jsonify({"success": False, "error": "invalid_round"}), 403
            if round_info['used']:
                alert_cheat("Replay attack (round already used)", uid, game)
                return jsonify({"success": False, "error": "replay_detected"}), 403
            if round_info['uid'] != uid or round_info['game'] != game:
                alert_cheat("Round identity mismatch", uid, game)
                return jsonify({"success": False, "error": "identity_mismatch"}), 403
            round_info['used'] = True

        # Decrypt & authenticate AEAD payload
        try:
            nonce_bytes = bytes.fromhex(round_info['nonce'])
            ct_bytes = _b64u_dec(ct_b64)
            tag_bytes = _b64u_dec(tag_b64)
            aad_bytes = f"{uid}:{game}:{rid}:{round_info['nonce']}".encode('utf-8')
            pt_bytes = decrypt_aead(round_info['rkey'], nonce_bytes, aad_bytes, ct_bytes, tag_bytes)
        except Exception:
            pt_bytes = None

        if pt_bytes is None:
            alert_cheat("AEAD decryption/HMAC verification failed (tampered payload)", uid, game)
            return jsonify({"success": False, "error": "tampered_payload"}), 403

        try:
            data = json.loads(pt_bytes.decode('utf-8'))
        except Exception:
            alert_cheat("Corrupted payload JSON", uid, game)
            return jsonify({"success": False, "error": "bad_payload"}), 400

        if data.get('rid') != rid or data.get('g') != game:
            alert_cheat("Inner payload round/game mismatch", uid, game)
            return jsonify({"success": False, "error": "payload_mismatch"}), 403

        # Team persistence
        chosen_team = _clean_param(data.get('tm')) or team
        if chosen_team in ('barca', 'madrid'):
            save_team(uid, chosen_team)

        valid, reason = _validate_decrypted_score(round_info, data)
        if not valid:
            alert_cheat(reason, uid, game, score=data.get('sc'))
            return jsonify({"success": False, "error": "cheat_detected"}), 403

        score = int(data['sc'])
        if score <= 0:
            return jsonify({"success": True, "score": 0})

        with state_lock:
            sess = active_sessions.get(round_info['sid'])
        player_name = sess.get('name', 'Unknown') if sess else 'Unknown'

        # Submit verified score to Telegram
        if TOKEN and TOKEN != 'PUT_TOKEN_HERE':
            try:
                uid_int = int(uid)
                if not iid:
                    mid_int = int(mid) if mid and mid.isdigit() else None
                    cid_val = int(cid) if cid and cid.lstrip('-').isdigit() else cid
                    bot.set_game_score(user_id=uid_int, score=score, chat_id=cid_val, message_id=mid_int)
                    scores = bot.get_game_high_scores(user_id=uid_int, chat_id=cid_val, message_id=mid_int)
                else:
                    bot.set_game_score(user_id=uid_int, score=score, inline_message_id=iid)
                    scores = bot.get_game_high_scores(user_id=uid_int, inline_message_id=iid)

                logging.info(f"🏆 Verified High Score! {player_name} ({game}) scored {score} team={chosen_team}")

                # Announce only if player reached #1 in chat
                try:
                    if cid and scores:
                        top = scores[0]
                        if str(top.user.id) == str(uid) and int(top.score) == score:
                            safe_name = html.escape(top.user.first_name or player_name)
                            announcement = (
                                f"🎉 <b>New Champion!</b>\n\n"
                                f"Player: {safe_name}\n"
                                f"Game: {html.escape(game)}\n"
                                f"High score: <b>{score}</b> points 🥇"
                            )
                            cid_val = int(cid) if cid.lstrip('-').isdigit() else cid
                            bot.send_message(cid_val, announcement, parse_mode="HTML")
                except Exception:
                    pass

            except telebot.apihelper.ApiTelegramException as e:
                if "BOT_SCORE_NOT_MODIFIED" not in str(e):
                    logging.error(f"❌ Telegram Error: {e}")

        return jsonify({"success": True, "verified": True, "score": score})

    except Exception as e:
        logging.error(f"❌ Server Error in set_score: {e}")
        return jsonify({"success": False}), 500


@app.route('/api/getHighScores', methods=['POST'])
def get_high_scores():
    try:
        uid = _clean_param(request.form.get('uid'))
        iid = _clean_param(request.form.get('iid'))
        cid = _clean_param(request.form.get('cid'))
        mid = _clean_param(request.form.get('mid'))

        if not uid or not uid.isdigit():
            return jsonify({"scores": []})

        if not TOKEN or TOKEN == 'PUT_TOKEN_HERE':
            return jsonify({"scores": []})

        uid_int = int(uid)
        if not iid:
            mid_int = int(mid) if mid and mid.isdigit() else None
            cid_val = int(cid) if cid and cid.lstrip('-').isdigit() else cid
            scores = bot.get_game_high_scores(user_id=uid_int, chat_id=cid_val, message_id=mid_int)
        else:
            scores = bot.get_game_high_scores(user_id=uid_int, inline_message_id=iid)

        teams_db = load_teams()
        result = []
        for s in scores:
            player_id = str(s.user.id)
            result.append({
                "pos": s.position,
                "score": s.score,
                "name": s.user.first_name or "Player",
                "current": player_id == str(uid),
                "team": teams_db.get(player_id, 'none')
            })

        return jsonify({"scores": result})
    except Exception as e:
        logging.error(f"❌ getHighScores error: {e}")
        return jsonify({"scores": []})


# ==========================================
# 8. Telegram Bot Handlers
# ==========================================

@bot.message_handler(commands=['play', 'start'])
def send_welcome(message):
    for game in GAMES.keys():
        try:
            bot.send_game(message.chat.id, game)
        except Exception as e:
            logging.error(f"❌ Failed to send game {game}: {e}")


@bot.callback_query_handler(func=lambda call: call.game_short_name in GAMES)
def send_game_url(call):
    _cleanup_expired_state()
    user = call.from_user
    uid_str = str(user.id)
    game_name = call.game_short_name
    game_path = GAMES[game_name]
    is_vip = uid_str in VIP_USERS
    sid = secrets.token_urlsafe(12)

    iid_val = call.inline_message_id or ''
    cid_val = str(call.message.chat.id) if call.message else ''
    mid_val = str(call.message.message_id) if call.message else ''

    with state_lock:
        active_sessions[sid] = {
            'sid': sid,
            'uid': uid_str,
            'created_at': time.time(),
            'name': user.first_name or 'Player',
            'username': user.username or '',
            'game': game_name,
            'is_vip': is_vip
        }

    st = sign_session_token(sid, uid_str, game_name, is_vip)
    custom_url = (
        f"{TUNNEL_URL}/{game_path}"
        f"?uid={uid_str}&iid={iid_val}&cid={cid_val}&mid={mid_val}&st={st}"
    )
    bot.answer_callback_query(call.id, url=custom_url)


@bot.inline_handler(func=lambda query: True)
def inline_query(query):
    results = [
        telebot.types.InlineQueryResultGame(id=str(i), game_short_name=name)
        for i, name in enumerate(GAMES.keys())
    ]
    bot.answer_inline_query(query.id, results)


def run_bot():
    logging.info("🤖 Bot is polling...")
    bot.infinity_polling(skip_pending=True)


if __name__ == '__main__':
    if TOKEN and TOKEN != 'PUT_TOKEN_HERE':
        threading.Thread(target=run_bot, daemon=True).start()
    else:
        logging.warning("⚠️ BOT_TOKEN is not set; starting Flask game server only.")
    logging.info("🌐 Server is running on port 5001...")
    app.run(host='0.0.0.0', port=5001, threaded=True)
