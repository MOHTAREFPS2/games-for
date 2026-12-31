import telebot
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
import threading
import time
import logging
import json
import os

# ==========================================
# 1. Basic Setup & Monitoring
# ==========================================

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s', datefmt='%Y-%m-%d %H:%M:%S', handlers=[logging.FileHandler("bot_logs.txt"), logging.StreamHandler()])

TOKEN = 'PUT_TOKEN_HERE' # ضع التوكن الخاص بك هنا
bot = telebot.TeleBot(TOKEN)

ADMIN_ID = "5531978627"
VIP_USERS = ["5538627", "7532866008", "100000000", "5531978627"]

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

TUNNEL_URL = 'https://games.mohtarefps2.com'

app = Flask(__name__)
CORS(app)

active_sessions = {}

# ==========================================
# 🚀 Database Setup (JSON for Teams)
# ==========================================
TEAMS_DB_FILE = 'teams_db.json'

def load_teams():
    if os.path.exists(TEAMS_DB_FILE):
        try:
            with open(TEAMS_DB_FILE, 'r') as f:
                return json.load(f)
        except:
            return {}
    return {}

def save_team(uid, team):
    teams = load_teams()
    teams[str(uid)] = team
    with open(TEAMS_DB_FILE, 'w') as f:
        json.dump(teams, f)

# ==========================================
# Helper Function: Admin Alerts
# ==========================================
def notify_admin(alert_message):
    try:
        bot.send_message(ADMIN_ID, alert_message, parse_mode="HTML")
    except Exception as e:
        logging.error(f"❌ Error sending alert to admin: {e}")

# ==========================================
# 2. API Routes
# ==========================================

@app.route('/<game_path>/<path:filename>')
def serve_game(game_path, filename):
    return send_from_directory(f'game_files/{game_path}', filename)

@app.route('/api/setScore', methods=['POST'])
def set_score():
    try:
        uid = str(request.form.get('uid', ''))
        score_str = request.form.get('score', '0')
        team = request.form.get('team', '') # ⬅️ استقبال الفريق من اللعبة
        
        # حفظ الفريق في قاعدة البيانات المحلية
        if team in ['barca', 'madrid']:
            save_team(uid, team)

        if not score_str.isdigit():
            msg = f"🚨 <b>[Anti-Cheat Alert]</b>\n<b>Type:</b> Invalid Score Data\n<b>Player ID:</b> <code>{uid}</code>"
            notify_admin(msg)
            return jsonify({"success": False}), 400
            
        score = int(score_str)
        iid = request.form.get('iid')
        cid = request.form.get('cid')
        mid = request.form.get('mid')
        
        session = active_sessions.get(uid)
        
        player_name = session.get('name', 'Unknown') if session else "Unknown"
        player_user = f"@{session.get('username')}" if session and session.get('username') else "No Username"
        profile_link = f'<a href="tg://user?id={uid}">View Profile</a>'

        # Time-Based Validation
        if session:
            elapsed_time = time.time() - session['start_time']
            is_vip = uid in VIP_USERS
            max_points_per_sec = 200 if is_vip else 20  
            max_possible_score = (elapsed_time * max_points_per_sec) + 100 
            
            if score > max_possible_score:
                msg = (f"🚨 <b>[Anti-Cheat Alert]</b>\n"
                       f"<b>Type:</b> Speed Hack detected\n"
                       f"<b>Player:</b> {player_name} ({player_user})\n"
                       f"<b>ID:</b> <code>{uid}</code>\n"
                       f"<b>Score:</b> {score}\n"
                       f"<b>Time:</b> {elapsed_time:.1f}s\n"
                       f"🔗 {profile_link}")
                notify_admin(msg)
                return jsonify({"success": False}), 403

        # Submit to Telegram
        try:
            if iid in ['None', '', None]:
                mid = int(mid) if mid and mid not in ['None', ''] else None
                bot.set_game_score(user_id=uid, score=score, chat_id=cid, message_id=mid)
                scores = bot.get_game_high_scores(user_id=uid, chat_id=cid, message_id=mid)
            else:
                bot.set_game_score(user_id=uid, score=score, inline_message_id=iid)
                scores = bot.get_game_high_scores(user_id=uid, inline_message_id=iid)
            
            logging.info(f"🏆 High Score! {player_name} scored {score} for {team}")
            
            try:
                user_record_name = player_name
                for s in scores:
                    if str(s.user.id) == str(uid):
                        user_record_name = s.user.first_name
                        break
                announcement = f"🎉 New Champion!\n\nPlayer: {user_record_name}\nHigh score: {score} points 🥇"
                if cid and cid not in ['None', '']:
                    bot.send_message(cid, announcement)
            except: pass

        except telebot.apihelper.ApiTelegramException as e:
            if "BOT_SCORE_NOT_MODIFIED" not in str(e):
                logging.error(f"❌ Telegram Error: {e}")

        return jsonify({"success": True})
        
    except Exception as e:
        logging.error(f"❌ Server Error: {e}")
        return jsonify({"success": False}), 500

@app.route('/api/getHighScores', methods=['POST'])
def get_high_scores():
    try:
        uid = request.form.get('uid')
        iid = request.form.get('iid')
        cid = request.form.get('cid')
        mid = request.form.get('mid')
        
        # 1. جلب النقاط من تيليجرام
        if iid in ['None', '', None]:
            mid = int(mid) if mid and mid not in ['None', ''] else None
            scores = bot.get_game_high_scores(user_id=uid, chat_id=cid, message_id=mid)
        else:
            scores = bot.get_game_high_scores(user_id=uid, inline_message_id=iid)
            
        # 2. جلب الفرق من قاعدة البيانات المحلية
        teams_db = load_teams()
        
        # 3. دمج البيانات وإرسالها
        result = []
        for s in scores:
            player_id = str(s.user.id)
            player_team = teams_db.get(player_id, 'none') # الفريق المحفوظ للاعب
            
            result.append({
                "pos": s.position, 
                "score": s.score, 
                "name": s.user.first_name, 
                "current": player_id == str(uid),
                "team": player_team # ⬅️ نرسل الفريق ضمن القائمة
            })
            
        return jsonify({"scores": result})
    except: return jsonify({"scores": []})

# ==========================================
# 3. Telegram Bot Handlers
# ==========================================

@bot.message_handler(commands=['play', 'start'])
def send_welcome(message):
    for game in GAMES.keys():
        bot.send_game(message.chat.id, game)

@bot.callback_query_handler(func=lambda call: call.game_short_name in GAMES)
def send_game_url(call):
    user = call.from_user
    game_path = GAMES[call.game_short_name]
    
    active_sessions[str(user.id)] = {
        'start_time': time.time(),
        'name': user.first_name,
        'username': user.username,
        'game': call.game_short_name
    }
    
    custom_url = f"{TUNNEL_URL}/{game_path}?uid={user.id}&iid={call.inline_message_id}&cid={call.message.chat.id if call.message else ''}&mid={call.message.message_id if call.message else ''}"
    bot.answer_callback_query(call.id, url=custom_url)

@bot.inline_handler(func=lambda query: True)
def inline_query(query):
    results = [telebot.types.InlineQueryResultGame(id=str(i), game_short_name=name) for i, name in enumerate(GAMES.keys())]
    bot.answer_inline_query(query.id, results)

def run_bot():
    logging.info("🤖 Bot is polling...")
    bot.infinity_polling()

if __name__ == '__main__':
    threading.Thread(target=run_bot, daemon=True).start()
    logging.info("🌐 Server is running...")
    app.run(host='0.0.0.0', port=5001)
