"""
server.py - Schicksal（命運）多協定安全遊戲伺服器
涵蓋課程單元：
- Unit 1/2: TCP 主從架構、SO_REUSEADDR、struct 網路位元組序封包標頭 (!I)
- Unit 3:   連線狀態機 (AUTH -> LOBBY -> IN_GAME -> DISCONNECT) 與 Heartbeat 保活
- Unit 5:   多執行緒 (threading.Thread) + 互斥鎖 (threading.Lock) 保護臨界區段
- Unit 6:   Multiprotocol Server (TCP 遊戲主埠 + UDP 區網廣播自動探索)
- Unit 7:   Secure Socket (OpenSSL X.509 憑證 + ssl.SSLContext TLS 加密)
"""

import hashlib
import json
import os
import random
import secrets
import socket
import sqlite3
import ssl
import threading
import time
from datetime import datetime

from protocol import (
    ALL_ITEMS,
    HEARTBEAT_TIMEOUT,
    ITEM_INFO,
    MAX_HP,
    MAX_ITEMS,
    STATE_AUTH,
    STATE_DISCONNECT,
    STATE_IN_GAME,
    STATE_LOBBY,
    TCP_PORT,
    UDP_MAGIC_DISCOVER,
    UDP_PORT,
    discover_character_files,
    recv_message_blocking,
    send_message_blocking,
)


# ==============================================================================
# 模組 S3：會員認證與 SQLite 資料庫持久化模組（搭配 Lock 防多執行緒寫入衝突）
# ==============================================================================
class DatabaseManager:
    """管理 SQLite 資料庫，負責玩家帳號註冊、雜湊加鹽密碼驗證與歷史勝負戰績儲存。"""

    def __init__(self, db_path: str = "schicksal.db"):
        self.db_path = db_path
        self.lock = threading.Lock()  # Unit 5: 互斥鎖，確保多執行緒同時讀寫 SQLite 不會發生鎖死或競爭條件
        self._init_db()

    def _init_db(self):
        with self.lock:
            conn = sqlite3.connect(self.db_path)
            cur = conn.cursor()
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    password_hash TEXT NOT NULL,
                    salt TEXT NOT NULL,
                    wins INTEGER DEFAULT 0,
                    losses INTEGER DEFAULT 0
                )
                """
            )
            conn.commit()
            conn.close()

    @staticmethod
    def _hash_password(password: str, salt: str) -> str:
        return hashlib.sha256((salt + password).encode("utf-8")).hexdigest()

    def register(self, username: str, password: str) -> tuple:
        """註冊新帳號；密碼以隨機 salt + SHA-256 雜湊後存庫，避免明文儲存。"""
        username = username.strip()
        if not username or len(username) > 16 or len(password) < 3:
            return False, "帳號需 1~16 字元且密碼至少 3 碼"
        salt = secrets.token_hex(8)
        pwd_hash = self._hash_password(password, salt)
        with self.lock:
            conn = sqlite3.connect(self.db_path)
            try:
                conn.execute(
                    "INSERT INTO users (username, password_hash, salt) VALUES (?, ?, ?)",
                    (username, pwd_hash, salt),
                )
                conn.commit()
                return True, "註冊成功！請進行登入"
            except sqlite3.IntegrityError:
                return False, "此帳號已被註冊，請更換名稱"
            finally:
                conn.close()

    def authenticate(self, username: str, password: str) -> tuple:
        """驗證登入帳密，成功時回傳 (True, 戰績字典)，失敗回傳 (False, 錯誤原因)。"""
        with self.lock:
            conn = sqlite3.connect(self.db_path)
            cur = conn.cursor()
            cur.execute(
                "SELECT password_hash, salt, wins, losses FROM users WHERE username = ?",
                (username,),
            )
            row = cur.fetchone()
            conn.close()
        if not row:
            return False, "查無此帳號"
        stored_hash, salt, wins, losses = row
        if self._hash_password(password, salt) != stored_hash:
            return False, "密碼錯誤"
        return True, {"wins": wins, "losses": losses}

    def record_match(self, winner: str, losers: list):
        """對局結束後寫入勝者與敗者的累計戰績。"""
        with self.lock:
            conn = sqlite3.connect(self.db_path)
            if winner:
                conn.execute("UPDATE users SET wins = wins + 1 WHERE username = ?", (winner,))
            for loser in losers:
                conn.execute("UPDATE users SET losses = losses + 1 WHERE username = ?", (loser,))
            conn.commit()
            conn.close()

    def get_stats(self, username: str) -> dict:
        """查詢單一玩家最新勝負紀錄。"""
        with self.lock:
            conn = sqlite3.connect(self.db_path)
            cur = conn.cursor()
            cur.execute("SELECT wins, losses FROM users WHERE username = ?", (username,))
            row = cur.fetchone()
            conn.close()
        return {"wins": row[0], "losses": row[1]} if row else {"wins": 0, "losses": 0}


# ==============================================================================
# 模組 S4 & S5：對戰房間與遊戲核心仲裁引擎
# ==============================================================================
class GameRoom:
    """
    封裝單一遊戲房間的成員名單、隨機角色分配、隨機彈匣、道具系統、回合切換與勝負仲裁邏輯。
    每個房間獨立擁有一把 threading.Lock，確保多房間可高度並行且房內狀態零競爭。
    """

    def __init__(self, room_id: str, room_name: str, host: str, max_players: int):
        self.room_id = room_id
        self.room_name = room_name
        self.host = host
        self.max_players = max(2, min(4, max_players))
        self.status = "WAITING"       # WAITING / PLAYING
        self.players = []             # 房間內玩家帳號清單（維持加入順序）
        self.characters = {}          # {username: 角色圖檔名稱}，同房內不重複隨機指派
        self.background = ""          # 存放本局隨機挑選的背景圖檔名稱
        self.lock = threading.Lock()  # Unit 5: 房間專屬互斥鎖，保護血量、彈匣與回合狀態

        # 對戰狀態變數
        self.round_num = 0
        self.magazine = []            # 隱藏的子彈順序列表，例如 ['LIVE', 'BLANK', 'LIVE', ...]
        self.round_live_total = 0     # 本輪初始實彈總數（向全員公開）
        self.round_blank_total = 0    # 本輪初始空包彈總數（向全員公開）
        self.hp = {}                  # {username: int}
        self.alive = {}               # {username: bool}
        self.items = {}               # {username: [item_id, ...]}
        self.handcuffed = {}          # {username: bool}
        self.saw_active = False       # 本回合是否發動RPG（傷害加倍）
        self.turn_index = 0           # 當前行動玩家在 self.players 的索引

    def assign_character(self, username: str, pool: list) -> str:
        """從可用角色池中隨機挑選一個尚未被房內其他玩家使用的角色圖片（不重複）。"""
        if not pool:
            return ""
        used = set(self.characters.values())
        available = [c for c in pool if c not in used]
        chosen = random.choice(available) if available else random.choice(pool)
        self.characters[username] = chosen
        return chosen

    def summary(self) -> dict:
        """回傳大廳與等待室顯示用的房間摘要資訊（含尚缺人數與角色分配）。"""
        return {
            "room_id": self.room_id,
            "room_name": self.room_name,
            "host": self.host,
            "players": list(self.players),
            "characters": dict(self.characters),
            "current_count": len(self.players),
            "max_players": self.max_players,
            "missing_count": max(0, self.max_players - len(self.players)),
            "status": self.status,
        }

    def current_turn_player(self):
        """取得目前輪到行動的玩家名稱。"""
        if not self.players:
            return None
        return self.players[self.turn_index % len(self.players)]

    def alive_players(self) -> list:
        """回傳目前所有存活的玩家名單。"""
        return [p for p in self.players if self.alive.get(p, False)]

    @staticmethod
    def _discover_backgrounds() -> list:
        """自動掃描 backgrounds/ 或同層目錄中的背景圖片。"""
        base_dir = os.path.dirname(os.path.abspath(__file__))         # 取得 server.py 所在目錄
        bg_dir = os.path.join(base_dir, "backgrounds")                # 優先檢查 backgrounds 子資料夾
        if os.path.isdir(bg_dir):
            files = sorted(f for f in os.listdir(bg_dir) if f.lower().endswith((".jpg", ".jpeg", ".png")))  # 收集所有圖片檔
            if files:
                return files                                          # 若資料夾內有圖檔則直接回傳清單
        return [f for f in ("BG1.jpg", "BG2.jpg", "BG3.jpg", "BG4.jpg") if os.path.isfile(os.path.join(base_dir, f))]  # 否則找同層的 BG1~BG4.jpg

    def start_game(self) -> dict:
        """初始化對戰狀態（設定血量、清空道具、決定先手並裝填第一輪子彈）。"""
        self.status = "PLAYING"
        self.round_num = 0
        bg_pool = self._discover_backgrounds()                        # 取得所有可用的背景圖片清單
        self.background = random.choice(bg_pool) if bg_pool else ""   # 每次開局隨機挑選 1 張背景圖
        self.hp = {p: MAX_HP for p in self.players}
        self.alive = {p: True for p in self.players}
        self.items = {p: [] for p in self.players}
        self.handcuffed = {p: False for p in self.players}
        self.saw_active = False
        self.turn_index = random.randrange(len(self.players))
        self._load_new_round()
        return self.build_game_state(f"對戰開始！由 {self.current_turn_player()} 先手行動")

    def _load_new_round(self):
        """隨機生成新一輪實彈／空包彈序列並洗牌，同時為每位存活玩家派發隨機道具。"""
        self.round_num += 1
        total_shells = random.randint(4, 8)
        live_count = random.randint(1, total_shells - 1)
        blank_count = total_shells - live_count
        self.round_live_total = live_count
        self.round_blank_total = blank_count
        self.magazine = ["LIVE"] * live_count + ["BLANK"] * blank_count
        random.shuffle(self.magazine)
        self.saw_active = False

        # 每輪發放 2 個隨機道具（每人最多持有 MAX_ITEMS 個）
        for p in self.alive_players():
            for _ in range(2):
                if len(self.items[p]) < MAX_ITEMS:
                    self.items[p].append(random.choice(ALL_ITEMS))

    def _advance_turn(self) -> list:
        """推進回合至下一位存活玩家；若該玩家被手銬鎖定則自動跳過並解除手銬。"""
        logs = []
        n = len(self.players)
        for _ in range(n * 2):
            self.turn_index = (self.turn_index + 1) % n
            candidate = self.players[self.turn_index]
            if not self.alive.get(candidate, False):
                continue
            if self.handcuffed.get(candidate, False):
                self.handcuffed[candidate] = False
                logs.append(f"{candidate} 受到手銬限制，跳過本回合！")
                continue
            break
        return logs

    def use_item(self, username: str, item_id: str, target: str = None) -> tuple:
        """
        仲裁玩家使用道具之合法性與效果。
        回傳 (ok, error_msg, private_msg_for_user, public_broadcast_msg, reload_happened)
        """
        if self.status != "PLAYING" or self.current_turn_player() != username:
            return False, "尚未輪到你的回合", None, None, False
        if not self.alive.get(username, False):
            return False, "你已經出局，無法行動", None, None, False
        if item_id not in self.items.get(username, []):
            return False, "你沒有持有該道具", None, None, False

        item_name = ITEM_INFO[item_id][0]
        private_msg = None
        reload_happened = False

        if item_id == "MAGNIFIER":
            if not self.magazine:
                return False, "目前彈匣為空", None, None, False
            next_shell = self.magazine[0]
            shell_zh = "【實彈】" if next_shell == "LIVE" else "【空包彈】"
            self.items[username].remove(item_id)
            private_msg = {
                "type": "ITEM_PRIVATE",
                "item_id": "MAGNIFIER",
                "next_bullet": next_shell,
                "message": f"放大鏡透視結果：下一發子彈是 {shell_zh}！",
            }
            public_text = f"{username} 使用了【{item_name}】，悄悄偷看了膛內的下一發子彈..."

        elif item_id == "HANDCUFFS":
            if not target or target == username or not self.alive.get(target, False):
                return False, "手銬必須指定一名存活中的對手", None, None, False
            if self.handcuffed.get(target, False):
                return False, f"{target} 已經被手銬鎖定了", None, None, False
            self.items[username].remove(item_id)
            self.handcuffed[target] = True
            public_text = f"{username} 對 {target} 使用了【{item_name}】，{target} 下回合將無法行動！"

        elif item_id == "SAW":
            if self.saw_active:
                return False, "本回合已經使用過RPG，效果無法疊加", None, None, False
            self.items[username].remove(item_id)
            self.saw_active = True
            public_text = f"{username} 使用了【{item_name}】，鋸短槍管！本發若為實彈將造成 2 點傷害！"

        elif item_id == "DRINK":
            if not self.magazine:
                return False, "目前彈匣為空", None, None, False
            self.items[username].remove(item_id)
            ejected = self.magazine.pop(0)
            ejected_zh = "實彈" if ejected == "LIVE" else "空包彈"
            public_text = f"{username} 使用了【{item_name}】，退除了一發【{ejected_zh}】！"
            if not self.magazine:
                self._load_new_round()
                reload_happened = True
                public_text += f" 彈匣清空，進入第 {self.round_num} 輪重新裝填！"

        elif item_id == "CIGARETTE":
            if self.hp[username] >= MAX_HP:
                return False, "生命值已達上限，無需使用香菸", None, None, False
            self.items[username].remove(item_id)
            self.hp[username] = min(MAX_HP, self.hp[username] + 1)
            public_text = f"{username} 使用了【{item_name}】，回復了 1 點生命值！"
        else:
            return False, "未知道具", None, None, False

        return True, "", private_msg, public_text, reload_happened

    def shoot(self, shooter: str, target: str) -> tuple:
        """
        仲裁開槍指令：彈出子彈、判定傷害、處理「對自己射空包彈獲額外回合」、補彈與勝負判定。
        回傳 (ok, error_msg, shoot_result_payload, winner_or_none)
        """
        if self.status != "PLAYING" or self.current_turn_player() != shooter:
            return False, "尚未輪到你的回合", None, None
        if not self.alive.get(shooter, False):
            return False, "你已經出局，無法開槍", None, None
        if target not in self.players or not self.alive.get(target, False):
            return False, "目標不存在或已出局", None, None
        if not self.magazine:
            self._load_new_round()

        bullet = self.magazine.pop(0)
        damage = (2 if self.saw_active else 1) if bullet == "LIVE" else 0
        self.saw_active = False  # RPG效果僅限當次射擊

        extra_turn = False
        extra_logs = []

        if bullet == "LIVE":
            self.hp[target] = max(0, self.hp[target] - damage)
            if target == shooter:
                summary_text = f"砰！{shooter} 朝自己開槍竟是【實彈】，自損 {damage} 點血量！"
            else:
                summary_text = f"砰！{shooter} 朝 {target} 開槍命中【實彈】，造成 {damage} 點傷害！"
            if self.hp[target] <= 0:
                self.alive[target] = False
                extra_logs.append(f"{target} 生命歸零，慘遭淘汰！")
        else:
            if target == shooter:
                extra_turn = True
                summary_text = f"喀嚓！{shooter} 朝自己擊發【空包彈】，驚險逃生並獲得額外一回合！"
            else:
                summary_text = f"喀嚓！{shooter} 朝 {target} 擊發【空包彈】，虛驚一場！"

        # 檢查勝負（只剩 1 名以下存活者）
        survivors = self.alive_players()
        winner = None
        if len(survivors) <= 1:
            winner = survivors[0] if survivors else shooter
            self.status = "WAITING"
        else:
            # 檢查是否換人行動
            if not extra_turn or not self.alive.get(shooter, False):
                extra_logs.extend(self._advance_turn())
            # 若彈匣打空則進入下一輪裝填
            if not self.magazine:
                self._load_new_round()
                extra_logs.append(
                    f"彈匣已空！第 {self.round_num} 輪裝填：{self.round_live_total} 實彈 / {self.round_blank_total} 空包彈"
                )

        if extra_logs:
            summary_text += " " + " ".join(extra_logs)

        result_payload = {
            "type": "SHOOT_RESULT",
            "shooter": shooter,
            "target": target,
            "bullet": bullet,
            "damage": damage,
            "extra_turn": extra_turn,
            "message": summary_text,
            "state": self.build_game_state(summary_text),
        }
        return True, "", result_payload, winner

    def build_game_state(self, notice: str = "") -> dict:
        """組裝可安全公開廣播的遊戲狀態快照（絕不包含隱藏的 self.magazine 順序）。"""
        return {
            "room_id": self.room_id,
            "room_name": self.room_name,
            "status": self.status,
            "round_num": self.round_num,
            "round_live_total": self.round_live_total,
            "round_blank_total": self.round_blank_total,
            "remaining_shells": len(self.magazine),
            "players": list(self.players),
            "characters": dict(self.characters),
            "hp": dict(self.hp),
            "alive": dict(self.alive),
            "items": {p: list(self.items.get(p, [])) for p in self.players},
            "handcuffed": dict(self.handcuffed),
            "saw_active": self.saw_active,
            "background": self.background,                            # 將本局隨機背景檔名同步給所有玩家
            "current_turn": self.current_turn_player(),
            "notice": notice,
        }


# ==============================================================================
# 模組 S1 & S2：多協定安全遊戲主伺服器（TCP+TLS 多執行緒 ＋ UDP 區網探索）
# ==============================================================================
class ClientSession:
    """封裝單一連線客戶端的加密 Socket、狀態機狀態、所屬帳號／房間與專屬寫入鎖。"""

    def __init__(self, conn: ssl.SSLSocket, addr: tuple):
        self.conn = conn
        self.addr = addr
        self.state = STATE_AUTH           # Unit 3: 初始狀態必為 AUTH，驗證通過才能進入 LOBBY
        self.username = None
        self.room_id = None
        self.last_seen = time.time()      # 紀錄最後收到封包或心跳的時間戳
        self.send_lock = threading.Lock() # 防止多條執行緒同時對同一個 SSL Socket 呼叫 sendall

    def send(self, msg_dict: dict) -> bool:
        """執行緒安全地發送 JSON 封包給此客戶端。"""
        with self.send_lock:              # 取得專屬發送鎖，避免廣播封包位元組交錯損毀
            try:
                send_message_blocking(self.conn, msg_dict)
                return True
            except OSError:
                return False


class SchicksalServer:
    """《Schicksal》主伺服器：整合 TCP+TLS 遊戲核心、UDP 區網探索與多房間並行管理。"""

    def __init__(
        self,
        host: str = "0.0.0.0",
        tcp_port: int = TCP_PORT,
        udp_port: int = UDP_PORT,
        certfile: str = "server.cer",
        keyfile: str = "server.key",
        db_path: str = "schicksal.db",
    ):
        self.host = host
        self.tcp_port = tcp_port
        self.udp_port = udp_port
        self.certfile = certfile
        self.keyfile = keyfile
        self.running = False

        self.db = DatabaseManager(db_path)
        self.global_lock = threading.Lock()  # Unit 5: 保護 online_sessions 與 rooms 字典的全域鎖
        self.online_sessions = {}            # {username: ClientSession}
        self.rooms = {}                      # {room_id: GameRoom}
        self._room_seq = 1
        self.character_pool = discover_character_files()
        print(f"[角色資源] 已載入角色圖片池：{self.character_pool}")

        # Unit 7: 初始化伺服器端 TLS 安全環境 (SSLContext)
        self.ssl_context = self._create_ssl_context()

    def _create_ssl_context(self) -> ssl.SSLContext:
        """載入 OpenSSL 產生的 X.509 數位憑證與私鑰，建立 TLS 伺服器安全環境（Unit 7）。"""
        if not (os.path.exists(self.certfile) and os.path.exists(self.keyfile)):
            raise FileNotFoundError(
                f"找不到憑證檔案 {self.certfile} 或 {self.keyfile}！\n"
                "請先執行 OpenSSL 指令產生憑證：\n"
                "openssl req -newkey rsa:2048 -nodes -keyout server.key -x509 -days 365 -out server.cer -config ssl.conf"
            )
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)                       # 建立專用伺服器端 TLS Context
        ctx.load_cert_chain(certfile=self.certfile, keyfile=self.keyfile)   # 載入伺服器公開憑證與私密金鑰
        return ctx                                                          # 回傳設定完成的 TLS 環境物件

    # -------------------- Unit 6: UDP 區網探索背景執行緒 --------------------
    def _udp_discovery_loop(self):
        """背景 Daemon 執行緒：監聽區網 UDP 廣播探索請求並回傳伺服器資訊（Unit 6）。"""
        udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)         # 建立 IPv4 + UDP 非連線導向 Socket
        udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)      # 允許重複使用 UDP 埠號，避免重啟失敗
        udp_sock.bind(("", self.udp_port))                                  # 綁定本機所有介面與 UDP 探索埠 (55556)
        udp_sock.settimeout(1.0)                                            # 設定 1 秒逾時，讓伺服器關閉時能優雅跳出迴圈
        print(f"[UDP Discovery] 已啟動區網探索監聽於 UDP Port {self.udp_port}")

        while self.running:
            try:
                data, client_addr = udp_sock.recvfrom(1024)                 # 接收 UDP 封包，同時取得發送端 (IP, Port)
            except (socket.timeout, TimeoutError):
                continue                                                    # 1 秒無探索封包則重回迴圈檢查 self.running
            except OSError:
                break

            try:
                msg = json.loads(data.decode("utf-8"))                      # 解碼收到的 UDP JSON 探索請求
                if msg.get("magic") == UDP_MAGIC_DISCOVER:                  # 確認為本遊戲專用的區網探索封包
                    with self.global_lock:                                  # 上鎖讀取目前房間數與線上人數
                        rooms_count = len(self.rooms)
                        online_count = len(self.online_sessions)
                    offer = {
                        "type": "UDP_OFFER",
                        "server_name": f"Schicksal ({socket.gethostname()})",
                        "tcp_port": self.tcp_port,
                        "rooms_count": rooms_count,
                        "online_count": online_count,
                    }
                    reply_bytes = json.dumps(offer, ensure_ascii=False).encode("utf-8")
                    udp_sock.sendto(reply_bytes, client_addr)               # 直接透過 sendto 將伺服器資訊單播回傳給該 Client
            except Exception:
                continue                                                    # 忽略非本系統的雜訊 UDP 封包

        udp_sock.close()                                                    # 伺服器停止時關閉 UDP Socket 釋放資源

    # -------------------- Unit 1/2/5/7: 主 TCP + TLS 監聽迴圈 --------------------
    def start(self):
        """啟動多協定伺服器：背景跑 UDP 探索，主執行緒監聽 TCP 並以 TLS 封裝後衍生子執行緒。"""
        self.running = True

        # Unit 5 & 6: 啟動 UDP 探索 Daemon 執行緒（隨主程式結束而自動關閉）
        udp_thread = threading.Thread(target=self._udp_discovery_loop, name="UDPDiscovery", daemon=True)
        udp_thread.start()

        # Unit 2: 建立標準 IPv4 TCP 監聽 Socket
        srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)        # 建立 IPv4 (AF_INET) + TCP (SOCK_STREAM) Socket
        srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)      # Unit 2: 啟用埠號重用，解決 TIME_WAIT 重啟錯誤
        srv_sock.bind((self.host, self.tcp_port))                           # 綁定本機介面與遊戲主埠 (55555)
        srv_sock.listen(16)                                                 # 進入監聽狀態，等待佇列上限設為 16
        srv_sock.settimeout(1.0)                                            # 設定 1 秒 accept 逾時，確保 Ctrl+C 可立即中斷

        local_ip = self._get_lan_ip()
        print("=" * 60)
        print(f"[Schicksal Server] 啟動成功！")
        print(f"  本機/區網 IP : {local_ip}")
        print(f"  TCP TLS 埠號 : {self.tcp_port}")
        print(f"  UDP 探索埠號 : {self.udp_port}")
        print("=" * 60)

        try:
            while self.running:
                try:
                    raw_conn, addr = srv_sock.accept()                      # 主執行緒迎賓：等待新 Client 完成 TCP 三向交握
                except (socket.timeout, TimeoutError):
                    continue                                                # 每秒醒來檢查是否要關閉伺服器

                # Unit 5: 衍生獨立子執行緒處理該 Client（內含 TLS 交握與後續所有互動，避免阻塞主 accept）
                t = threading.Thread(
                    target=self._handle_client,
                    args=(raw_conn, addr),
                    name=f"Client-{addr[0]}:{addr[1]}",
                    daemon=True,
                )
                t.start()                                                   # 啟動子執行緒；主執行緒立即回頭繼續 accept
        except KeyboardInterrupt:
            print("\n[Server] 收到中斷訊號，正在安全關閉伺服器...")
        finally:
            self.running = False
            srv_sock.close()                                                # 關閉主監聽 Socket 釋放連接埠

    @staticmethod
    def _get_lan_ip() -> str:
        """取得目前主機對外或區域網路的 IPv4 位址，方便顯示給使用者。"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except OSError:
            return "127.0.0.1"

    # -------------------- Unit 3/5/7: 單一 Client 子執行緒生命週期 --------------------
    def _handle_client(self, raw_conn: socket.socket, addr: tuple):
        """子執行緒主函式：升級為 SSLSocket → 依狀態機接收處理封包 → 異常斷線清理。"""
        ssl_conn = None
        session = None
        try:
            raw_conn.settimeout(5.0)                                        # 限制 TLS 交握最多 5 秒，防止惡意空連線佔用執行緒
            # Unit 7: 將傳統 TCP Socket 包裝升級為具備自動加解密能力的伺服器端 SSLSocket
            ssl_conn = self.ssl_context.wrap_socket(raw_conn, server_side=True)
            ssl_conn.settimeout(1.0)                                        # 交握後改為 1 秒逾時，供 recv 迴圈定期巡檢心跳
            session = ClientSession(ssl_conn, addr)
            print(f"[連線建立] {addr} 已完成 TLS 加密交握（活躍執行緒數：{threading.active_count()}）")

            while self.running and session.state != STATE_DISCONNECT:
                # Unit 2 & 3: 透過 4-Byte 標頭精準讀取一筆 JSON 封包，並同步檢查是否心跳逾時
                msg = recv_message_blocking(ssl_conn, get_last_seen=lambda: session.last_seen)
                if msg is None:                                             # 對方主動關閉連線 (recv 回傳 b'')
                    break
                session.last_seen = time.time()                             # 收到任何有效封包皆刷新存活時間戳
                self._dispatch_message(session, msg)                        # 依據狀態機分派處理指令

        except TimeoutError:
            print(f"[心跳逾時] {addr} ({session.username if session else '未登入'}) 超過 {HEARTBEAT_TIMEOUT} 秒無回應，判定異常斷線")
        except ssl.SSLError as e:
            print(f"[TLS 錯誤] {addr} 安全交握或傳輸異常：{e}")
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, OSError):
            print(f"[連線中斷] {addr} ({session.username if session else '未登入'}) 非正常中斷連線")
        except Exception as e:
            print(f"[未知錯誤] {addr} 處理封包時發生例外：{e}")
        finally:
            if session:
                self._cleanup_disconnect(session)                           # 執行斷線清理（移出大廳／對戰淘汰結算）
            target_sock = ssl_conn if ssl_conn else raw_conn
            try:
                target_sock.close()                                         # 釋放該客戶端專屬 Socket 資源
            except OSError:
                pass
            print(f"[連線結束] {addr} 資源已釋放")

    # -------------------- Unit 3: 狀態機指令分派器 --------------------
    def _dispatch_message(self, session: ClientSession, msg: dict):
        """依據連線當前狀態機（AUTH / LOBBY / IN_GAME）驗證並分派指令。"""
        msg_type = msg.get("type", "")

        # 心跳保活封包：所有狀態皆允許接收並立即回覆 PONG
        if msg_type == "HEARTBEAT_PING":
            session.send({"type": "HEARTBEAT_PONG", "ts": msg.get("ts", time.time())})
            return

        if msg_type == "QUIT":
            session.state = STATE_DISCONNECT
            return

        # 狀態一：AUTH（尚未登入前只允許註冊或登入）
        if session.state == STATE_AUTH:
            if msg_type == "AUTH_REGISTER":
                self._handle_register(session, msg)
            elif msg_type == "AUTH_LOGIN":
                self._handle_login(session, msg)
            else:
                session.send({"type": "ERROR", "message": "請先完成登入認證"})
            return

        # 狀態二：LOBBY（登入後，尚未開始對戰）
        if session.state == STATE_LOBBY:
            if msg_type == "ROOM_LIST":
                self._send_room_list(session)
            elif msg_type == "ROOM_CREATE":
                self._handle_room_create(session, msg)
            elif msg_type == "ROOM_JOIN":
                self._handle_room_join(session, msg)
            elif msg_type == "ROOM_LEAVE":
                self._handle_room_leave(session)
            elif msg_type == "CHAT_MSG":
                self._handle_chat(session, msg)
            else:
                session.send({"type": "ERROR", "message": f"大廳狀態不支援指令：{msg_type}"})
            return

        # 狀態三：IN_GAME（對戰進行中：回合制操作＋隨機制即時聊天並行）
        if session.state == STATE_IN_GAME:
            if msg_type == "USE_ITEM":
                self._handle_use_item(session, msg)
            elif msg_type == "SHOOT":
                self._handle_shoot(session, msg)
            elif msg_type == "CHAT_MSG":
                self._handle_chat(session, msg)
            elif msg_type == "ROOM_LEAVE":
                self._handle_room_leave(session)
            else:
                session.send({"type": "ERROR", "message": f"對戰狀態不支援指令：{msg_type}"})

    # -------------------- 帳號認證處理 --------------------
    def _handle_register(self, session: ClientSession, msg: dict):
        """處理玩家帳號註冊請求。"""
        ok, text = self.db.register(msg.get("username", ""), msg.get("password", ""))
        session.send({"type": "AUTH_RES", "action": "REGISTER", "ok": ok, "message": text})

    def _handle_login(self, session: ClientSession, msg: dict):
        """處理玩家登入驗證、防重複登入，成功後切換狀態機至 LOBBY。"""
        username = msg.get("username", "").strip()
        password = msg.get("password", "")
        ok, result = self.db.authenticate(username, password)
        if not ok:
            session.send({"type": "AUTH_RES", "action": "LOGIN", "ok": False, "message": result})
            return

        with self.global_lock:  # Unit 5: 上鎖檢查並登記線上帳號，避免重複登入競爭
            if username in self.online_sessions:
                session.send({"type": "AUTH_RES", "action": "LOGIN", "ok": False, "message": "此帳號已在其他地方登入"})
                return
            session.username = username
            session.state = STATE_LOBBY
            self.online_sessions[username] = session

        print(f"[登入成功] 玩家 {username} 進入大廳")
        session.send({
            "type": "AUTH_RES",
            "action": "LOGIN",
            "ok": True,
            "username": username,
            "stats": result,
            "message": f"歡迎回來，{username}！",
        })
        self._send_room_list(session)

    # -------------------- 多房間配對與聊天處理 --------------------
    def _get_rooms_snapshot(self) -> list:
        """取得目前所有房間的摘要清單（需在 global_lock 保護下或由外部安全呼叫）。"""
        summaries = []
        for room in self.rooms.values():
            with room.lock:
                summaries.append(room.summary())
        return summaries

    def _send_room_list(self, session: ClientSession):
        """回傳大廳所有房間狀態給指定玩家。"""
        with self.global_lock:
            rooms_data = self._get_rooms_snapshot()
        session.send({"type": "ROOM_LIST_RES", "rooms": rooms_data})

    def _broadcast_room_list_to_lobby(self):
        """當房間狀態變動時，主動推播最新房間清單給所有在大廳且未入房的玩家。"""
        with self.global_lock:
            rooms_data = self._get_rooms_snapshot()
            targets = [s for s in self.online_sessions.values() if s.state == STATE_LOBBY and s.room_id is None]
        payload = {"type": "ROOM_LIST_RES", "rooms": rooms_data}
        for s in targets:
            s.send(payload)

    def _broadcast_to_room(self, room: GameRoom, payload: dict, exclude: str = None):
        """將封包廣播給指定房間內的所有玩家。"""
        with self.global_lock:
            targets = [
                self.online_sessions[p]
                for p in room.players
                if p != exclude and p in self.online_sessions
            ]
        for s in targets:
            s.send(payload)

    def _handle_room_create(self, session: ClientSession, msg: dict):
        """建立新房間（支援 2~4 人）並將房主自動加入，同時隨機分配不重複角色。"""
        if session.room_id is not None:
            session.send({"type": "ERROR", "message": "你目前已在房間中"})
            return
        room_name = msg.get("room_name", "").strip() or f"{session.username} 的命運賭桌"
        max_players = int(msg.get("max_players", 2))
        max_players = max(2, min(4, max_players))
        self.character_pool = discover_character_files()

        with self.global_lock:
            room_id = f"R{self._room_seq:03d}"
            self._room_seq += 1
            room = GameRoom(room_id, room_name, session.username, max_players)
            room.players.append(session.username)
            room.assign_character(session.username, self.character_pool)
            self.rooms[room_id] = room
            session.room_id = room_id
            room_info = room.summary()

        print(f"[建立房間] {room_id} ({room_name}, 上限 {max_players} 人) by {session.username} | 角色: {room_info['characters']}")
        session.send({"type": "ROOM_UPDATE", "room": room_info, "message": f"房間建立成功！尚缺 {room_info['missing_count']} 人即可開局"})
        self._broadcast_room_list_to_lobby()

    def _handle_room_join(self, session: ClientSession, msg: dict):
        """加入指定等待中的房間並隨機分配不重複角色；若人數達標則自動發起 GAME_START 開局。"""
        if session.room_id is not None:
            session.send({"type": "ERROR", "message": "你目前已在房間中"})
            return
        room_id = msg.get("room_id", "")
        with self.global_lock:
            room = self.rooms.get(room_id)
        if not room:
            session.send({"type": "ERROR", "message": "找不到該房間，可能已被關閉"})
            return

        should_start = False
        pool = discover_character_files()
        with room.lock:
            if room.status != "WAITING":
                session.send({"type": "ERROR", "message": "該房間已經開始對戰"})
                return
            if len(room.players) >= room.max_players:
                session.send({"type": "ERROR", "message": "該房間人數已滿"})
                return
            room.players.append(session.username)
            room.assign_character(session.username, pool)
            session.room_id = room_id
            room_info = room.summary()
            if len(room.players) == room.max_players:
                should_start = True
                game_state = room.start_game()

        self._broadcast_to_room(
            room,
            {"type": "ROOM_UPDATE", "room": room_info, "message": f"{session.username} 加入房間！尚缺 {room_info['missing_count']} 人"},
        )

        if should_start:
            # 將房內所有玩家狀態機切換至 IN_GAME 並廣播開局資訊
            with self.global_lock:
                for p in room.players:
                    if p in self.online_sessions:
                        self.online_sessions[p].state = STATE_IN_GAME
            print(f"[對戰開始] 房間 {room_id} 成員：{room.players} | 角色：{room.characters}")
            self._broadcast_to_room(room, {"type": "GAME_START", "state": game_state})

        self._broadcast_room_list_to_lobby()

    def _handle_room_leave(self, session: ClientSession):
        """玩家主動離開等待中的房間，或於對戰中中途投降離開。"""
        if not session.room_id:
            return
        self._remove_player_from_room(session, is_abnormal=False)
        session.state = STATE_LOBBY
        session.send({"type": "LEFT_ROOM", "message": "已返回遊戲大廳"})
        self._send_room_list(session)

    def _handle_chat(self, session: ClientSession, msg: dict):
        """隨機制即時聊天室：不限回合，隨時將文字訊息轉送給同房所有成員。"""
        text = msg.get("text", "").strip()
        if not text or not session.room_id:
            return
        with self.global_lock:
            room = self.rooms.get(session.room_id)
        if not room:
            return
        chat_payload = {
            "type": "CHAT_MSG",
            "sender": session.username,
            "text": text[:120],
            "timestamp": datetime.now().strftime("%H:%M:%S"),
        }
        self._broadcast_to_room(room, chat_payload)

    # -------------------- 回合制遊戲操作處理 --------------------
    def _handle_use_item(self, session: ClientSession, msg: dict):
        """處理道具使用指令；若為放大鏡則私密回傳透視結果給本人，公開事件給全員。"""
        with self.global_lock:
            room = self.rooms.get(session.room_id)
        if not room:
            return

        with room.lock:
            ok, err, private_msg, public_text, _ = room.use_item(
                session.username, msg.get("item_id", ""), msg.get("target_id")
            )
            if not ok:
                session.send({"type": "ERROR", "message": err})
                return
            state_snapshot = room.build_game_state(public_text)

        # 若有私密訊息（例如放大鏡透視），僅透過此玩家的 TLS 加密通道單獨回傳
        if private_msg:
            session.send(private_msg)

        # 對全房廣播道具發動事件與最新公開狀態
        self._broadcast_to_room(
            room,
            {
                "type": "ITEM_BROADCAST",
                "user": session.username,
                "item_id": msg.get("item_id", ""),
                "message": public_text,
                "state": state_snapshot,
            },
        )

    def _handle_shoot(self, session: ClientSession, msg: dict):
        """處理開槍射擊指令，廣播結果；若分出勝負則寫入資料庫並結算。"""
        with self.global_lock:
            room = self.rooms.get(session.room_id)
        if not room:
            return

        with room.lock:
            ok, err, result_payload, winner = room.shoot(session.username, msg.get("target_id", ""))
            if not ok:
                session.send({"type": "ERROR", "message": err})
                return
            players_snapshot = list(room.players)

        self._broadcast_to_room(room, result_payload)

        if winner:
            self._settle_game(room, winner, players_snapshot, reason=f"{winner} 成為最後生還者，贏得命運之戰！")

    def _settle_game(self, room: GameRoom, winner: str, players_snapshot: list, reason: str):
        """寫入 SQLite 勝負紀錄，廣播 GAME_OVER 並將存活成員退回大廳狀態。"""
        losers = [p for p in players_snapshot if p != winner]
        self.db.record_match(winner, losers)

        print(f"[對戰結算] 房間 {room.room_id} 勝者：{winner}｜{reason}")
        with self.global_lock:
            sessions_in_room = [self.online_sessions[p] for p in list(room.players) if p in self.online_sessions]
            # 清除該房間並將玩家狀態重置為大廳
            self.rooms.pop(room.room_id, None)
            for s in sessions_in_room:
                s.room_id = None
                s.state = STATE_LOBBY

        for s in sessions_in_room:
            s.send({
                "type": "GAME_OVER",
                "winner": winner,
                "reason": reason,
                "stats": self.db.get_stats(s.username),
            })
        self._broadcast_room_list_to_lobby()

    # -------------------- 異常斷線偵測與清理 --------------------
    def _remove_player_from_room(self, session: ClientSession, is_abnormal: bool):
        """將離線或退房的玩家移出房間；若正在對戰中則標記淘汰、換人或直接觸發結算。"""
        room_id = session.room_id
        session.room_id = None
        if not room_id:
            return

        with self.global_lock:
            room = self.rooms.get(room_id)
        if not room:
            return

        winner = None
        players_snapshot = []
        room_empty = False
        was_playing = False
        disconnect_msg = ""
        updated_state = None
        updated_room_info = None

        with room.lock:
            if session.username not in room.players:
                return
            was_playing = (room.status == "PLAYING")
            players_snapshot = list(room.players)

            if was_playing:
                was_my_turn = (room.current_turn_player() == session.username)
                room.alive[session.username] = False
                room.hp[session.username] = 0
                room.players.remove(session.username)
                room.characters.pop(session.username, None)
                tag = "異常斷線" if is_abnormal else "主動離場"
                disconnect_msg = f"玩家 {session.username} {tag}，已判定淘汰！"

                survivors = room.alive_players()
                if len(survivors) <= 1:
                    winner = survivors[0] if survivors else None
                else:
                    if was_my_turn:
                        room.turn_index = room.turn_index % len(room.players)
                        if not room.alive.get(room.current_turn_player(), False):
                            room._advance_turn()
                    updated_state = room.build_game_state(disconnect_msg)
            else:
                room.players.remove(session.username)
                room.characters.pop(session.username, None)
                if not room.players:
                    room_empty = True
                else:
                    if room.host == session.username:
                        room.host = room.players[0]
                    updated_room_info = room.summary()

        if room_empty:
            with self.global_lock:
                self.rooms.pop(room_id, None)
            self._broadcast_room_list_to_lobby()
            return

        if was_playing:
            self._broadcast_to_room(
                room,
                {
                    "type": "PLAYER_DISCONNECT",
                    "username": session.username,
                    "message": disconnect_msg,
                    "state": updated_state,
                },
            )
            if winner:
                self._settle_game(room, winner, players_snapshot, reason=f"{disconnect_msg} {winner} 獲勝！")
        elif updated_room_info:
            self._broadcast_to_room(
                room,
                {
                    "type": "ROOM_UPDATE",
                    "room": updated_room_info,
                    "message": f"{session.username} 離開了房間（尚缺 {updated_room_info['missing_count']} 人）",
                },
            )
            self._broadcast_room_list_to_lobby()

    def _cleanup_disconnect(self, session: ClientSession):
        """玩家斷線總清理：移出線上清單並觸發房間斷線容錯。"""
        username = session.username
        if username:
            with self.global_lock:
                if self.online_sessions.get(username) is session:
                    del self.online_sessions[username]
            self._remove_player_from_room(session, is_abnormal=(session.state != STATE_DISCONNECT))
        session.state = STATE_DISCONNECT


if __name__ == "__main__":
    server = SchicksalServer()
    server.start()