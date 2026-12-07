"""
protocol.py - Schicksal（命運）共用通訊協定與封包拆裝模組
對應課程技術：
- Unit 2：struct 二進位資料封裝、網路位元組序 (!I) 防 TCP 黏包／拆包
- Unit 3：連線狀態機常數與心跳保活參數
- Unit 6：TCP 主遊戲埠與 UDP 區網探索埠定義
"""

import json
import os
import socket
import ssl
import struct
import time

# ==================== 網路與協定常數 ====================
TCP_PORT = 55555                  # 主遊戲安全連線埠（TCP + SSL/TLS）
UDP_PORT = 55556                  # 區域網路伺服器自動探索埠（UDP Broadcast）
UDP_MAGIC_DISCOVER = "DISCOVER_SCHICKSAL_V1"  # UDP 探索識別密語

HEADER_FORMAT = "!I"              # Unit 2: '!' 代表網路位元組序(Big-Endian, 無對齊補位)，'I' 代表 4-Byte 無號整數
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)  # 標頭固定長度 = 4 Bytes
MAX_PAYLOAD_SIZE = 1024 * 1024    # 單一封包最大允許 1 MB，防止惡意超大封包造成記憶體溢位

# Unit 3: 心跳保活機制參數（借鏡 POP3 NOOP 思維偵測異常斷線）
HEARTBEAT_INTERVAL = 5.0          # Client 每隔 5 秒發送一次 HEARTBEAT_PING
HEARTBEAT_TIMEOUT = 15.0          # 超過 15 秒未收到對端回應即判定為異常斷線

# Unit 3: 連線狀態機定義（防止未認證或錯誤階段越權發送指令）
STATE_AUTH = "AUTH"               # 認證階段：僅允許註冊與登入
STATE_LOBBY = "LOBBY"             # 大廳階段：允許查詢、建立、加入與離開房間
STATE_IN_GAME = "IN_GAME"         # 對戰階段：允許道具、射擊與即時聊天
STATE_DISCONNECT = "DISCONNECT"   # 斷線收尾階段

# ==================== 遊戲道具與規則常數 ====================
MAX_HP = 4                        # 每位玩家初始與上限血量
MAX_ITEMS = 4                     # 每位玩家最多可同時持有的道具數量

ITEM_INFO = {
    "MAGNIFIER": ("放大鏡", "透視下一發子彈為實彈或空包彈（僅自己可見）"),
    "HANDCUFFS": ("手銬", "指定一名對手，強制跳過其下一個回合"),
    "SAW":       ("RPG", "使本回合實彈傷害加倍（扣除 2 點血量）"),
    "DRINK":     ("飲料", "直接退除當前膛內子彈並向全場公開其類型"),
    "CIGARETTE": ("香菸", "回復自己 1 點生命值（不超過上限）"),
}
ALL_ITEMS = list(ITEM_INFO.keys())

# ==================== 角色圖片資源設定 ====================
CHARACTER_DIR = "characters"      # 建議將所有角色 PNG 放入此資料夾（例如 characters/BlondeFemale.png）
DEFAULT_CHARACTERS = ["BlondeFemale.png"]  # 若資料夾尚未建立時的預設後備清單


def discover_character_files(base_dir: str = None) -> list:
    """
    自動掃描角色圖片資料夾（預設為 characters/）內的所有 .png 檔。
    若資料夾不存在或為空，則回退檢查專案根目錄與 DEFAULT_CHARACTERS。
    """
    if base_dir is None:
        base_dir = os.path.dirname(os.path.abspath(__file__))

    char_folder = os.path.join(base_dir, CHARACTER_DIR)
    if os.path.isdir(char_folder):
        files = sorted(
            f for f in os.listdir(char_folder)
            if f.lower().endswith(".png") and not f.startswith(".")
        )
        if files:
            return files

    # 若尚未建立 characters/ 資料夾，檢查預設圖檔是否存在於同層目錄
    fallback = [f for f in DEFAULT_CHARACTERS if os.path.exists(os.path.join(base_dir, f))]
    return fallback if fallback else list(DEFAULT_CHARACTERS)


# ==================== Unit 2: 封包打包與拆包核心函式 ====================
def pack_message(msg_dict: dict) -> bytes:
    """將 Python 字典序列化為 [4-Byte Big-Endian 長度標頭] + [UTF-8 JSON 本體]。"""
    payload = json.dumps(msg_dict, ensure_ascii=False).encode("utf-8")  # 將字典轉為 JSON 字串後編碼成 UTF-8 位元組
    header = struct.pack(HEADER_FORMAT, len(payload))                   # 用 !I (網路位元組序) 打包 4-Byte 長度標頭
    return header + payload                                             # 拼接標頭與本體，徹底界定 TCP 封包邊界


def send_message_blocking(sock: socket.socket, msg_dict: dict) -> None:
    """Server 端阻塞式傳送完整封包（使用 sendall 確保所有位元組皆寫入核心緩衝區）。"""
    packet = pack_message(msg_dict)                                     # 先打包成 [4-Byte 標頭 + JSON]
    sock.sendall(packet)                                                # sendall 會在底層迴圈傳送直到全部位元組送完


def recv_exact_blocking(sock: socket.socket, n: int, get_last_seen=None) -> bytes:
    """
    Server 端精準讀取固定長度 n Bytes，解決 TCP 串流拆包問題；
    搭配 Socket 1 秒 timeout，在等待期間持續檢查是否發生心跳逾時。
    """
    buf = bytearray()                                                   # 建立可變位元組緩衝區來累積收到的片段
    while len(buf) < n:                                                 # 只要還沒收滿目標 n Bytes 就繼續讀
        try:
            chunk = sock.recv(n - len(buf))                             # 只向作業系統請求「還缺的位元組數」避免多讀
            if not chunk:                                               # 若 recv 回傳空位元組 b''，代表對方已正常或異常關閉連線
                return b""                                              # 回傳空值通知上層觸發斷線清理流程
            buf.extend(chunk)                                           # 將本次收到的片段拼接到緩衝區尾端
        except (socket.timeout, TimeoutError):                          # 觸發 1 秒逾時喚醒（正常現象，用來定期巡檢心跳）
            if get_last_seen and (time.time() - get_last_seen() > HEARTBEAT_TIMEOUT):
                raise TimeoutError("Heartbeat timeout")                 # 超過 15 秒沒收到心跳，主動拋出逾時例外中止連線
            continue                                                    # 尚未逾時，繼續回到迴圈等待資料抵達
    return bytes(buf)                                                   # 收滿 n Bytes 後轉回不可變 bytes 回傳


def recv_message_blocking(sock: socket.socket, get_last_seen=None):
    """Server 端阻塞式讀取單一完整 JSON 封包（兩階段：先讀 4-Byte 長度，再讀對應本體）。"""
    header = recv_exact_blocking(sock, HEADER_SIZE, get_last_seen)      # 第一階段：精準讀取 4 Bytes 長度標頭
    if not header:                                                      # 若收到空值代表連線中斷
        return None
    (payload_len,) = struct.unpack(HEADER_FORMAT, header)               # 用 !I 解包還原出後方 JSON 本體的位元組長度
    if payload_len == 0 or payload_len > MAX_PAYLOAD_SIZE:              # 檢查長度合法性，防範異常或惡意封包
        raise ValueError(f"Invalid payload length: {payload_len}")
    payload = recv_exact_blocking(sock, payload_len, get_last_seen)     # 第二階段：依據標頭長度精準讀滿 JSON 本體
    if not payload:                                                     # 讀取中途若對方斷線則回傳 None
        return None
    return json.loads(payload.decode("utf-8"))                          # 將 UTF-8 位元組解碼並反序列化回 Python 字典


def extract_messages_from_buffer(recv_buffer: bytearray) -> list:
    """
    Client 端非阻塞模式專用拆包函式：
    從持續累積的 recv_buffer 中切出所有已完整抵達的 JSON 封包，
    同時完美解決「黏包（一次切出多筆）」與「拆包（不足長度則保留待下幀）」。
    """
    messages = []                                                       # 存放本次成功解析出的所有完整封包
    while True:                                                         # 迴圈處理，因單次 recv 可能包含多筆黏在一起的封包
        if len(recv_buffer) < HEADER_SIZE:                              # 若緩衝區連 4-Byte 標頭都還不滿，跳出等下一幀
            break
        (payload_len,) = struct.unpack(HEADER_FORMAT, recv_buffer[:HEADER_SIZE])  # 偷看前 4 Bytes 得知封包總長
        if payload_len > MAX_PAYLOAD_SIZE:                              # 防呆：封包長度異常直接拋錯斷線
            raise ValueError(f"Payload too large: {payload_len}")
        total_len = HEADER_SIZE + payload_len                           # 計算「標頭 + 本體」完整所需總長度
        if len(recv_buffer) < total_len:                                # 發生拆包（資料還沒到齊），先保留緩衝區等下次補齊
            break
        raw_json = bytes(recv_buffer[HEADER_SIZE:total_len])            # 精準切出完整 JSON 本體位元組
        del recv_buffer[:total_len]                                     # 從緩衝區前端移除已處理資料，保留尾端剩餘位元組
        messages.append(json.loads(raw_json.decode("utf-8")))           # 解析成字典並加入回傳清單
    return messages                                                     # 回傳本次所有完整的訊息字典