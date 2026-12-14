"""
client.py - Schicksal（命運）Pygame 圖形化客戶端（含非阻塞 TLS 通訊與 UDP 區網探索）
涵蓋課程單元：
- Unit 2: struct 網路位元組序長度前綴 (!I) 拆包，防止 TCP 黏包／拆包
- Unit 3: 心跳保活 (HEARTBEAT_PING/PONG) 偵測伺服器斷線
- Unit 6: UDP 廣播區網伺服器自動探索 (SO_BROADCAST + recvfrom/sendto)
- Unit 7: Secure Socket (ssl.SSLContext + wrap_socket) 保護帳密與放大鏡私密透視
- Unit 8: Non-blocking Socket + select.select(rlist, wlist, [], 0) 維持 Pygame 60 FPS 不卡死
"""

import array
import json
import math
import os
import select
import socket
import ssl
import sys
import time

import pygame

from protocol import (
    CHARACTER_DIR,
    HEARTBEAT_INTERVAL,
    HEARTBEAT_TIMEOUT,
    ITEM_INFO,
    MAX_HP,
    TCP_PORT,
    UDP_MAGIC_DISCOVER,
    UDP_PORT,
    extract_messages_from_buffer,
    pack_message,
)


# ==============================================================================
# 模組 C1 & C2：非阻塞 TLS 網路通訊與 UDP 區網探索模組
# ==============================================================================
class NetworkClient:
    """管理 UDP 區網伺服器搜尋、SSL/TLS 安全連線，以及 Unit 8 非阻塞 select 收發緩衝。"""

    def __init__(self, certfile: str = "server.cer"):
        self.certfile = certfile
        self.ssl_sock = None
        self.connected = False
        self.recv_buffer = bytearray()     # Unit 2: 累積零碎 TCP 位元組的接收緩衝區
        self.send_buffer = bytearray()     # Unit 8: 非阻塞傳送緩衝區，搭配 select wlist 送出
        self.last_ping_sent = 0.0
        self.last_server_seen = 0.0
        self.disconnect_reason = ""

    # -------------------- Unit 6: UDP 區網自動探索 --------------------
    @staticmethod
    def discover_lan_servers(timeout: float = 1.0) -> list:
        """透過 UDP 廣播搜尋區域網路中所有正在運行的 Schicksal 伺服器（Unit 6）。"""
        found = {}                                                           # 以 (ip, tcp_port) 去重存放搜尋到的伺服器
        udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)          # 建立 IPv4 + UDP Socket
        udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)       # 開啟廣播權限 (SO_BROADCAST)
        udp_sock.settimeout(0.25)                                            # 設定單次接收逾時，方便在總時間內收集多台主機

        req = json.dumps({"magic": UDP_MAGIC_DISCOVER}).encode("utf-8")      # 打包探索請求密語
        try:
            # 同時對全區網廣播與本機迴路發送，確保單機多開測試（即使離線）與跨電腦區網都能搜到
            for target_ip in ("255.255.255.255", "127.0.0.1"):               # 依序嘗試全區網廣播與本機迴路
                try:
                    udp_sock.sendto(req, (target_ip, UDP_PORT))              # 發送 UDP 探索封包至 Server 的 UDP 埠
                except OSError:
                    pass                                                     # 若本機未連區網導致廣播失敗，仍可透過 127.0.0.1 搜尋

            deadline = time.time() + timeout                                 # 設定搜尋截止時間
            while time.time() < deadline:
                try:
                    data, (srv_ip, _) = udp_sock.recvfrom(1024)              # 接收伺服器回傳的 UDP_OFFER 與來源 IP
                    info = json.loads(data.decode("utf-8"))
                    if info.get("type") == "UDP_OFFER":
                        key = (srv_ip, info.get("tcp_port", TCP_PORT))
                        found[key] = {
                            "ip": srv_ip,
                            "port": info.get("tcp_port", TCP_PORT),
                            "name": info.get("server_name", "Schicksal Server"),
                            "rooms": info.get("rooms_count", 0),
                            "online": info.get("online_count", 0),
                        }
                except (socket.timeout, TimeoutError):
                    continue                                                 # 暫無新回應，繼續等待直到 deadline
                except Exception:
                    continue
        finally:
            udp_sock.close()                                                 # 搜尋結束立即釋放 UDP Socket
        return list(found.values())

    # -------------------- Unit 7 & 8: 建立 TLS 安全連線並切換 Non-blocking --------------------
    def connect(self, host: str, port: int) -> tuple:
        """建立 TCP 連線 → 完成 SSL/TLS 加密交握 → 切換為 Non-blocking 模式。"""
        self.close()                                                         # 先確保舊連線已完全清理
        try:
            raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)     # Unit 2: 建立 IPv4 + TCP Socket
            raw_sock.settimeout(4.0)                                         # 連線與 TLS 交握階段給予 4 秒逾時保護

            # Unit 7: 建立客戶端 TLS 安全環境；若本地有 server.cer 則載入驗證，否則採課堂 Lab 測試模式
            if os.path.exists(self.certfile):
                ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=self.certfile)
                ctx.check_hostname = False                                   # 允許動態區網 IP 連線，仍嚴格驗證憑證簽章
            else:
                ctx = ssl._create_unverified_context()                       # 對應 Unit 7 Lab 測試模式（仍享完整 TLS 加密）

            self.ssl_sock = ctx.wrap_socket(raw_sock, server_hostname=host)  # Unit 7: 將 TCP Socket 升級為加密 SSLSocket
            self.ssl_sock.connect((host, port))                              # 發起 TCP 三向交握並自動完成 TLS 四階段交握

            # Unit 8: 交握完成後切換為 Non-blocking 模式，確保後續在 Pygame 60 FPS 主迴圈中零凍結！
            self.ssl_sock.setblocking(False)
            self.connected = True
            self.recv_buffer.clear()
            self.send_buffer.clear()
            now = time.time()
            self.last_ping_sent = now
            self.last_server_seen = now
            self.disconnect_reason = ""
            return True, "TLS 安全連線建立成功！"
        except Exception as e:
            self.close()
            return False, f"連線失敗：{e}"

    def send(self, msg_dict: dict):
        """將封包打包（4-Byte 長度標頭 + JSON）後放入非阻塞傳送緩衝區，並立即嘗試非阻塞送出。"""
        if not self.connected:
            return
        self.send_buffer.extend(pack_message(msg_dict))                      # Unit 2: 加上 !I 標頭後排入待送佇列
        self._flush_send_buffer()                                            # 立即嘗試非阻塞寫出；若暫滿則交由下幀 select wlist 續送

    def _flush_send_buffer(self) -> bool:
        """非阻塞將 send_buffer 資料送入底層 SSLSocket，回傳連線是否仍正常。"""
        if not self.connected or not self.ssl_sock or not self.send_buffer:
            return True
        try:
            sent = self.ssl_sock.send(self.send_buffer)                      # 盡可能將位元組送入核心發送緩衝區
            del self.send_buffer[:sent]                                      # 移除已成功送出的區段
            return True
        except (BlockingIOError, ssl.SSLWantWriteError, ssl.SSLWantReadError):
            return True                                                      # 緩衝區暫滿屬良性通知，留待下一幀 select wlist 續送
        except OSError:
            self._handle_broken("傳送資料失敗，伺服器可能已關閉")
            return False

    # -------------------- Unit 8: Pygame 每幀呼叫之 select() 零等待輪詢 --------------------
    def poll(self) -> list:
        """
        在 Pygame 主迴圈每一幀呼叫（timeout=0 零阻塞）：
        1. 若 send_buffer 有待送資料，利用 select wlist 非阻塞寫出
        2. 檢查 ssl_sock.pending() 與 select rlist 非阻塞讀入並拆解完整 JSON 封包
        3. 定期發送 HEARTBEAT_PING 並檢查伺服器是否心跳逾時
        """
        if not self.connected or not self.ssl_sock:
            return []

        now = time.time()
        # Unit 3: 每隔 5 秒自動排入一次心跳保活封包
        if now - self.last_ping_sent >= HEARTBEAT_INTERVAL:
            self.send({"type": "HEARTBEAT_PING", "ts": now})
            self.last_ping_sent = now

        # Unit 3: 檢查是否超過 15 秒未收到任何伺服器回應
        if now - self.last_server_seen > HEARTBEAT_TIMEOUT:
            self._handle_broken("與伺服器連線逾時（超過 15 秒無心跳回應）")
            return []

        # Unit 8: 組裝 select 觀察名單（僅在有待寫資料時才監控 wlist，避免無謂喚醒）
        rlist = [self.ssl_sock]
        wlist = [self.ssl_sock] if self.send_buffer else []

        try:
            readable, writable, _ = select.select(rlist, wlist, [], 0)       # timeout=0：瞬間回傳絕不阻塞 60 FPS 渲染
        except (OSError, ValueError):
            self._handle_broken("網路介面異常中斷")
            return []

        # 1. 非阻塞寫出待送緩衝區剩餘資料
        if writable and self.send_buffer:
            if not self._flush_send_buffer():
                return []

        # 2. 非阻塞讀取新抵達封包（注意：SSLSocket 內部可能已有解密好的 pending 資料，必須一併檢查）
        if readable or self.ssl_sock.pending() > 0:
            while True:
                try:
                    chunk = self.ssl_sock.recv(4096)                         # 非阻塞讀取最多 4096 Bytes
                    if not chunk:                                            # 收到空位元組 b'' 代表伺服器已關閉連線
                        self._handle_broken("伺服器已關閉連線")
                        return []
                    self.recv_buffer.extend(chunk)                           # 拼接進緩衝區等待拆包
                    self.last_server_seen = time.time()                      # 刷新最後聯絡時間
                except (BlockingIOError, ssl.SSLWantReadError):
                    break                                                    # Unit 8: 目前無更多可讀資料（良性通知），跳出迴圈
                except (ssl.SSLError, ConnectionResetError, OSError):
                    self._handle_broken("與伺服器的加密連線意外中斷")
                    return []

        # 3. 從接收緩衝區切出所有完整的 JSON 封包（解決 TCP 黏包／拆包）
        try:
            messages = extract_messages_from_buffer(self.recv_buffer)
        except Exception as e:
            self._handle_broken(f"封包格式解析錯誤：{e}")
            return []

        # 過濾掉底層心跳回應，其餘交給遊戲 UI 層處理
        return [m for m in messages if m.get("type") != "HEARTBEAT_PONG"]

    def _handle_broken(self, reason: str):
        """記錄異常斷線原因並關閉本地 Socket。"""
        self.disconnect_reason = reason
        self.close()

    def close(self):
        """安全關閉加密 Socket 並重設狀態。"""
        self.connected = False
        if self.ssl_sock:
            try:
                self.ssl_sock.close()
            except OSError:
                pass
            self.ssl_sock = None
        self.recv_buffer.clear()
        self.send_buffer.clear()


# ==============================================================================
# 模組 C4 輔助：免外部檔案的程式合成音效與基礎 UI 元件
# ==============================================================================
class SoundManager:
    """以數學波形即時合成槍聲、空包彈喀嚓聲、道具音效與提示音，無須外部 .wav 檔即可播放。"""

    def __init__(self):
        self.enabled = False
        self.sounds = {}
        try:
            pygame.mixer.init(frequency=22050, size=-16, channels=1, buffer=512)
            base_dir = os.path.dirname(os.path.abspath(__file__))     # 取得 client.py 所在目錄
            live_path = os.path.join(base_dir, "sounds", "shoot_live.wav")    # 實彈音效檔路徑
            blank_path = os.path.join(base_dir, "sounds", "shoot_blank.wav")  # 空包彈音效檔路徑
            rpg_path = os.path.join(base_dir, "sounds", "shoot_rpg.wav")      # RPG 爆炸音效檔路徑
            if os.path.isfile(rpg_path):
                self.sounds["RPG"] = pygame.mixer.Sound(rpg_path)             # 載入 RPG 專屬爆炸聲

            self.sounds["LIVE"] = pygame.mixer.Sound(live_path) if os.path.isfile(live_path) else self._make_bang()     # 有檔案就載入真實槍聲，否則用預設合成音
            self.sounds["BLANK"] = pygame.mixer.Sound(blank_path) if os.path.isfile(blank_path) else self._make_click() # 有檔案就載入空包彈聲，否則用預設喀嚓聲
            self.sounds["ITEM"] = self._make_tone(660, 0.12, 0.35)
            self.sounds["RELOAD"] = self._make_tone(320, 0.18, 0.35)
            self.sounds["CHAT"] = self._make_tone(880, 0.06, 0.18)
            self.enabled = True
        except Exception:
            self.enabled = False

    @staticmethod
    def _make_tone(freq: float, duration: float, vol: float):
        sr = 22050
        n = int(sr * duration)
        buf = array.array("h", [0] * n)
        for i in range(n):
            env = max(0.0, 1.0 - i / n)
            buf[i] = int(32767 * vol * env * math.sin(2 * math.pi * freq * i / sr))
        return pygame.mixer.Sound(buffer=buf.tobytes())

    @staticmethod
    def _make_bang():
        sr = 22050
        n = int(sr * 0.28)
        buf = array.array("h", [0] * n)
        seed = 12345
        for i in range(n):
            seed = (seed * 1103515245 + 12345) & 0x7FFFFFFF
            noise = (seed / 0x7FFFFFFF) * 2.0 - 1.0
            env = math.exp(-i / (sr * 0.055))
            low = math.sin(2 * math.pi * 85 * i / sr)
            buf[i] = int(32767 * 0.65 * env * (0.65 * noise + 0.35 * low))
        return pygame.mixer.Sound(buffer=buf.tobytes())

    @staticmethod
    def _make_click():
        sr = 22050
        n = int(sr * 0.07)
        buf = array.array("h", [0] * n)
        for i in range(n):
            env = math.exp(-i / (sr * 0.012))
            buf[i] = int(32767 * 0.45 * env * math.sin(2 * math.pi * 1400 * i / sr))
        return pygame.mixer.Sound(buffer=buf.tobytes())

    def play(self, name: str):
        if self.enabled and name in self.sounds:
            self.sounds[name].play()


class Button:
    """Pygame 簡易圓角互動按鈕元件。"""

    def __init__(self, rect, text, color=(44, 82, 130), hover=(66, 115, 175), text_color=(245, 248, 252)):
        self.rect = pygame.Rect(rect)
        self.text = text
        self.color = color
        self.hover = hover
        self.text_color = text_color
        self.enabled = True

    def draw(self, surf, font, mouse_pos):
        bg = (70, 76, 88) if not self.enabled else (self.hover if self.rect.collidepoint(mouse_pos) else self.color)
        pygame.draw.rect(surf, bg, self.rect, border_radius=8)
        pygame.draw.rect(surf, (130, 150, 180) if self.enabled else (95, 100, 110), self.rect, 1, border_radius=8)
        lbl = font.render(self.text, True, self.text_color if self.enabled else (160, 165, 175))
        surf.blit(lbl, lbl.get_rect(center=self.rect.center))

    def clicked(self, pos) -> bool:
        return self.enabled and self.rect.collidepoint(pos)


def _get_clipboard_text() -> str:
    """讀取系統剪貼簿文字（使用內建 tkinter 完整支援中英文，並以 pygame.scrap 作為備援）。"""
    try:
        import tkinter as tk
        root = tk.Tk()
        root.withdraw()
        text = root.clipboard_get()
        root.destroy()
        return text
    except Exception:
        pass
    try:
        if not pygame.scrap.get_init():
            pygame.scrap.init()
        raw = pygame.scrap.get(pygame.SCRAP_TEXT)
        if raw:
            return raw.decode("utf-8", errors="ignore").rstrip("\x00")
    except Exception:
        pass
    return ""


class TextInput:
    """支援中英文輸入法 (pygame.TEXTINPUT)、Ctrl+V 貼上、Ctrl+A 全選與密碼遮罩的文字輸入框。"""

    def __init__(self, rect, placeholder="", password=False, max_len=32, initial=""):
        self.rect = pygame.Rect(rect)
        self.placeholder = placeholder
        self.password = password
        self.max_len = max_len
        self.text = initial
        self.active = False
        self.selected_all = False

    def handle_event(self, event) -> bool:
        """處理點擊、文字輸入、Ctrl+A 全選、Ctrl+V 貼上與退格鍵；若按下 Enter 則回傳 True。"""
        if event.type == pygame.MOUSEBUTTONDOWN:
            self.active = self.rect.collidepoint(event.pos)
            self.selected_all = False
        elif self.active and event.type == pygame.TEXTINPUT:
            if self.selected_all:
                self.text = ""
                self.selected_all = False
            if len(self.text) + len(event.text) <= self.max_len:
                self.text += event.text
        elif self.active and event.type == pygame.KEYDOWN:
            is_ctrl = bool(event.mod & (pygame.KMOD_CTRL | pygame.KMOD_META))

            # Ctrl + A：全選目前文字
            if is_ctrl and event.key == pygame.K_a:
                self.selected_all = bool(self.text)
            # Ctrl + V：貼上剪貼簿內容（自動去除換行並依 max_len 截斷）
            elif is_ctrl and event.key == pygame.K_v:
                clip = _get_clipboard_text().replace("\r", "").replace("\n", "")
                if clip:
                    if self.selected_all:
                        self.text = clip[:self.max_len]
                        self.selected_all = False
                    else:
                        remain = self.max_len - len(self.text)
                        if remain > 0:
                            self.text += clip[:remain]
            elif event.key in (pygame.K_BACKSPACE, pygame.K_DELETE):
                if self.selected_all:
                    self.text = ""
                    self.selected_all = False
                elif event.key == pygame.K_BACKSPACE:
                    self.text = self.text[:-1]
            elif event.key == pygame.K_RETURN:
                self.selected_all = False
                return True
        return False

    def draw(self, surf, font):
        border = (212, 175, 55) if self.active else (82, 96, 118)
        pygame.draw.rect(surf, (24, 30, 42), self.rect, border_radius=6)
        pygame.draw.rect(surf, border, self.rect, 2 if self.active else 1, border_radius=6)
        if self.text:
            shown = "*" * len(self.text) if self.password else self.text
            col = (240, 244, 248)
        else:
            shown = self.placeholder
            col = (120, 130, 148)
        txt_surf = font.render(shown, True, col)
        clip = surf.get_clip()
        surf.set_clip(self.rect.inflate(-12, -4))
        x = self.rect.x + 10
        if txt_surf.get_width() > self.rect.width - 20:
            x = self.rect.right - 10 - txt_surf.get_width()
        # 全選狀態時顯示藍色反白底色
        if self.selected_all and self.text:
            hl_rect = pygame.Rect(x - 2, self.rect.y + 6, txt_surf.get_width() + 4, self.rect.height - 12)
            pygame.draw.rect(surf, (52, 102, 170), hl_rect, border_radius=3)
        surf.blit(txt_surf, (x, self.rect.centery - txt_surf.get_height() // 2))
        surf.set_clip(clip)

    
def draw_translucent_rect(surf, rect, color, alpha=140, border_radius=10):
    """在 Pygame 畫面上繪製支援 Alpha 透明度的圓角矩形區塊。"""
    r = pygame.Rect(rect)                                             # 將傳入的座標轉為 pygame.Rect 物件
    panel = pygame.Surface(r.size, pygame.SRCALPHA)                   # 建立支援透明通道 (SRCALPHA) 的暫存畫布
    pygame.draw.rect(panel, (*color[:3], alpha), panel.get_rect(), border_radius=border_radius)  # 填入半透明顏色與圓角
    surf.blit(panel, r.topleft)                                       # 疊加繪製到主畫面上

class ScrollableTextPanel:
    """支援依像素寬度自動換行、滑鼠滾輪捲動與捲軸拖曳的文字紀錄面板（徹底解決吃字問題）。"""

    def __init__(self, line_height=20, entry_gap=4, max_entries=100):
        self.entries = []
        self.line_height = line_height
        self.entry_gap = entry_gap
        self.max_entries = max_entries
        self.scroll_from_bottom = 0          # 0 代表自動緊貼最新訊息；數值越大代表往歷史上方捲動
        self.max_scroll = 0
        self.panel_rect = pygame.Rect(0, 0, 0, 0)
        self.view_rect = pygame.Rect(0, 0, 0, 0)
        self.thumb_rect = pygame.Rect(0, 0, 0, 0)
        self.dragging = False
        self.drag_start_y = 0
        self.drag_start_scroll = 0

    def add(self, text: str):
        """新增一筆紀錄；若使用者原本停在最底部，會自動捲動顯示最新訊息。"""
        self.entries.append(text)
        if len(self.entries) > self.max_entries:
            self.entries = self.entries[-self.max_entries:]

    def clear(self):
        """清空所有紀錄並重設捲動位置。"""
        self.entries.clear()
        self.scroll_from_bottom = 0
        self.max_scroll = 0
        self.dragging = False

    @staticmethod
    def wrap_text_px(text: str, font, max_width: int) -> list:
        """依實際渲染像素寬度逐字測量斷行，避免中英混排造成右側超出邊界吃字。"""
        if not text:
            return [""]
        lines = []
        for para in text.splitlines():
            if not para:
                lines.append("")
                continue
            current = ""
            for ch in para:
                candidate = current + ch
                if current and font.size(candidate)[0] > max_width:
                    lines.append(current)
                    current = ch
                else:
                    current = candidate
            if current:
                lines.append(current)
        return lines or [""]

    def handle_event(self, event):
        """處理滑鼠滾輪捲動與右側捲軸滑塊拖曳事件。"""
        if event.type == pygame.MOUSEWHEEL:
            if self.panel_rect.collidepoint(pygame.mouse.get_pos()) and self.max_scroll > 0:
                step = self.line_height * 2
                self.scroll_from_bottom = max(0, min(self.max_scroll, self.scroll_from_bottom + event.y * step))
        elif event.type == pygame.MOUSEBUTTONDOWN and event.button == 1:
            if self.max_scroll > 0 and self.thumb_rect.collidepoint(event.pos):
                self.dragging = True
                self.drag_start_y = event.pos[1]
                self.drag_start_scroll = self.scroll_from_bottom
        elif event.type == pygame.MOUSEBUTTONUP and event.button == 1:
            self.dragging = False
        elif event.type == pygame.MOUSEMOTION and self.dragging and self.max_scroll > 0:
            dy = event.pos[1] - self.drag_start_y
            travel = max(1, self.view_rect.height - self.thumb_rect.height)
            delta_scroll = int(dy * (self.max_scroll / travel))
            self.scroll_from_bottom = max(0, min(self.max_scroll, self.drag_start_scroll - delta_scroll))

    def draw(self, surf, rect, title, title_color, title_font, text_font, text_color, bg_color, bottom_padding=10):
        """繪製面板外框、標題、可滾動裁切視窗與右側動態捲軸。"""
        self.panel_rect = pygame.Rect(rect)
        draw_translucent_rect(surf, self.panel_rect, bg_color, alpha=140, border_radius=10)  # 改用半透明背景繪製紀錄與聊天面板

        # 繪製標題與捲動提示
        title_surf = title_font.render(title, True, title_color)
        surf.blit(title_surf, (self.panel_rect.x + 14, self.panel_rect.y + 10))

        # 計算內部可視文字區域（右側預留 16px 給捲軸）
        view_x = self.panel_rect.x + 14
        view_y = self.panel_rect.y + 38
        view_w = self.panel_rect.width - 32
        view_h = self.panel_rect.height - 38 - bottom_padding
        self.view_rect = pygame.Rect(view_x, view_y, view_w, view_h)

        # 依像素寬度計算所有換行結果與總內容高度
        wrapped_blocks = [self.wrap_text_px(entry, text_font, view_w - 4) for entry in self.entries]
        total_lines = sum(len(b) for b in wrapped_blocks)
        total_gaps = max(0, len(wrapped_blocks) - 1) * self.entry_gap
        content_h = total_lines * self.line_height + total_gaps

        self.max_scroll = max(0, content_h - view_h)
        self.scroll_from_bottom = max(0, min(self.scroll_from_bottom, self.max_scroll))

        # 若內容超出視窗高度，於標題右側顯示可捲動提示
        if self.max_scroll > 0:
            hint_surf = text_font.render("↕ 滾輪可捲動", True, (145, 160, 182))
            surf.blit(hint_surf, (self.panel_rect.right - hint_surf.get_width() - 12, self.panel_rect.y + 12))

        # 計算起始 Y 座標：未滿一頁靠上對齊；超過一頁時預設緊貼最新訊息（底部）
        if content_h <= view_h:
            y = self.view_rect.top
        else:
            y = self.view_rect.top - (self.max_scroll - self.scroll_from_bottom)

        # 使用 set_clip 嚴格限制繪製範圍在 view_rect 內，捲動時絕不溢出外框
        old_clip = surf.get_clip()
        surf.set_clip(self.view_rect)
        for block in wrapped_blocks:
            for line in block:
                if y + self.line_height >= self.view_rect.top and y <= self.view_rect.bottom:
                    surf.blit(text_font.render(line, True, text_color), (self.view_rect.x, y))
                y += self.line_height
            y += self.entry_gap
        surf.set_clip(old_clip)

        # 繪製右側捲軸軌道與滑塊
        if self.max_scroll > 0:
            track_rect = pygame.Rect(self.view_rect.right + 6, self.view_rect.top, 6, self.view_rect.height)
            pygame.draw.rect(surf, (42, 50, 66), track_rect, border_radius=3)
            thumb_h = max(24, int(view_h * (view_h / content_h)))
            travel = max(1, view_h - thumb_h)
            top_ratio = (self.max_scroll - self.scroll_from_bottom) / self.max_scroll
            thumb_y = track_rect.top + int(top_ratio * travel)
            draw_thumb = pygame.Rect(track_rect.x, thumb_y, track_rect.width, thumb_h)
            thumb_col = (218, 178, 68) if self.dragging else (130, 148, 175)
            pygame.draw.rect(surf, thumb_col, draw_thumb, border_radius=3)
            self.thumb_rect = draw_thumb.inflate(8, 4)  # 稍微加大滑鼠點擊感應寬度方便拖曳
        else:
            self.thumb_rect = pygame.Rect(0, 0, 0, 0)


# ==============================================================================
# 模組 C3 & C4：Schicksal Pygame 客戶端主程式（本地驗證 ＋ 60 FPS 畫面渲染）
# ==============================================================================
class SchicksalClientApp:
    """整合連線頁、登入頁、多房間大廳、等待室、對戰主視窗、即時聊天室與異常斷線警示。"""

    WIDTH, HEIGHT = 1140, 700
    BG_DARK = (18, 22, 30)
    CARD_BG = (30, 37, 50)
    GOLD = (218, 178, 68)
    CRIMSON = (196, 56, 56)
    EMERALD = (52, 168, 110)
    TEXT_LIGHT = (238, 242, 248)
    TEXT_MUTED = (150, 162, 180)

    def __init__(self):
        pygame.init()
        pygame.display.set_caption("Schicksal（命運）— 多人連線俄羅斯輪盤")
        self.screen = pygame.display.set_mode((self.WIDTH, self.HEIGHT))
        self.clock = pygame.time.Clock()
        pygame.key.start_text_input()  # 啟用 SDL2 文字輸入法事件，支援中文聊天

        # 自動尋找系統繁體中文字型
        font_names = ["microsoftjhenghei", "pingfangtc", "notosanstc", "simhei", "arial"]
        self.font_xl = pygame.font.SysFont(font_names, 34, bold=True)
        self.font_lg = pygame.font.SysFont(font_names, 22, bold=True)
        self.font_md = pygame.font.SysFont(font_names, 17)
        self.font_sm = pygame.font.SysFont(font_names, 14)

        self.net = NetworkClient()
        self.sfx = SoundManager()

        # 畫面與遊戲狀態（模組 C3 本地快照）
        self.page = "CONNECT"        # CONNECT / AUTH / LOBBY / WAITING / IN_GAME
        self.username = ""
        self.stats = {"wins": 0, "losses": 0}
        self.discovered_servers = []
        self.rooms = []
        self.current_room = None
        self.game_state = None
        self.log_panel = ScrollableTextPanel(line_height=20, entry_gap=4, max_entries=100)
        self.chat_panel = ScrollableTextPanel(line_height=20, entry_gap=4, max_entries=100)

        self.status_banner = ""
        self.status_color = self.GOLD
        self.private_peek_text = ""
        self.private_peek_until = 0.0
        self.selecting_handcuff_target = False
        self.flash_until = 0.0
        self.flash_color = self.CRIMSON
        self.game_over_info = None
        self.disconnect_alert = ""

        # 圖片快取（角色與武器）
        self.character_raw_cache = {}
        self.character_scaled_cache = {}
        self.bg_cache = {}                 # 快取已縮放的背景圖片：{檔名: Surface}

        self._init_widgets()

    def _get_character_surface(self, filename: str, max_w: int, max_h: int, cover: bool = False):
        """從 characters/ 或同層目錄載入角色 PNG 並依目標框等比例縮放快取（cover=True 可填滿方框不變形）。"""
        if not filename:
            return None

        scale_key = (filename, max_w, max_h, cover)
        if scale_key in self.character_scaled_cache:
            return self.character_scaled_cache[scale_key]

        raw_surf = self.character_raw_cache.get(filename)
        if raw_surf is None:
            base_dir = os.path.dirname(os.path.abspath(__file__))
            candidates = [
                os.path.join(base_dir, CHARACTER_DIR, filename),
                os.path.join(base_dir, filename),
                os.path.join(CHARACTER_DIR, filename),
                filename,
            ]
            for path in candidates:
                if os.path.isfile(path):
                    try:
                        raw_surf = pygame.image.load(path).convert_alpha()
                        break
                    except Exception:
                        raw_surf = None
            self.character_raw_cache[filename] = raw_surf if raw_surf is not None else False

        if not raw_surf:
            return None

        rw, rh = raw_surf.get_size()
        ratio = max(max_w / max(1, rw), max_h / max(1, rh)) if cover else min(max_w / max(1, rw), max_h / max(1, rh))
        new_size = (max(1, int(rw * ratio)), max(1, int(rh * ratio)))
        scaled = pygame.transform.smoothscale(raw_surf, new_size)
        self.character_scaled_cache[scale_key] = scaled
        return scaled

    def _get_weapon_surface(self, filenames: list, max_w: int, max_h: int):
        """依候選檔名依序尋找武器 PNG（weapons/ 或同層目錄），等比例縮放並快取。"""
        base_dir = os.path.dirname(os.path.abspath(__file__))
        for name in filenames:
            for folder in ("weapons", "assets", ""):
                rel = os.path.join(folder, name) if folder else name
                for root in (base_dir, "."):
                    path = os.path.join(root, rel)
                    if os.path.isfile(path):
                        key = ("weapon", path, max_w, max_h)
                        if key in self.character_scaled_cache:
                            return self.character_scaled_cache[key]
                        try:
                            raw = pygame.image.load(path).convert_alpha()
                            rw, rh = raw.get_size()
                            ratio = min(max_w / max(1, rw), max_h / max(1, rh))
                            new_size = (max(1, int(rw * ratio)), max(1, int(rh * ratio)))
                            scaled = pygame.transform.smoothscale(raw, new_size)
                            self.character_scaled_cache[key] = scaled
                            return scaled
                        except Exception:
                            pass
        return None

    def _get_background_surface(self, filename: str):
        """載入背景圖片並等比例放大裁切至視窗大小後快取。"""
        if not filename:                                              # 若伺服器未指定背景檔名則略過
            return None
        if filename in self.bg_cache:                                 # 若已快取過，直接回傳避免每幀重讀硬碟
            return self.bg_cache[filename]

        base_dir = os.path.dirname(os.path.abspath(__file__))         # 取得 client.py 所在目錄
        for folder in ("backgrounds", "assets", ""):                  # 依序搜尋 backgrounds/、assets/ 與同層目錄
            path = os.path.join(base_dir, folder, filename) if folder else os.path.join(base_dir, filename)
            if os.path.isfile(path):
                try:
                    raw = pygame.image.load(path).convert()           # 載入圖片並轉為螢幕格式以加速繪製
                    rw, rh = raw.get_size()                           # 取得原圖寬高
                    ratio = max(self.WIDTH / rw, self.HEIGHT / rh)    # 採 cover 比例放大，填滿視窗且不變形
                    scaled = pygame.transform.smoothscale(raw, (int(rw * ratio), int(rh * ratio)))  # 平滑縮放
                    surf = pygame.Surface((self.WIDTH, self.HEIGHT))  # 建立與遊戲視窗同尺寸的畫布
                    surf.blit(scaled, scaled.get_rect(center=(self.WIDTH // 2, self.HEIGHT // 2)))  # 置中貼上並自動裁切多餘邊緣
                    dim = pygame.Surface((self.WIDTH, self.HEIGHT), pygame.SRCALPHA)  # 建立半透明暗色遮罩
                    dim.fill((10, 14, 20, 110))                       # 稍微壓暗背景，避免亮色背景蓋過白色/金色文字
                    surf.blit(dim, (0, 0))                            # 將暗色遮罩疊加到背景上
                    self.bg_cache[filename] = surf                    # 存入快取供 60 FPS 主迴圈重複使用
                    return surf
                except Exception:
                    pass
        self.bg_cache[filename] = None                                # 找不到圖檔時記錄 None，避免每幀重複搜尋
        return None

    def _init_widgets(self):
        """初始化各畫面的固定輸入框與按鈕座標。"""
        # CONNECT 畫面元件
        self.in_ip = TextInput((360, 220, 260, 42), "伺服器 IP", max_len=64, initial="127.0.0.1")
        self.in_port = TextInput((635, 220, 145, 42), "Port", initial=str(TCP_PORT))
        self.btn_connect = Button((360, 280, 200, 44), "建立 TLS 安全連線", color=(46, 125, 88), hover=(58, 155, 108))
        self.btn_discover = Button((580, 280, 200, 44), "搜尋區網伺服器 (UDP)", color=(44, 82, 130), hover=(64, 112, 172))

        # AUTH 畫面元件
        self.in_user = TextInput((410, 250, 320, 42), "請輸入帳號 (1~16字)")
        self.in_pass = TextInput((410, 310, 320, 42), "請輸入密碼 (至少3碼)", password=True)
        self.btn_login = Button((410, 375, 150, 44), "登入", color=(46, 125, 88), hover=(58, 155, 108))
        self.btn_reg = Button((580, 375, 150, 44), "註冊新帳號", color=(44, 82, 130), hover=(64, 112, 172))
        self.btn_back_conn = Button((495, 440, 150, 36), "中斷返回連線頁", color=(90, 50, 55), hover=(125, 65, 70))

        # LOBBY 畫面元件
        self.in_room_name = TextInput((755, 185, 330, 40), "房間名稱（選填）", max_len=18)
        self.create_max_players = 2
        self.btn_p2 = Button((755, 255, 100, 38), "2 人局")
        self.btn_p3 = Button((870, 255, 100, 38), "3 人局")
        self.btn_p4 = Button((985, 255, 100, 38), "4 人局")
        self.btn_create_room = Button((755, 315, 330, 46), "建立命運房間", color=(46, 125, 88), hover=(58, 155, 108))
        self.btn_refresh = Button((585, 96, 120, 34), "重新整理")
        self.btn_logout = Button((990, 22, 120, 36), "登出離開", color=(135, 48, 48), hover=(170, 62, 62))

        # WAITING / IN_GAME 共用聊天輸入框與離房按鈕
        self.in_chat = TextInput((790, 636, 255, 38), "輸入聊天訊息 (Enter送出)...", max_len=60)
        self.btn_send_chat = Button((1052, 636, 68, 38), "送出")
        self.btn_leave_room = Button((990, 22, 120, 36), "離開房間", color=(135, 48, 48), hover=(170, 62, 62))

        # 彈窗按鈕
        self.btn_overlay_ok = Button((485, 425, 170, 44), "確認返回", color=(44, 82, 130), hover=(66, 115, 175))

        # 動態按鈕快取（每幀重算點擊區域）
        self.dynamic_server_btns = []
        self.dynamic_room_btns = []
        self.dynamic_shoot_btns = []
        self.dynamic_item_btns = []

    def set_banner(self, text: str, color=None):
        self.status_banner = text
        self.status_color = color if color else self.GOLD

    def push_log(self, text: str):
        self.log_panel.add(text)

    # -------------------- 處理來自 Server 的即時推播封包 --------------------
    def _process_server_message(self, msg: dict):
        """解析伺服器送來的 JSON 封包，更新本地狀態快照、音效與切換介面。"""
        mtype = msg.get("type", "")

        if mtype == "ERROR":
            self.set_banner(msg.get("message", "操作錯誤"), self.CRIMSON)

        elif mtype == "AUTH_RES":
            ok = msg.get("ok", False)
            self.set_banner(msg.get("message", ""), self.EMERALD if ok else self.CRIMSON)
            if ok and msg.get("action") == "LOGIN":
                self.username = msg.get("username", "")
                self.stats = msg.get("stats", {"wins": 0, "losses": 0})
                self.page = "LOBBY"

        elif mtype == "ROOM_LIST_RES":
            self.rooms = msg.get("rooms", [])

        elif mtype == "ROOM_UPDATE":
            self.current_room = msg.get("room")
            if self.page == "LOBBY":
                self.chat_panel.clear()
                self.log_panel.clear()
                self.page = "WAITING"
            self.set_banner(msg.get("message", ""), self.GOLD)

        elif mtype == "LEFT_ROOM":
            self.current_room = None
            self.game_state = None
            self.selecting_handcuff_target = False
            self.page = "LOBBY"
            self.set_banner(msg.get("message", ""), self.GOLD)

        elif mtype == "GAME_START":
            self.game_state = msg.get("state")
            self.game_over_info = None
            self.selecting_handcuff_target = False
            self.log_panel.clear()
            self.push_log(self.game_state.get("notice", "對戰開始！"))
            self.sfx.play("RELOAD")
            self.page = "IN_GAME"
            self.set_banner("命運輪盤已啟動！", self.GOLD)

        elif mtype == "ITEM_PRIVATE":
            self.private_peek_text = msg.get("message", "")
            self.private_peek_until = time.time() + 6.0
            self.sfx.play("ITEM")

        elif mtype == "ITEM_BROADCAST":
            self.game_state = msg.get("state")
            self.push_log(msg.get("message", ""))
            self.sfx.play("ITEM")

        elif mtype == "SHOOT_RESULT":
            was_rpg = bool(self.game_state and self.game_state.get("saw_active"))  # 先記錄開槍前是否已發動 RPG
            self.game_state = msg.get("state")
            self.selecting_handcuff_target = False
            bullet = msg.get("bullet", "BLANK")
            if bullet == "LIVE":
                sfx_key = "RPG" if (was_rpg and "RPG" in self.sfx.sounds) else "LIVE"  # 實彈且為 RPG 狀態就播爆炸聲
            else:
                sfx_key = "BLANK"      # 空包彈一樣播喀嚓聲
            self.sfx.play(sfx_key)
            self.flash_color = self.CRIMSON if bullet == "LIVE" else (110, 180, 230)  # 補回實彈紅閃／空包彈藍閃特效
            self.flash_until = time.time() + 0.25
            self.push_log(msg.get("message", ""))

        elif mtype == "CHAT_MSG":
            line = f"[{msg.get('timestamp', '')}] {msg.get('sender', '')}: {msg.get('text', '')}"
            self.chat_panel.add(line)
            self.sfx.play("CHAT")

        elif mtype == "PLAYER_DISCONNECT":
            if msg.get("state"):
                self.game_state = msg.get("state")
            self.push_log(msg.get("message", "有玩家斷線"))
            self.set_banner(msg.get("message", ""), self.CRIMSON)

        elif mtype == "GAME_OVER":
            self.stats = msg.get("stats", self.stats)
            self.game_over_info = {
                "winner": msg.get("winner", ""),
                "reason": msg.get("reason", "對戰結束"),
            }

    # -------------------- 模組 C3：本地合法性驗證與動作發送 --------------------
    def _try_shoot(self, target_user: str):
        """本地端確認是否輪到自己與目標存活後，才向 Server 發送射擊指令。"""
        if not self.game_state:
            return
        if self.game_state.get("current_turn") != self.username:
            self.set_banner("本地驗證阻擋：尚未輪到你的回合！", self.CRIMSON)
            return
        if not self.game_state.get("alive", {}).get(target_user, False):
            self.set_banner("本地驗證阻擋：目標已經出局！", self.CRIMSON)
            return
        self.net.send({"type": "SHOOT", "target_id": target_user})

    def _try_use_item(self, item_id: str, target_user: str = None):
        """本地端檢查回合、道具持有狀態與手銬對象合法性後，再傳送至 Server。"""
        if not self.game_state:
            return
        if self.game_state.get("current_turn") != self.username:
            self.set_banner("本地驗證阻擋：非你的回合無法使用道具！", self.CRIMSON)
            return
        my_items = self.game_state.get("items", {}).get(self.username, [])
        if item_id not in my_items:
            self.set_banner("本地驗證阻擋：你沒有這個道具！", self.CRIMSON)
            return
        if item_id == "CIGARETTE" and self.game_state.get("hp", {}).get(self.username, 0) >= MAX_HP:
            self.set_banner("本地驗證阻擋：目前血量已滿，無需使用香菸！", self.CRIMSON)
            return
        if item_id == "SAW" and self.game_state.get("saw_active", False):
            self.set_banner("本地驗證阻擋：本回合已經使用過RPG！", self.CRIMSON)
            return
        if item_id == "HANDCUFFS" and target_user is None:
            self.selecting_handcuff_target = True
            self.set_banner("請點擊上方一位「存活中的對手」套上手銬！", self.GOLD)
            return
        self.selecting_handcuff_target = False
        self.net.send({"type": "USE_ITEM", "item_id": item_id, "target_id": target_user})

    def _send_chat(self):
        """發送即時聊天訊息（隨機制，任何時間皆可送出）。"""
        txt = self.in_chat.text.strip()
        if txt:
            self.net.send({"type": "CHAT_MSG", "text": txt})
            self.in_chat.text = ""

    # -------------------- 事件處理主路由 --------------------
    def _handle_event(self, event):
        """分派滑鼠與鍵盤事件至當前頁面的 UI 元件。"""
        if event.type == pygame.QUIT:
            if self.net.connected:
                self.net.send({"type": "QUIT"})
                self.net.poll()
            self.net.close()
            pygame.quit()
            sys.exit()

        # 斷線警示彈窗優先攔截
        if self.disconnect_alert:
            if event.type == pygame.MOUSEBUTTONDOWN and self.btn_overlay_ok.clicked(event.pos):
                self.disconnect_alert = ""
                self.game_over_info = None
                self.current_room = None
                self.game_state = None
                self.page = "CONNECT"
            return

        # 勝負結算彈窗優先攔截
        if self.game_over_info:
            if event.type == pygame.MOUSEBUTTONDOWN and self.btn_overlay_ok.clicked(event.pos):
                self.game_over_info = None
                self.current_room = None
                self.game_state = None
                self.page = "LOBBY"
                self.net.send({"type": "ROOM_LIST"})
            return

        if self.page == "CONNECT":
            self.in_ip.handle_event(event)
            self.in_port.handle_event(event)
            if event.type == pygame.MOUSEBUTTONDOWN:
                if self.btn_discover.clicked(event.pos):
                    self.set_banner("正在透過 UDP 廣播搜尋區域網路伺服器...", self.GOLD)
                    self._render()
                    pygame.display.flip()
                    self.discovered_servers = self.net.discover_lan_servers(timeout=0.9)
                    if self.discovered_servers:
                        self.set_banner(f"找到 {len(self.discovered_servers)} 台區網伺服器！點擊即可填入連線", self.EMERALD)
                    else:
                        self.set_banner("未搜尋到區網伺服器，請確認 Server 已啟動或手動輸入 IP", self.CRIMSON)
                elif self.btn_connect.clicked(event.pos):
                    try:
                        port = int(self.in_port.text.strip())
                    except ValueError:
                        self.set_banner("Port 必須為整數", self.CRIMSON)
                        return
                    ok, msg = self.net.connect(self.in_ip.text.strip(), port)
                    self.set_banner(msg, self.EMERALD if ok else self.CRIMSON)
                    if ok:
                        self.page = "AUTH"
                else:
                    for btn, srv in self.dynamic_server_btns:
                        if btn.clicked(event.pos):
                            self.in_ip.text = srv["ip"]
                            self.in_port.text = str(srv["port"])
                            ok, msg = self.net.connect(srv["ip"], srv["port"])
                            self.set_banner(msg, self.EMERALD if ok else self.CRIMSON)
                            if ok:
                                self.page = "AUTH"

        elif self.page == "AUTH":
            enter_u = self.in_user.handle_event(event)
            enter_p = self.in_pass.handle_event(event)
            if enter_u or enter_p:
                self.net.send({"type": "AUTH_LOGIN", "username": self.in_user.text, "password": self.in_pass.text})
            elif event.type == pygame.MOUSEBUTTONDOWN:
                if self.btn_login.clicked(event.pos):
                    self.net.send({"type": "AUTH_LOGIN", "username": self.in_user.text, "password": self.in_pass.text})
                elif self.btn_reg.clicked(event.pos):
                    self.net.send({"type": "AUTH_REGISTER", "username": self.in_user.text, "password": self.in_pass.text})
                elif self.btn_back_conn.clicked(event.pos):
                    self.net.send({"type": "QUIT"})
                    self.net.close()
                    self.page = "CONNECT"

        elif self.page == "LOBBY":
            self.in_room_name.handle_event(event)
            if event.type == pygame.MOUSEBUTTONDOWN:
                if self.btn_p2.clicked(event.pos):
                    self.create_max_players = 2
                elif self.btn_p3.clicked(event.pos):
                    self.create_max_players = 3
                elif self.btn_p4.clicked(event.pos):
                    self.create_max_players = 4
                elif self.btn_create_room.clicked(event.pos):
                    self.net.send({
                        "type": "ROOM_CREATE",
                        "room_name": self.in_room_name.text.strip(),
                        "max_players": self.create_max_players,
                    })
                elif self.btn_refresh.clicked(event.pos):
                    self.net.send({"type": "ROOM_LIST"})
                elif self.btn_logout.clicked(event.pos):
                    self.net.send({"type": "QUIT"})
                    self.net.close()
                    self.page = "CONNECT"
                else:
                    for btn, r_id in self.dynamic_room_btns:
                        if btn.clicked(event.pos):
                            self.net.send({"type": "ROOM_JOIN", "room_id": r_id})

        elif self.page == "WAITING":
            self.chat_panel.handle_event(event)
            if self.in_chat.handle_event(event):
                self._send_chat()
            elif event.type == pygame.MOUSEBUTTONDOWN:
                if self.btn_send_chat.clicked(event.pos):
                    self._send_chat()
                elif self.btn_leave_room.clicked(event.pos):
                    self.net.send({"type": "ROOM_LEAVE"})

        elif self.page == "IN_GAME":
            self.log_panel.handle_event(event)
            self.chat_panel.handle_event(event)
            if self.in_chat.handle_event(event):
                self._send_chat()
            elif event.type == pygame.MOUSEBUTTONDOWN:
                if self.btn_send_chat.clicked(event.pos):
                    self._send_chat()
                elif self.btn_leave_room.clicked(event.pos):
                    self.net.send({"type": "ROOM_LEAVE"})
                else:
                    for btn, target in self.dynamic_shoot_btns:
                        if btn.clicked(event.pos):
                            if self.selecting_handcuff_target:
                                if target == self.username:
                                    self.set_banner("不能對自己使用手銬！請選擇一名對手", self.CRIMSON)
                                else:
                                    self._try_use_item("HANDCUFFS", target)
                            else:
                                self._try_shoot(target)
                            return
                    for btn, item_id in self.dynamic_item_btns:
                        if btn.clicked(event.pos):
                            self._try_use_item(item_id)
                            return

    # -------------------- 各畫面繪製函式 --------------------
    def _draw_text(self, text, font, color, pos, center=False):
        surf = font.render(text, True, color)
        rect = surf.get_rect(center=pos) if center else surf.get_rect(topleft=pos)
        self.screen.blit(surf, rect)

    def _render(self):
        """依據目前頁面狀態繪製完整 60 FPS 圖形畫面。"""
        self.screen.fill(self.BG_DARK)
        mpos = pygame.mouse.get_pos()

        if self.page == "CONNECT":
            self._render_connect(mpos)
        elif self.page == "AUTH":
            self._render_auth(mpos)
        elif self.page == "LOBBY":
            self._render_lobby(mpos)
        elif self.page == "WAITING":
            self._render_waiting(mpos)
        elif self.page == "IN_GAME":
            self._render_game(mpos)

        # 射擊視覺閃光特效
        if time.time() < self.flash_until:
            overlay = pygame.Surface((self.WIDTH, self.HEIGHT), pygame.SRCALPHA)
            overlay.fill((*self.flash_color, 70))
            self.screen.blit(overlay, (0, 0))

        # 勝負結算彈窗
        if self.game_over_info:
            self._render_overlay(
                "命運已定 — 對戰結算",
                [
                    f"最終生還者（勝者）：{self.game_over_info['winner']}",
                    self.game_over_info["reason"],
                    f"你的最新戰績：{self.stats['wins']} 勝 / {self.stats['losses']} 敗",
                ],
                self.GOLD,
                mpos,
            )

        # 伺服器異常斷線警示彈窗
        if self.disconnect_alert:
            self._render_overlay(
                "連線異常中斷警示",
                [self.disconnect_alert, "請確認伺服器狀態後重新連線。"],
                self.CRIMSON,
                mpos,
            )

    def _render_connect(self, mpos):
        """繪製初始連線與 UDP 區網伺服器探索畫面。"""
        self._draw_text("SCHICKSAL（命運）", self.font_xl, self.GOLD, (self.WIDTH // 2, 100), center=True)
        self._draw_text("多人連線回合制俄羅斯輪盤｜TLS 加密 ＋ UDP 區網自動探索", self.font_md, self.TEXT_MUTED, (self.WIDTH // 2, 145), center=True)

        self.in_ip.draw(self.screen, self.font_md)
        self.in_port.draw(self.screen, self.font_md)
        self.btn_connect.draw(self.screen, self.font_md, mpos)
        self.btn_discover.draw(self.screen, self.font_md, mpos)

        if self.status_banner:
            self._draw_text(self.status_banner, self.font_md, self.status_color, (self.WIDTH // 2, 355), center=True)

        # 顯示 UDP 探索到的伺服器列表
        panel = pygame.Rect(270, 390, 600, 240)
        pygame.draw.rect(self.screen, self.CARD_BG, panel, border_radius=10)
        pygame.draw.rect(self.screen, (65, 78, 100), panel, 1, border_radius=10)
        self._draw_text("區網探索結果（UDP Port 55556）：", self.font_md, self.GOLD, (290, 405))

        self.dynamic_server_btns = []
        if not self.discovered_servers:
            self._draw_text("點擊上方「搜尋區網伺服器」可自動掃描同區網主機", self.font_sm, self.TEXT_MUTED, (290, 445))
        else:
            for idx, srv in enumerate(self.discovered_servers[:4]):
                y = 442 + idx * 46
                txt = f"{srv['name']}  |  {srv['ip']}:{srv['port']}  |  房間:{srv['rooms']} 線上:{srv['online']}"
                btn = Button((290, y, 560, 38), txt, color=(42, 56, 78), hover=(58, 82, 114))
                btn.draw(self.screen, self.font_sm, mpos)
                self.dynamic_server_btns.append((btn, srv))

    def _render_auth(self, mpos):
        """繪製會員登入與註冊畫面。"""
        self._draw_text("SCHICKSAL — 會員認證（TLS 加密傳輸中）", self.font_lg, self.GOLD, (self.WIDTH // 2, 175), center=True)
        self.in_user.draw(self.screen, self.font_md)
        self.in_pass.draw(self.screen, self.font_md)
        self.btn_login.draw(self.screen, self.font_md, mpos)
        self.btn_reg.draw(self.screen, self.font_md, mpos)
        self.btn_back_conn.draw(self.screen, self.font_sm, mpos)
        if self.status_banner:
            self._draw_text(self.status_banner, self.font_md, self.status_color, (self.WIDTH // 2, 515), center=True)

    def _render_lobby(self, mpos):
        """繪製多房間大廳瀏覽器與建立房間面板。"""
        # 頂部狀態列
        pygame.draw.rect(self.screen, self.CARD_BG, (0, 0, self.WIDTH, 76))
        self._draw_text("SCHICKSAL 遊戲大廳", self.font_lg, self.GOLD, (28, 22))
        self._draw_text(
            f"玩家：{self.username}   |   歷史戰績：{self.stats['wins']} 勝 {self.stats['losses']} 敗",
            self.font_md, self.TEXT_LIGHT, (310, 27)
        )
        self.btn_logout.draw(self.screen, self.font_sm, mpos)

        # 左側房間清單
        left_box = pygame.Rect(28, 92, 690, 565)
        pygame.draw.rect(self.screen, self.CARD_BG, left_box, border_radius=10)
        self._draw_text("進行中與等待中的房間列表：", self.font_lg, self.TEXT_LIGHT, (46, 102))
        self.btn_refresh.draw(self.screen, self.font_sm, mpos)

        self.dynamic_room_btns = []
        if not self.rooms:
            self._draw_text("目前尚無任何房間，請在右側建立一個命運賭桌！", self.font_md, self.TEXT_MUTED, (46, 165))
        else:
            for idx, r in enumerate(self.rooms[:8]):
                y = 148 + idx * 60
                row_rect = pygame.Rect(44, y, 658, 50)
                pygame.draw.rect(self.screen, (22, 28, 38), row_rect, border_radius=8)
                st = f"等待中（尚缺 {r['missing_count']} 人）" if r["status"] == "WAITING" else "對戰進行中"
                st_col = self.EMERALD if r["status"] == "WAITING" else self.CRIMSON
                self._draw_text(f"[{r['room_id']}] {r['room_name']}", self.font_md, self.TEXT_LIGHT, (58, y + 7))
                self._draw_text(f"人數：{r['current_count']}/{r['max_players']}  |  {st}", self.font_sm, st_col, (58, y + 29))
                jbtn = Button((592, y + 7, 96, 36), "加入" if r["status"] == "WAITING" else "進行中")
                jbtn.enabled = (r["status"] == "WAITING" and r["missing_count"] > 0)
                jbtn.draw(self.screen, self.font_sm, mpos)
                self.dynamic_room_btns.append((jbtn, r["room_id"]))

        # 右側建立房間面板
        right_box = pygame.Rect(736, 92, 376, 330)
        pygame.draw.rect(self.screen, self.CARD_BG, right_box, border_radius=10)
        self._draw_text("建立新對戰房間", self.font_lg, self.GOLD, (755, 112))
        self._draw_text("房間名稱：", self.font_sm, self.TEXT_MUTED, (755, 160))
        self.in_room_name.draw(self.screen, self.font_md)
        self._draw_text("遊玩人數（滿員即自動開局）：", self.font_sm, self.TEXT_MUTED, (755, 232))

        for btn, val in ((self.btn_p2, 2), (self.btn_p3, 3), (self.btn_p4, 4)):
            btn.color = (180, 138, 42) if self.create_max_players == val else (44, 56, 78)
            btn.draw(self.screen, self.font_sm, mpos)
        self.btn_create_room.draw(self.screen, self.font_md, mpos)

        if self.status_banner:
            self._draw_text(self.status_banner, self.font_sm, self.status_color, (755, 445))

    def _render_waiting(self, mpos):
        """繪製房間等待配對畫面（明確顯示尚缺人數與隨機角色預覽）與右側即時聊天室。"""
        pygame.draw.rect(self.screen, self.CARD_BG, (0, 0, self.WIDTH, 76))
        r = self.current_room or {}
        self._draw_text(f"等待開局：[{r.get('room_id', '')}] {r.get('room_name', '')}", self.font_lg, self.GOLD, (28, 22))
        self.btn_leave_room.draw(self.screen, self.font_sm, mpos)

        box = pygame.Rect(28, 96, 720, 578)
        pygame.draw.rect(self.screen, self.CARD_BG, box, border_radius=10)
        miss = r.get("missing_count", 0)
        self._draw_text(
            f"目前人數：{r.get('current_count', 0)} / {r.get('max_players', 2)}（尚缺 {miss} 人即可自動開局）",
            self.font_lg, self.EMERALD if miss > 0 else self.GOLD, (56, 128)
        )
        self._draw_text("已入座玩家：", self.font_md, self.TEXT_MUTED, (56, 185))
        chars = r.get("characters", {})
        for idx, p in enumerate(r.get("players", [])):
            row_y = 225 + idx * 54
            char_surf = self._get_character_surface(chars.get(p, ""), 42, 42)
            if char_surf:
                self.screen.blit(char_surf, char_surf.get_rect(midleft=(66, row_y + 12)))
            tag = "（房主）" if p == r.get("host") else ""
            me = " ← 你" if p == self.username else ""
            self._draw_text(f"{idx + 1}. {p} {tag}{me}", self.font_md, self.TEXT_LIGHT, (118, row_y))

        self._render_chat_sidebar(mpos, full_height=True)

    def _render_game(self, mpos):
        """繪製對戰主視窗：彈匣公開資訊、2~4位玩家狀態卡（含隨機角色圖片）、槍枝視覺區、道具列與聊天室。"""
        gs = self.game_state
        if not gs:
            return

        bg_surf = self._get_background_surface(gs.get("background", ""))  # 取得本局伺服器隨機指派的背景圖
        if bg_surf:
            self.screen.blit(bg_surf, (0, 0))                         # 將背景圖鋪滿整個遊戲視窗底層

        # 1. 頂部資訊列
        draw_translucent_rect(self.screen, (0, 0, self.WIDTH, 76), self.CARD_BG, alpha=140, border_radius=0)  # 頂部資訊列改為半透明
        self._draw_text(f"第 {gs['round_num']} 輪", self.font_lg, self.GOLD, (24, 12))
        self._draw_text(
            f"本輪裝填：實彈 {gs['round_live_total']}  |  空包彈 {gs['round_blank_total']}  |  膛內剩餘總彈數：{gs['remaining_shells']}",
            self.font_md, self.TEXT_LIGHT, (24, 44)
        )
        turn_who = gs.get("current_turn", "")
        is_my_turn = (turn_who == self.username)
        turn_txt = "【輪到你的回合！】" if is_my_turn else f"等待 {turn_who} 行動中..."
        self._draw_text(turn_txt, self.font_lg, self.GOLD if is_my_turn else self.TEXT_MUTED, (540, 24))
        self.btn_leave_room.draw(self.screen, self.font_sm, mpos)

        # 2. 玩家狀態與角色方框區（資訊在上方，方框內填滿等比例角色圖片，開槍鍵懸浮於圖片底部）
        players = gs.get("players", [])
        characters = gs.get("characters", {})
        self.dynamic_shoot_btns = []
        card_w = 172
        gap = 14
        start_x = 24
        for idx, p in enumerate(players):
            cx = start_x + idx * (card_w + gap)
            info_y = 84
            frame_y = 148
            frame_h = 152
            card = pygame.Rect(cx, frame_y, card_w, frame_h)

            alive = gs["alive"].get(p, False)
            hp = gs["hp"].get(p, 0)
            is_turn = (p == turn_who)
            cuffed = gs["handcuffed"].get(p, False)

            # 方框上方：玩家名、HP、持有道具數量
            name_lbl = f"{p} (你)" if p == self.username else p
            self._draw_text(name_lbl, self.font_md, self.GOLD if p == self.username else self.TEXT_LIGHT, (cx + 4, info_y))
            status_str = f"HP: {'♥' * hp}{'♡' * (MAX_HP - hp)} ({hp}/{MAX_HP})" if alive else "【已淘汰】"
            self._draw_text(status_str, self.font_sm, self.EMERALD if alive else self.CRIMSON, (cx + 4, info_y + 22))
            item_cnt = len(gs["items"].get(p, []))
            info_line = f"持有道具：{item_cnt} 件" + ("  🔒鎖定" if cuffed else "")
            info_col = (235, 140, 70) if cuffed else self.TEXT_MUTED
            self._draw_text(info_line, self.font_sm, info_col, (cx + 4, info_y + 42))

            # 方框底色
            bg = (36, 44, 62) if alive else (26, 26, 30)
            border = self.GOLD if is_turn else ((95, 110, 135) if alive else (60, 60, 66))
            draw_translucent_rect(self.screen, card, bg, alpha=140, border_radius=10)  # 角色方框底色改為半透明

            # 方框內：等比例放大填滿方框的角色 PNG 圖片（使用 set_clip 裁切不溢出）
            inner_rect = card.inflate(-4, -4)
            char_surf = self._get_character_surface(characters.get(p, ""), inner_rect.width, inner_rect.height, cover=True)
            if char_surf:
                if not alive:
                    char_surf = char_surf.copy()
                    char_surf.set_alpha(90)
                old_clip = self.screen.get_clip()
                self.screen.set_clip(inner_rect)
                self.screen.blit(char_surf, char_surf.get_rect(center=inner_rect.center))
                self.screen.set_clip(old_clip)

            # 繪製方框外框線
            pygame.draw.rect(self.screen, border, card, 3 if is_turn else 2, border_radius=10)

            # 懸浮於角色圖片底部的開槍／手銬按鈕
            if self.selecting_handcuff_target:
                b_txt = "套上手銬" if (p != self.username and alive) else "不可選擇"
                b_col = (180, 120, 40)
            else:
                b_txt = "朝自己開槍" if p == self.username else "朝對手開槍"
                b_col = (165, 48, 48) if p != self.username else (110, 70, 145)

            sbtn = Button((cx + 12, frame_y + frame_h - 42, card_w - 24, 32), b_txt, color=b_col, hover=(200, 72, 72))
            sbtn.enabled = is_my_turn and alive and (not self.selecting_handcuff_target or p != self.username)
            sbtn.draw(self.screen, self.font_sm, mpos)
            self.dynamic_shoot_btns.append((sbtn, p))

        # 3. 中央命運賭桌與霰彈槍視覺區
        table_rect = pygame.Rect(24, 312, 736, 195)
        draw_translucent_rect(self.screen, table_rect, (24, 32, 40), alpha=140, border_radius=12)  # 中央賭桌改為較透的半透明，方便看清背景
        pygame.draw.rect(self.screen, (72, 90, 108), table_rect, 2, border_radius=12)

        # 繪製中央武器圖片：發動RPG時切換為火箭炮，發射後自動切回槍枝
        if gs.get("saw_active"):
            weapon_surf = self._get_weapon_surface(
                ["rocket.png", "rpg.png", "bazooka.png", "螢幕擷取畫面 2026-12-07 200841-1.png.png"],
                340, 86
            )
        else:
            weapon_surf = self._get_weapon_surface(
                ["gun.png", "shotgun.png", "rifle.png", "螢幕擷取畫面 2026-11-30 210518-1.png.png"],
                340, 86
            )

        if weapon_surf:
            self.screen.blit(weapon_surf, weapon_surf.get_rect(center=(392, 400)))
        else:
            # 若尚未放入武器圖檔，保留原本幾何圖示作為後備
            gun_col = (225, 95, 60) if gs.get("saw_active") else (165, 175, 190)
            pygame.draw.rect(self.screen, gun_col, (265, 388, 250, 22), border_radius=4)    # 槍管
            pygame.draw.rect(self.screen, (115, 72, 42), (195, 392, 78, 34), border_radius=6)  # 槍托
            pygame.draw.rect(self.screen, (95, 105, 120), (315, 410, 75, 14), border_radius=3) # 護木
        if gs.get("saw_active"):
            self._draw_text(" RPG已發動：本發實彈傷害 x2 ", self.font_md, (245, 110, 75), (392, 342), center=True)
        else:
            self._draw_text("對自己擊發空包彈可獲額外一回合", self.font_sm, self.TEXT_MUTED, (392, 342), center=True)

        # 放大鏡私密透視結果橫幅（僅自己畫面可見）
        if self.private_peek_text and time.time() < self.private_peek_until:
            peek_rect = pygame.Rect(140, 444, 504, 44)
            pygame.draw.rect(self.screen, (48, 34, 78), peek_rect, border_radius=8)
            pygame.draw.rect(self.screen, self.GOLD, peek_rect, 2, border_radius=8)
            self._draw_text(self.private_peek_text, self.font_md, self.GOLD, peek_rect.center, center=True)
        elif self.status_banner:
            self._draw_text(self.status_banner, self.font_sm, self.status_color, (392, 466), center=True)

        # 4. 底部個人道具欄
        inv_rect = pygame.Rect(24, 522, 736, 154)
        draw_translucent_rect(self.screen, inv_rect, self.CARD_BG, alpha=140, border_radius=10)  # 底部道具欄改為半透明
        self._draw_text("我的道具欄（點擊使用；滑鼠懸停可看說明）：", self.font_md, self.GOLD, (40, 534))

        self.dynamic_item_btns = []
        my_items = gs.get("items", {}).get(self.username, [])
        hovered_desc = ""
        if not my_items:
            self._draw_text("本輪道具已用盡，等待下輪重新補發", self.font_sm, self.TEXT_MUTED, (40, 582))
        else:
            for idx, item_id in enumerate(my_items):
                name, desc = ITEM_INFO.get(item_id, (item_id, ""))
                ibtn = Button((40 + idx * 175, 574, 162, 48), name, color=(48, 72, 108), hover=(70, 105, 155))
                ibtn.enabled = is_my_turn and gs["alive"].get(self.username, False)
                ibtn.draw(self.screen, self.font_md, mpos)
                self.dynamic_item_btns.append((ibtn, item_id))
                if ibtn.rect.collidepoint(mpos):
                    hovered_desc = f"【{name}】{desc}"

        if hovered_desc:
            self._draw_text(hovered_desc, self.font_sm, self.TEXT_LIGHT, (40, 638))

        # 5. 右側事件紀錄與即時聊天室
        self._render_chat_sidebar(mpos, full_height=False)

    def _render_chat_sidebar(self, mpos, full_height: bool):
        """繪製右側欄位：可滾動之戰局事件紀錄（上方）與可滾動之即時對戰聊天室（下方）。"""
        if not full_height:
            self.log_panel.draw(
                self.screen,
                pygame.Rect(780, 96, 342, 245),
                "戰局事件紀錄",
                self.GOLD,
                self.font_md,
                self.font_sm,
                self.TEXT_LIGHT,
                self.CARD_BG,
                bottom_padding=10,
            )

        chat_y = 96 if full_height else 354
        chat_h = 578 if full_height else 322
        self.chat_panel.draw(
            self.screen,
            pygame.Rect(780, chat_y, 342, chat_h),
            "即時聊天室（隨時可發言）",
            self.EMERALD,
            self.font_md,
            self.font_sm,
            self.TEXT_LIGHT,
            self.CARD_BG,
            bottom_padding=52,  # 底部預留聊天輸入框空間
        )

        self.in_chat.draw(self.screen, self.font_sm)
        self.btn_send_chat.draw(self.screen, self.font_sm, mpos)

    def _render_overlay(self, title: str, lines: list, accent, mpos):
        """繪製半透明背景之系統彈窗（勝負結算或異常斷線警示）。"""
        dim = pygame.Surface((self.WIDTH, self.HEIGHT), pygame.SRCALPHA)
        dim.fill((0, 0, 0, 175))
        self.screen.blit(dim, (0, 0))

        box = pygame.Rect(300, 210, 540, 285)
        pygame.draw.rect(self.screen, (28, 34, 46), box, border_radius=12)
        pygame.draw.rect(self.screen, accent, box, 2, border_radius=12)
        self._draw_text(title, self.font_lg, accent, (570, 250), center=True)
        for i, line in enumerate(lines):
            self._draw_text(line, self.font_md, self.TEXT_LIGHT, (570, 305 + i * 34), center=True)
        self.btn_overlay_ok.draw(self.screen, self.font_md, mpos)

    # -------------------- 60 FPS 主遊戲迴圈 --------------------
    def run(self):
        """Client 主迴圈：每幀執行「事件讀取 → 非阻塞 select 網路收發 → 畫面渲染」。"""
        while True:
            # 1. 處理滑鼠與鍵盤事件
            for event in pygame.event.get():
                self._handle_event(event)

            # 2. Unit 8: 非阻塞檢查網路封包（timeout=0，完全不凍結 Pygame 畫面）
            if self.net.connected:
                for msg in self.net.poll():
                    self._process_server_message(msg)
                if not self.net.connected and self.net.disconnect_reason:
                    self.disconnect_alert = self.net.disconnect_reason

            # 3. 繪製當前畫面並鎖定 60 FPS（兼顧流暢度與避免 CPU 空轉）
            self._render()
            pygame.display.flip()
            self.clock.tick(60)


if __name__ == "__main__":
    app = SchicksalClientApp()
    app.run()