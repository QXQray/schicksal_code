"""
Schicksal (命運) - WebSocket <-> TCP+TLS 網頁橋接伺服器（含角色、武器、背景圖與音效資源服務）
保留原本 server.py 與 protocol.py 的 TLS 加密、4-Byte 長度標頭與心跳協定，
讓每個瀏覽器分頁對應一條獨立的 TCP+TLS Client 連線。
"""

import asyncio
import json
import socket
import ssl
import struct
import time
from pathlib import Path
from typing import Optional

import uvicorn
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse

import protocol

BASE_DIR = Path(__file__).resolve().parent
HTML_PATH = BASE_DIR / "web_client.html"
CER_PATH = BASE_DIR / "server.cer"

TCP_PORT = getattr(protocol, "TCP_PORT", 55555)
UDP_PORT = getattr(protocol, "UDP_PORT", 55556)
HEADER_FORMAT = getattr(protocol, "HEADER_FORMAT", "!I")
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)
CHARACTER_DIR = getattr(protocol, "CHARACTER_DIR", "characters")
MAX_HP = getattr(protocol, "MAX_HP", 4)
ITEM_INFO = getattr(protocol, "ITEM_INFO", {})

ALLOWED_IMG_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".gif"}
WEAPON_CANDIDATES = {
    "normal": [
        "gun.png",
        "shotgun.png",
        "rifle.png",
        "螢幕擷取畫面 2026-11-30 210518-1.png.png",
    ],
    "rpg": [
        "rocket.png",
        "rpg.png",
        "bazooka.png",
        "螢幕擷取畫面 2026-12-07 200841-1.png.png",
    ],
}
SOUND_CANDIDATES = {
    "live": ["shoot_live.wav", "shoot_live.mp3", "shoot_live.ogg"],
    "blank": ["shoot_blank.wav", "shoot_blank.mp3", "shoot_blank.ogg"],
    "rpg": ["shoot_rpg.wav", "shoot_rpg.mp3", "shoot_rpg.ogg"],
}

app = FastAPI(title="Schicksal Web Bridge")


def get_lan_ip() -> str:
    """自動偵測本機區網 IP（僅供啟動提示用）"""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"


def create_client_ssl_context() -> ssl.SSLContext:
    """比照 client.py 建立 TLS 客戶端驗證環境"""
    if CER_PATH.exists():
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(CER_PATH))
        ctx.check_hostname = False
        return ctx

    # 若資料夾無 server.cer 則切為測試模式（仍保持 TLS 加密）
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _safe_find_image(filename: str, folders: tuple[Path, ...]) -> Optional[Path]:
    """安全驗證檔名並於指定資料夾依序尋找圖片檔，防止目錄穿越"""
    safe_name = Path(filename).name
    if (
        not safe_name
        or safe_name != filename
        or Path(safe_name).suffix.lower() not in ALLOWED_IMG_EXTS
    ):
        return None

    base_resolved = BASE_DIR.resolve()
    for folder in folders:
        candidate = (folder / safe_name).resolve()
        try:
            candidate.relative_to(base_resolved)
        except ValueError:
            continue
        if candidate.is_file():
            return candidate
    return None


def find_character_file(filename: str) -> Optional[Path]:
    """比照 client.py 從 characters/ 或專案同層目錄安全尋找角色圖片"""
    return _safe_find_image(filename, (BASE_DIR / CHARACTER_DIR, BASE_DIR))


def find_background_file(filename: str) -> Optional[Path]:
    """比照 client.py 從 backgrounds/、assets/ 或專案同層目錄安全尋找背景圖片"""
    return _safe_find_image(
        filename, (BASE_DIR / "backgrounds", BASE_DIR / "assets", BASE_DIR)
    )


def find_weapon_file(kind: str) -> Optional[Path]:
    """比照 client.py 依序從 weapons/、assets/ 與專案同層目錄尋找武器圖片"""
    names = WEAPON_CANDIDATES.get(kind)
    if not names:
        return None
    for name in names:
        for folder in ("weapons", "assets", ""):
            candidate = (BASE_DIR / folder / name) if folder else (BASE_DIR / name)
            if candidate.is_file():
                return candidate
    return None


def find_sound_file(kind: str) -> Optional[Path]:
    """比照 client.py 依序從 sounds/、assets/ 與專案同層目錄尋找射擊音效檔"""
    names = SOUND_CANDIDATES.get(kind)
    if not names:
        return None
    for name in names:
        for folder in ("sounds", "assets", ""):
            candidate = (BASE_DIR / folder / name) if folder else (BASE_DIR / name)
            if candidate.is_file():
                return candidate
    return None


def discover_lan_servers_sync(timeout: float = 1.0) -> list[dict]:
    """透過 UDP Broadcast 探索區網內運行中的 Schicksal Server"""
    magic = getattr(protocol, "UDP_MAGIC_DISCOVER", "DISCOVER_SCHICKSAL_V1")
    payload = json.dumps({"magic": magic}).encode("utf-8")

    targets = list(dict.fromkeys(["255.255.255.255", "127.0.0.1", get_lan_ip()]))
    found: dict[tuple[str, int], dict] = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.settimeout(0.25)
        for target in targets:
            try:
                sock.sendto(payload, (target, UDP_PORT))
            except OSError:
                pass

        end_time = time.monotonic() + timeout
        while time.monotonic() < end_time:
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                if found:
                    break
                continue
            except OSError:
                break

            try:
                info = json.loads(data.decode("utf-8"))
                if not isinstance(info, dict):
                    continue
                ip = info.get("ip") or addr[0]
                port = int(info.get("tcp_port") or info.get("port") or TCP_PORT)
                found[(ip, port)] = {
                    "host": ip,
                    "port": port,
                    "name": info.get("server_name") or info.get("name") or "Schicksal Server",
                    "rooms": info.get(
                        "rooms_count", info.get("rooms", info.get("room_count", 0))
                    ),
                    "players": info.get(
                        "online_count",
                        info.get(
                            "online_players",
                            info.get("player_count", info.get("players", 0)),
                        ),
                    ),
                }
            except Exception:
                continue
    finally:
        sock.close()

    return list(found.values())


@app.get("/", response_class=HTMLResponse)
async def serve_index():
    if not HTML_PATH.exists():
        return HTMLResponse(
            "<h2>找不到 web_client.html，請確認已放在與 web_bridge.py 同一個資料夾。</h2>",
            status_code=500,
        )
    return HTMLResponse(HTML_PATH.read_text(encoding="utf-8"))


@app.get("/api/discover")
async def api_discover():
    servers = await asyncio.to_thread(discover_lan_servers_sync)
    return JSONResponse({"servers": servers})


@app.get("/api/meta")
async def api_meta():
    """提供 protocol.py 的遊戲常數、道具說明、武器圖片與真實音效可用狀態給前端"""
    items_payload = {}
    for item_id, pair in ITEM_INFO.items():
        if isinstance(pair, (list, tuple)) and len(pair) >= 2:
            items_payload[item_id] = {"name": str(pair[0]), "desc": str(pair[1])}
    return JSONResponse(
        {
            "max_hp": MAX_HP,
            "item_info": items_payload,
            "weapons": {
                "normal": find_weapon_file("normal") is not None,
                "rpg": find_weapon_file("rpg") is not None,
            },
            "sounds": {
                "live": find_sound_file("live") is not None,
                "blank": find_sound_file("blank") is not None,
                "rpg": find_sound_file("rpg") is not None,
            },
        }
    )


@app.get("/api/assets/character/{filename}")
async def api_character_image(filename: str):
    path = find_character_file(filename)
    if not path:
        raise HTTPException(status_code=404, detail="找不到角色圖片")
    return FileResponse(path)


@app.get("/api/assets/background/{filename}")
async def api_background_image(filename: str):
    path = find_background_file(filename)
    if not path:
        raise HTTPException(status_code=404, detail="找不到背景圖片")
    return FileResponse(path)


@app.get("/api/assets/weapon/{kind}")
async def api_weapon_image(kind: str):
    path = find_weapon_file(kind)
    if not path:
        raise HTTPException(status_code=404, detail="找不到武器圖片")
    return FileResponse(path)


@app.get("/api/assets/sound/{kind}")
async def api_sound_file(kind: str):
    path = find_sound_file(kind)
    if not path:
        raise HTTPException(status_code=404, detail="找不到音效檔案")
    return FileResponse(path)


async def read_framed_message(reader: asyncio.StreamReader) -> dict:
    """讀取 protocol.py 規範之 4-Byte !I 長度標頭 + UTF-8 JSON 封包"""
    header = await reader.readexactly(HEADER_SIZE)
    (body_len,) = struct.unpack(HEADER_FORMAT, header)
    if body_len <= 0 or body_len > 4 * 1024 * 1024:
        raise ValueError(f"非法的封包長度: {body_len}")
    body = await reader.readexactly(body_len)
    return json.loads(body.decode("utf-8"))


@app.websocket("/ws")
async def websocket_bridge(ws: WebSocket):
    await ws.accept()

    tcp_reader: Optional[asyncio.StreamReader] = None
    tcp_writer: Optional[asyncio.StreamWriter] = None
    reader_task: Optional[asyncio.Task] = None
    heartbeat_task: Optional[asyncio.Task] = None
    last_server_seen: float = 0.0

    async def close_tcp():
        nonlocal tcp_reader, tcp_writer, reader_task, heartbeat_task
        current = asyncio.current_task()
        for task in (heartbeat_task, reader_task):
            if task and task is not current and not task.done():
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
        heartbeat_task = None
        reader_task = None

        if tcp_writer is not None:
            try:
                tcp_writer.close()
                await tcp_writer.wait_closed()
            except Exception:
                pass
        tcp_reader = None
        tcp_writer = None

    async def heartbeat_loop(writer: asyncio.StreamWriter):
        """比照 client.py，每 5 秒主動發送 HEARTBEAT_PING 給 server.py，並檢查 15 秒逾時"""
        try:
            while True:
                await asyncio.sleep(5.0)
                if asyncio.get_running_loop().time() - last_server_seen > 15.0:
                    await ws.send_json(
                        {
                            "type": "BRIDGE_DISCONNECTED",
                            "message": "遊戲伺服器超過 15 秒未回應心跳封包，連線已逾時中斷。",
                        }
                    )
                    await close_tcp()
                    return
                writer.write(protocol.pack_message({"type": "HEARTBEAT_PING"}))
                await writer.drain()
        except asyncio.CancelledError:
            raise
        except Exception:
            pass

    async def server_to_browser_loop(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ):
        """持續接收 server.py 推播的封包並轉發給瀏覽器"""
        nonlocal last_server_seen
        try:
            while True:
                msg = await read_framed_message(reader)
                last_server_seen = asyncio.get_running_loop().time()
                msg_type = msg.get("type")

                if msg_type == "HEARTBEAT_PONG":
                    continue
                if msg_type == "HEARTBEAT_PING":
                    writer.write(protocol.pack_message({"type": "HEARTBEAT_PONG"}))
                    await writer.drain()
                    continue

                await ws.send_json(msg)
        except asyncio.CancelledError:
            raise
        except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError, OSError) as exc:
            try:
                await ws.send_json(
                    {
                        "type": "BRIDGE_DISCONNECTED",
                        "message": f"與遊戲伺服器之連線已中斷（{exc.__class__.__name__}）",
                    }
                )
            except Exception:
                pass
        except Exception as exc:
            try:
                await ws.send_json(
                    {
                        "type": "BRIDGE_DISCONNECTED",
                        "message": f"讀取伺服器封包異常：{exc}",
                    }
                )
            except Exception:
                pass

    try:
        while True:
            data = await ws.receive_json()
            bridge_cmd = data.get("bridge_cmd")

            # 1. 瀏覽器請求建立 TCP + TLS 連線至 server.py
            if bridge_cmd == "CONNECT":
                await close_tcp()
                host = str(data.get("host", "127.0.0.1")).strip()
                try:
                    port = int(data.get("port", TCP_PORT))
                except (TypeError, ValueError):
                    await ws.send_json(
                        {"type": "BRIDGE_CONNECT_RES", "ok": False, "message": "Port 格式錯誤"}
                    )
                    continue

                if not host:
                    await ws.send_json(
                        {"type": "BRIDGE_CONNECT_RES", "ok": False, "message": "請輸入伺服器 IP 或網址"}
                    )
                    continue

                ssl_ctx = create_client_ssl_context()
                try:
                    tcp_reader, tcp_writer = await asyncio.wait_for(
                        asyncio.open_connection(
                            host=host,
                            port=port,
                            ssl=ssl_ctx,
                            server_hostname=host,
                        ),
                        timeout=6.0,
                    )
                except Exception as exc:
                    await ws.send_json(
                        {
                            "type": "BRIDGE_CONNECT_RES",
                            "ok": False,
                            "message": f"連線失敗：{exc}",
                        }
                    )
                    continue

                last_server_seen = asyncio.get_running_loop().time()
                reader_task = asyncio.create_task(
                    server_to_browser_loop(tcp_reader, tcp_writer)
                )
                heartbeat_task = asyncio.create_task(heartbeat_loop(tcp_writer))
                await ws.send_json(
                    {
                        "type": "BRIDGE_CONNECT_RES",
                        "ok": True,
                        "message": f"已建立 TLS 安全連線至 {host}:{port}",
                        "cert_verified": CER_PATH.exists(),
                    }
                )
                continue

            # 2. 瀏覽器主動中斷連線
            if bridge_cmd == "DISCONNECT":
                if tcp_writer is not None:
                    try:
                        tcp_writer.write(protocol.pack_message({"type": "QUIT"}))
                        await tcp_writer.drain()
                    except Exception:
                        pass
                await close_tcp()
                await ws.send_json(
                    {"type": "BRIDGE_DISCONNECTED", "message": "已主動中斷連線", "manual": True}
                )
                continue

            # 3. 轉發遊戲 JSON 協定封包至 server.py
            if tcp_writer is None:
                await ws.send_json(
                    {"type": "ERROR", "message": "尚未連線至遊戲伺服器，請重新建立連線。"}
                )
                continue

            try:
                packed = protocol.pack_message(data)
                tcp_writer.write(packed)
                await tcp_writer.drain()
            except Exception as exc:
                await close_tcp()
                await ws.send_json(
                    {
                        "type": "BRIDGE_DISCONNECTED",
                        "message": f"傳送封包失敗，連線已中斷：{exc}",
                    }
                )

    except WebSocketDisconnect:
        pass
    finally:
        await close_tcp()


if __name__ == "__main__":
    lan_ip = get_lan_ip()
    web_port = 8000
    print("=" * 64)
    print("[Schicksal Web Bridge] 網頁橋接伺服器啟動成功！")
    print(f"  本機開啟網址 : http://127.0.0.1:{web_port}")
    print(f"  區網開啟網址 : http://{lan_ip}:{web_port}")
    print(f"  憑證驗證模式 : {'嚴格驗證 (server.cer)' if CER_PATH.exists() else 'Lab 測試模式 (無 server.cer)'}")
    print(f"  角色圖檔目錄 : {BASE_DIR / CHARACTER_DIR}")
    print(f"  背景圖檔目錄 : {BASE_DIR / 'backgrounds'}")
    print(
        f"  武器圖片狀態 : 一般槍={'已載入' if find_weapon_file('normal') else '預設圖示'} / "
        f"RPG={'已載入' if find_weapon_file('rpg') else '預設圖示'}"
    )
    print(
        f"  真實音效狀態 : 實彈={'已載入' if find_sound_file('live') else '合成音'} / "
        f"空包彈={'已載入' if find_sound_file('blank') else '合成音'} / "
        f"RPG={'已載入' if find_sound_file('rpg') else '無(沿用實彈音)'}"
    )
    print("=" * 64)
    uvicorn.run(app, host="0.0.0.0", port=web_port, log_level="warning")