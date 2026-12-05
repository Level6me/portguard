# -*- coding: utf-8 -*-
"""PortGuard -> Poster 推送桥接层。

设计目标：
1. 只依赖标准库 + core/poster_client.py，符合 PortGuard 零重型依赖的定位；
2. 所有推送都在后台线程里做，失败静默，绝不影响内核封禁主链路；
3. Push Key 只从 config.json 读取，不写日志、不随响应返回；
4. Base URL 做 SSRF 校验，默认拒绝私网/环回地址（可显式开启）。
"""
import ipaddress
import re
import socket
import threading
import time
import urllib.parse
from collections import deque

from core.db import get_db, load_config
from core.poster_client import PosterClient

OVERVIEW_CARD_KEY = "portguard-security-overview"

def _safe_slug(value, limit=48, allow_slash=False):
    """把用户输入规整为 Poster 频道/子频道 slug，避免注入换行或路径片段。"""
    text = re.sub(r"[\r\n\t]+", " ", str(value or ""))
    pattern = r"[^A-Za-z0-9_./-]+" if allow_slash else r"[^A-Za-z0-9_.-]+"
    text = re.sub(pattern, "-", text).strip("-").lower()
    return text[:limit].strip("-")


# 后台并发上限，防止推送风暴拖垮防御进程
_MAX_CONCURRENT = 8
_SEMA = threading.BoundedSemaphore(_MAX_CONCURRENT)

_WORKERS_STARTED = False
_WORKERS_LOCK = threading.Lock()
_LAST_REPORT_DATE = ""

_RECENT_BANS = deque(maxlen=512)
_RECENT_BANS_LOCK = threading.Lock()
_LAST_WAVE_TS = 0.0

# 事件名 -> 配置开关
_EVENT_SWITCH = {
    "ban": "notify_ban",
    "unban": "notify_unban",
    "new_port": "notify_new_port",
    "c2": "notify_c2",
    "ops": "notify_ops",
    "cluster": "notify_cluster",
    "report": "notify_report",
    "wave": "notify_wave",
}

# 推送任务：类型 -> 可选策略
TASK_TYPES = ("realtime", "scheduled")
TASK_STRATEGIES = (
    "ban", "wave", "unban", "new_port", "c2", "ops", "cluster",
    "report", "live_card",
)
_REALTIME_STRATEGIES = ("ban", "wave", "unban", "new_port", "c2", "ops", "cluster")
_SCHEDULED_STRATEGIES = ("report", "live_card")
_STRATEGY_LABELS = {
    "ban": "封禁告警", "wave": "攻击潮聚合", "unban": "人工解封",
    "new_port": "新增监听端口", "c2": "C2 失陷告警", "ops": "运维事件",
    "cluster": "集群与策略变更", "report": "每日安全日报",
    "live_card": "安全概览实时卡",
}


def _clamp_int(value, default, lo, hi):
    try:
        return max(lo, min(hi, int(value)))
    except (TypeError, ValueError):
        return default


def normalize_tasks(raw, legacy=None):
    """规范化推送任务列表。

    - raw 为 list：按任务定义返回（允许空列表，表示不使用任务）；
    - raw 缺失：按旧版事件开关生成等价任务，保证升级后行为不丢失。
    """
    if isinstance(raw, list):
        tasks = []
        for i, item in enumerate(raw):
            if not isinstance(item, dict):
                continue
            ttype = str(item.get("type") or "realtime")
            if ttype not in TASK_TYPES:
                ttype = "realtime"
            events = item.get("events")
            if not isinstance(events, list):
                events = [str(item.get("strategy") or "")]
            events = [str(e) for e in events if str(e) in TASK_STRATEGIES]
            if not events:
                continue
            # 任务类型与策略保持一致，避免定时策略落到实时分发里
            allowed = _SCHEDULED_STRATEGIES if ttype == "scheduled" else _REALTIME_STRATEGIES
            events = [e for e in events if e in allowed]
            if not events:
                continue
            raw_id = str(item.get("id") or "")
            safe_id = re.sub(r"[^A-Za-z0-9_-]", "", raw_id)[:64]
            if not safe_id:
                safe_id = "task_%d_%d" % (int(time.time()), i)
            tasks.append({
                "id": safe_id,
                "name": str(item.get("name") or _STRATEGY_LABELS.get(events[0], "推送任务"))[:80],
                "type": ttype,
                "events": events,
                "enabled": bool(item.get("enabled", True)),
                "channel": _safe_slug(item.get("channel"), 48, allow_slash=True),
                "subchannel": _safe_slug(item.get("subchannel") or item.get("sub_channel"), 32),
                "hour": _clamp_int(item.get("hour", 9), 9, 0, 23),
                "interval": _clamp_int(item.get("interval", 60), 60, 30, 86400),
                "threshold": _clamp_int(item.get("threshold", 8), 8, 2, 1000),
                "window": _clamp_int(item.get("window", 60), 60, 5, 86400),
            })
        return tasks

    legacy = legacy if isinstance(legacy, dict) else {}
    realtime = [e for e in _REALTIME_STRATEGIES if legacy.get(_EVENT_SWITCH[e])]
    scheduled = []
    if legacy.get("notify_report"):
        scheduled.append("report")
    if legacy.get("live_card_enabled"):
        scheduled.append("live_card")
    tasks = []
    if realtime:
        tasks.append({
            "id": "legacy_realtime", "name": "实时安全事件（兼容旧配置）",
            "type": "realtime", "events": realtime, "enabled": True, "channel": "", "subchannel": "",
            "hour": 9, "interval": 60,
            "threshold": _clamp_int(legacy.get("wave_threshold"), 8, 2, 1000),
            "window": _clamp_int(legacy.get("wave_window_seconds"), 60, 5, 86400),
        })
    if scheduled:
        tasks.append({
            "id": "legacy_scheduled", "name": "周期汇总（兼容旧配置）",
            "type": "scheduled", "events": scheduled, "enabled": True, "channel": "", "subchannel": "",
            "hour": _clamp_int(legacy.get("report_hour"), 9, 0, 23),
            "interval": _clamp_int(legacy.get("live_card_interval_seconds"), 60, 30, 86400),
            "threshold": 8, "window": 60,
        })
    return tasks


def _task_pc(pc, task):
    """任务可覆盖默认频道/子频道，其余服务器配置共用全局设置。"""
    merged = dict(pc)
    channel = _safe_slug((task or {}).get("channel"), 48, allow_slash=True)
    if channel:
        merged["channel"] = channel
    subchannel = _safe_slug((task or {}).get("subchannel") or (task or {}).get("sub_channel"), 32)
    if subchannel:
        merged["subchannel"] = subchannel
    return merged


def _target_channel(pc):
    channel = _safe_slug(pc.get("channel"), 48, allow_slash=True) or "portguard"
    subchannel = _safe_slug(pc.get("subchannel"), 32)
    return channel + ("." + subchannel if subchannel else "")


def _task_card_key(task):
    return OVERVIEW_CARD_KEY + ":" + str((task or {}).get("id") or "default")


# ---------------------------------------------------------------------------
# 配置与 URL 校验
# ---------------------------------------------------------------------------

def get_poster_config(cfg=None):
    """读取 poster_push 配置，返回合并了默认值的字典。"""
    if cfg is None:
        from core.db import load_config
        cfg = load_config()
    defaults = {
        "enabled": False,
        "base_url": "",
        "push_key": "",
        "channel": "portguard",
        "subchannel": "",
        "source": "portguard",
        "allow_private_endpoint": False,
        "notify_ban": True,
        "notify_unban": False,
        "notify_new_port": True,
        "notify_c2": True,
        "notify_ops": True,
        "notify_cluster": True,
        "notify_report": True,
        "notify_wave": True,
        "live_card_enabled": False,
        "live_card_interval_seconds": 60,
        "report_hour": 9,
        "wave_threshold": 8,
        "wave_window_seconds": 60,
        "tasks": [],
    }
    raw = cfg.get("poster_push") if isinstance(cfg, dict) else None
    if not isinstance(raw, dict):
        defaults["tasks"] = normalize_tasks(None, defaults)
        return defaults
    result = dict(defaults)
    for key in defaults:
        if key in raw:
            result[key] = raw[key]
    result["tasks"] = normalize_tasks(raw.get("tasks"), raw)
    return result


def _check_ip_obj(ip_obj, allow_private):
    """拒绝任何链路本地/元数据/保留地址；私网与环回需显式开启。"""
    if ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_unspecified:
        return False, "拒绝访问链路本地、组播或保留地址（含云元数据 169.254.169.254）"
    if ip_obj.is_loopback or ip_obj.is_private:
        if not allow_private:
            return False, "目标为私网/环回地址，请先在配置中开启「允许私网 Poster 地址」"
    return True, ""


def validate_endpoint(base_url, allow_private=False):
    """校验 Poster 服务地址，防止把推送功能变成 SSRF 跳板。"""
    url = str(base_url or "").strip()
    if not url:
        return False, "请先填写 Poster 服务地址"
    try:
        parsed = urllib.parse.urlsplit(url)
    except Exception:
        return False, "服务地址格式不正确"
    if parsed.scheme not in ("http", "https"):
        return False, "仅支持 http:// 或 https:// 地址"
    if parsed.username or parsed.password:
        return False, "服务地址中不允许包含用户名或密码"
    if not parsed.hostname or parsed.fragment:
        return False, "服务地址缺少主机名或包含非法的 # 片段"
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        return False, "服务地址端口不合法"
    if not (1 <= port <= 65535):
        return False, "服务地址端口不合法"

    host = parsed.hostname.strip("[]")
    try:
        ip_obj = ipaddress.ip_address(host)
        return _check_ip_obj(ip_obj, bool(allow_private))
    except ValueError:
        pass

    # 域名：解析出的所有地址都必须安全，避免 DNS 指向私网
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except Exception:
        return False, "无法解析 Poster 服务域名"
    if not infos:
        return False, "无法解析 Poster 服务域名"
    for info in infos:
        try:
            ip_obj = ipaddress.ip_address(info[4][0])
        except (ValueError, IndexError):
            return False, "域名解析结果不合法"
        ok, err = _check_ip_obj(ip_obj, bool(allow_private))
        if not ok:
            return False, err
    return True, ""


def _build_client(pc):
    return PosterClient(
        str(pc.get("base_url") or "").strip(),
        str(pc.get("push_key") or "").strip(),
        source=str(pc.get("source") or "portguard"),
        timeout=6.0,
        max_retries=1,
    )


# ---------------------------------------------------------------------------
# 消息构造
# ---------------------------------------------------------------------------

def _level_of(text):
    text = str(text or "")
    if any(k in text for k in ("极高危", "critical", "失陷", "攻击潮")):
        return "critical"
    if any(k in text for k in ("高危", "high")):
        return "timeSensitive"
    if any(k in text for k in ("中危", "warning")):
        return "active"
    return "active"


_LEVEL_ALIASES = {
    "high": "timeSensitive",
    "urgent": "timeSensitive",
    "warning": "active",
    "emergency": "critical",
    "fatal": "critical",
    "low": "passive",
    "silent": "passive",
    "info": "active",
    "normal": "active",
}


def _canonical_level(level):
    text = str(level or "active").strip()
    return _LEVEL_ALIASES.get(text, text)


def _tone_of(level):
    return {
        "critical": "danger",
        "timeSensitive": "warning",
        "active": "accent",
        "passive": "neutral",
    }.get(_canonical_level(level), "accent")


def _event_thread(event):
    return {
        "ban": "内核封禁",
        "unban": "人工解封",
        "new_port": "新增监听端口",
        "c2": "C2 失陷告警",
        "ops": "运维事件",
        "cluster": "集群与策略",
        "report": "安全报表",
        "wave": "攻击潮聚合",
    }.get(event, "安全事件")


def build_payload(event, title, body="", *, level=None, tone=None, metrics=None,
                  timeline=None, markdown=None, tags=None, actions=None,
                  card_key=None, summary=None, pc=None):
    """构造符合 poster.push.v1 规范的消息体。"""
    pc = pc or get_poster_config()
    level = _canonical_level(level or _level_of(event if event == "c2" else title))
    payload = {
        "channel": str(pc.get("channel") or "portguard").strip() or "portguard",
        "thread": _event_thread(event),
        "title": str(title)[:300],
        "level": level,
        "tone": tone or _tone_of(level),
        "source": str(pc.get("source") or "portguard"),
        "tags": ["PortGuard", _event_thread(event)] + [str(t)[:32] for t in (tags or [])[:8]],
        "body": str(body or "")[:200000],
        "meta": {"schema_version": 1, "source": "portguard", "event": event},
    }
    subchannel = _safe_slug(pc.get("subchannel"), 32)
    if subchannel:
        payload["subchannel"] = subchannel
    if summary:
        payload["summary"] = str(summary)[:280]
    if card_key:
        payload["card_key"] = str(card_key)[:80]
    blocks = []
    if metrics:
        items = []
        if isinstance(metrics, dict):
            items = [{"key": str(k)[:48], "label": str(v.get("label") or k)[:64],
                      "value": str(v.get("value", ""))[:120],
                      "unit": str(v.get("unit") or "")[:24],
                      "delta": str(v.get("delta") or "")[:32],
                      "tone": v.get("tone") or "accent"}
                     for k, v in metrics.items() if isinstance(v, dict)]
        else:
            for item in metrics:
                if not isinstance(item, dict):
                    continue
                items.append({
                    "key": str(item.get("key") or item.get("label") or "metric")[:48],
                    "label": str(item.get("label") or item.get("key") or "指标")[:64],
                    "value": str(item.get("value", ""))[:120],
                    "unit": str(item.get("unit") or "")[:24],
                    "delta": str(item.get("delta") or "")[:32],
                    "tone": item.get("tone") or "accent",
                })
        if items:
            blocks.append({"type": "metrics", "items": items[:24]})
    if timeline:
        blocks.append({"type": "timeline", "items": list(timeline)[:30]})
    if markdown:
        blocks.append({"type": "markdown", "text": str(markdown)[:200000]})
    if blocks:
        payload["blocks"] = blocks
    if actions:
        payload["actions"] = list(actions)[:8]
    return payload


def _send_sync(payload, pc=None):
    pc = pc or get_poster_config()
    ok, err = validate_endpoint(pc.get("base_url"), pc.get("allow_private_endpoint"))
    if not ok:
        return False, err
    if not str(pc.get("push_key") or "").strip():
        return False, "未配置 Poster Push Key"
    try:
        result = _build_client(pc).push(payload)
        return True, str(result.get("msg") or result.get("message") or "已推送到 Poster")
    except Exception as exc:
        # 绝不把 push_key 或完整 URL 带进错误文本
        return False, "Poster 推送失败: %s" % str(exc)[:200]


def _dispatch_async(payload, pc):
    if not _SEMA.acquire(blocking=False):
        return False
    def _runner():
        try:
            _send_sync(payload, pc)
        except Exception:
            pass
        finally:
            _SEMA.release()
    threading.Thread(target=_runner, daemon=True, name="PosterPush").start()
    return True


def _send_event(event, title, body="", pc=None, **kwargs):
    """按给定配置直接异步推送，不再做任务匹配（供定时任务与测试复用）。"""
    pc = pc or get_poster_config()
    payload = build_payload(event, title, body, pc=pc, **kwargs)
    return _dispatch_async(payload, pc)


def notify(event, title, body="", **kwargs):
    """异步推送一个事件。

    若配置了推送任务，则分发给所有匹配该事件的启用中实时任务；
    未配置任务时回退到旧版事件开关，保证升级前后行为一致。
    """
    pc = get_poster_config(kwargs.pop("cfg", None))
    if not pc.get("enabled"):
        return False
    tasks = [t for t in (pc.get("tasks") or [])
             if t.get("enabled") and t.get("type") == "realtime" and event in t.get("events", [])]
    if tasks:
        dispatched = False
        for task in tasks:
            try:
                if _send_event(event, title, body, pc=_task_pc(pc, task), **kwargs):
                    dispatched = True
            except Exception:
                pass
        return dispatched
    switch = _EVENT_SWITCH.get(event)
    if switch and not pc.get(switch):
        return False
    return _send_event(event, title, body, pc=pc, **kwargs)


def test_connection(cfg=None):
    """供控制台「测试发送」调用，同步返回结果。"""
    pc = get_poster_config(cfg)
    ok, err = validate_endpoint(pc.get("base_url"), pc.get("allow_private_endpoint"))
    if not ok:
        return {"success": False, "msg": err}
    payload = build_payload(
        "ops", "PortGuard 推送连通性测试",
        "如果你在 Poster 里看到这条消息，说明推送通道已配置成功。",
        pc=pc,
        metrics={"node": {"label": "节点", "value": "PortGuard"},
                 "status": {"label": "状态", "value": "OK", "tone": "success"}},
        timeline=[{"title": "测试时间", "text": time.strftime("%Y-%m-%d %H:%M:%S")}],
    )
    ok, msg = _send_sync(payload, pc)
    return {"success": ok, "msg": msg if ok else "测试失败: " + msg}


def _query_one(sql, params=()):
    """只读查询单行，异常时返回 None，不影响推送主流程。"""
    conn = None
    try:
        conn = get_db()
        row = conn.execute(sql, tuple(params)).fetchone()
        return dict(row) if row else None
    except Exception:
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _build_task_payload(event, pc, task):
    """按策略从当前系统真实数据生成消息；无数据时返回 (None, 原因)。"""
    now_text = time.strftime("%Y-%m-%d %H:%M:%S")

    if event == "ban":
        row = _query_one(
            "SELECT e.ip, e.port, e.port_name, e.category, e.level, e.country, "
            "e.attack_time, COALESCE(b.reason, '') AS reason "
            "FROM events e LEFT JOIN blacklist b ON b.ip = e.ip "
            "WHERE e.status = 'BANNED' ORDER BY e.timestamp DESC LIMIT 1")
        if not row:
            row = _query_one(
                "SELECT e.ip, e.port, e.port_name, e.category, e.level, e.country, "
                "e.attack_time, COALESCE(b.reason, '') AS reason "
                "FROM events e LEFT JOIN blacklist b ON b.ip = e.ip "
                "ORDER BY e.timestamp DESC LIMIT 1")
        if not row:
            return None, "当前暂无封禁事件"
        ip = str(row.get("ip") or "-")
        port = row.get("port") or "-"
        level = str(row.get("level") or "高危")
        reason = str(row.get("reason") or row.get("category") or "端口探测")
        country = str(row.get("country") or "分析中")
        payload = build_payload(
            "ban", "🛡️ 已阻断恶意地址 %s" % ip,
            "触发原因：%s\n目标端口：%s\n威胁等级：%s\n来源地域：%s\n时间：%s" % (
                reason, port, level, country, row.get("attack_time") or now_text),
            level=_level_of(level), pc=pc,
            metrics={
                "ip": {"label": "攻击 IP", "value": ip[:120], "tone": "danger"},
                "port": {"label": "目标端口", "value": str(port)},
                "level": {"label": "威胁等级", "value": level[:60]},
            },
            tags=[str(row.get("category") or ""), country])
        return payload, ""

    if event == "wave":
        window = _clamp_int(task.get("window"), 60, 5, 86400)
        row = _query_one(
            "SELECT COUNT(*) AS c, COUNT(DISTINCT ip) AS ips FROM events "
            "WHERE status = 'BANNED' AND timestamp >= ?",
            (int(time.time()) - window,))
        total = int((row or {}).get("c") or 0)
        ips = int((row or {}).get("ips") or 0)
        if not total:
            return None, "当前 %d 秒窗口内暂无封禁事件" % window
        payload = build_payload(
            "wave", "🚨 攻击潮聚合告警：%d 个地址在 %d 秒内被阻断" % (ips, window),
            "按当前任务窗口实时汇总。\n封禁事件：%d 条\n攻击 IP：%d 个\n时间：%s" % (
                total, ips, now_text),
            level="critical", pc=pc,
            metrics={
                "count": {"label": "窗口封禁数", "value": str(total), "tone": "danger"},
                "ips": {"label": "攻击 IP", "value": str(ips)},
                "window": {"label": "统计窗口", "value": "%d 秒" % window},
            })
        return payload, ""

    if event == "unban":
        row = _query_one(
            "SELECT ip, unban_time, source_node FROM unbanned_ips "
            "ORDER BY timestamp DESC LIMIT 1")
        if not row:
            return None, "当前暂无解封记录"
        ip = str(row.get("ip") or "-")
        operator = str(row.get("source_node") or "控制台")
        payload = build_payload(
            "unban", "🔓 已解封 %s" % ip,
            "操作人：%s\n解封时间：%s\n汇总时间：%s" % (
                operator, row.get("unban_time") or "-", now_text),
            level="passive", pc=pc,
            metrics={"ip": {"label": "已解封 IP", "value": ip[:120]}})
        return payload, ""

    if event == "new_port":
        try:
            from sentry_daemon import get_raw_kernel_listen_ports_with_details
            details = get_raw_kernel_listen_ports_with_details() or {}
        except Exception:
            details = {}
        if not details:
            return None, "当前未获取到监听端口（仅支持 Linux /proc）"
        items = sorted(details.values(), key=lambda x: x.get("port", 0))[:20]
        timeline = [{
            "title": "端口 %s" % item.get("port"),
            "text": "%s (PID %s)" % (item.get("process") or "未知进程", item.get("pid") or "-"),
        } for item in items]
        payload = build_payload(
            "new_port", "🆕 当前监听端口快照（%d 个）" % len(details),
            "按当前任务策略实时读取内核 LISTEN 端口。\n时间：%s" % now_text,
            level="active", pc=pc, timeline=timeline,
            metrics={"ports": {"label": "监听端口", "value": str(len(details))}})
        return payload, ""

    if event == "c2":
        try:
            from sentry_daemon import check_c2_compromise_connections
            alerts = check_c2_compromise_connections(force=True) or []
        except Exception:
            alerts = []
        if not alerts:
            return None, "当前未发现 C2 失陷告警"
        timeline = [{
            "title": str(a.get("remote_ip") or "未知 IP"),
            "text": "%s · %s · %s" % (
                a.get("direction_desc") or a.get("direction") or "-",
                a.get("process") or "未知进程", a.get("reason") or "可疑连线")[:1000],
            "tone": "danger",
        } for a in alerts[:10] if isinstance(a, dict)]
        payload = build_payload(
            "c2", "🚨 疑似 C2 反向连线失陷告警（%d 条）" % len(alerts),
            "检测到主机与可疑地址建立连接，请立即排查进程与出站规则。\n时间：%s" % now_text,
            level="critical", pc=pc, timeline=timeline,
            metrics={"alerts": {"label": "失陷告警", "value": str(len(alerts)), "tone": "danger"}})
        return payload, ""

    if event in ("ops", "cluster"):
        cfg = load_config()
        if event == "ops":
            traps = cfg.get("traps") or []
            payload = build_payload(
                "ops", "⚙️ 当前运维态势",
                "按当前任务策略生成的实时运维快照。\n时间：%s" % now_text,
                level="active", pc=pc,
                metrics={
                    "mode": {"label": "防御模式", "value": str(cfg.get("defense_mode") or "standard")},
                    "paused": {"label": "防御状态", "value": "已暂停" if cfg.get("defense_paused") else "运行中",
                               "tone": "warning" if cfg.get("defense_paused") else "success"},
                    "traps": {"label": "诱捕端口", "value": str(len(traps))},
                    "web_port": {"label": "控制台端口", "value": str(cfg.get("web_port") or 9099)},
                })
            return payload, ""
        cs = cfg.get("cluster_sync") if isinstance(cfg.get("cluster_sync"), dict) else {}
        nodes = cs.get("cluster_nodes") if isinstance(cs.get("cluster_nodes"), list) else []
        timeline = [{
            "title": str(n.get("ip") or "未知节点"),
            "text": "端口 %s · %s" % (n.get("port") or "-", n.get("remark") or "协同节点")
        } for n in nodes[:10] if isinstance(n, dict)]
        payload = build_payload(
            "cluster", "🌐 当前集群态势（%d 个节点）" % len(nodes),
            "按当前任务策略生成的实时集群快照。\n时间：%s" % now_text,
            level="active", pc=pc, timeline=timeline,
            metrics={
                "enabled": {"label": "集群同步", "value": "已启用" if cs.get("enabled") else "未启用"},
                "nodes": {"label": "协同节点", "value": str(len(nodes))},
            })
        return payload, ""

    if event == "report":
        return _build_report_payload(pc, task), ""

    return None, "策略 %s 无可用数据源" % event


def push_now_task(cfg=None, task=None):
    """控制台「立即推送」：用当前真实数据生成该任务各策略的消息并同步发送。"""
    pc = get_poster_config(cfg)
    task = task if isinstance(task, dict) else {}
    pc = _task_pc(pc, task)
    if not pc.get("enabled"):
        return {"success": False, "msg": "请先启用 Poster 推送"}
    events = [str(e) for e in (task.get("events") or []) if str(e) in TASK_STRATEGIES]
    if not events:
        return {"success": False, "msg": "任务没有有效的推送策略"}
    target = _target_channel(pc)
    results = []
    for event in events:
        if event == "live_card":
            ok, msg = _push_live_card_sync(pc, task)
        else:
            payload, note = _build_task_payload(event, pc, task)
            if payload is None:
                results.append((event, False, note))
                continue
            ok, msg = _send_sync(payload, pc)
        results.append((event, ok, msg))
    success = any(ok for _, ok, _ in results)
    parts = []
    for event, ok, msg in results:
        label = _STRATEGY_LABELS.get(event, event)
        parts.append("%s：%s" % (label, ("已推送到 %s" % target) if ok else (msg or "无数据")))
    return {"success": success, "msg": "；".join(parts)}


# ---------------------------------------------------------------------------
# 具体事件
# ---------------------------------------------------------------------------

def notify_ban(ip, reason="", level="", port=0, country="", category="", cfg=None):
    title = "🛡️ 已阻断恶意地址 %s" % ip
    body = "触发原因：%s\n目标端口：%s\n威胁等级：%s\n来源地域：%s\n时间：%s" % (
        reason or "未知", port or "-", level or "未知", country or "分析中",
        time.strftime("%Y-%m-%d %H:%M:%S"))
    metrics = {
        "ip": {"label": "攻击 IP", "value": str(ip)[:120], "tone": "danger"},
        "port": {"label": "目标端口", "value": str(port or "-")},
        "level": {"label": "威胁等级", "value": str(level or "未知"),
                  "tone": "danger" if "极高危" in str(level) else "warning"},
    }
    ok = notify("ban", title, body, level=_level_of(level or "高危"), metrics=metrics,
                tags=[str(category or ""), str(country or "")], cfg=cfg)
    _record_ban(ip, cfg)
    return ok


def _record_ban(ip, cfg=None):
    pc = get_poster_config(cfg)
    now = time.time()
    with _RECENT_BANS_LOCK:
        _RECENT_BANS.append((now, str(ip)))
        wave_tasks = [t for t in (pc.get("tasks") or [])
                      if t.get("enabled") and "wave" in t.get("events", [])]
        if wave_tasks:
            window = _clamp_int(wave_tasks[0].get("window"), 60, 5, 86400)
            threshold = _clamp_int(wave_tasks[0].get("threshold"), 8, 2, 1000)
        else:
            window = max(5, int(pc.get("wave_window_seconds") or 60))
            threshold = max(2, int(pc.get("wave_threshold") or 8))
        recent = [x for x in _RECENT_BANS if now - x[0] <= window]
        global _LAST_WAVE_TS
        if len(recent) >= threshold and now - _LAST_WAVE_TS >= window:
            _LAST_WAVE_TS = now
            notify_wave(len(recent), window, cfg=cfg)


def notify_wave(count, window_seconds, cfg=None):
    title = "🚨 攻击潮聚合告警：%d 个地址在 %d 秒内被阻断" % (count, window_seconds)
    body = "短时间内出现大量封禁事件，建议检查云安全组与业务暴露面。\n时间：%s" % time.strftime("%Y-%m-%d %H:%M:%S")
    return notify("wave", title, body, level="critical", tags=["攻击潮"], cfg=cfg,
                  metrics={"count": {"label": "窗口封禁数", "value": str(count), "tone": "danger"}})


def notify_unban(ip, operator="", cfg=None):
    return notify("unban", "🔓 已解封 %s" % ip,
                  "操作人：%s\n时间：%s" % (operator or "控制台", time.strftime("%Y-%m-%d %H:%M:%S")),
                  level="passive", cfg=cfg)


def notify_new_port(port, name="", process="", pid=0, action="", cfg=None):
    return notify("new_port", "🆕 检测到新增监听端口 %s" % port,
                  "服务：%s\n进程：%s (PID %s)\n处置：%s" % (name or "-", process or "-", pid or "-", action or "-"),
                  level="active", cfg=cfg,
                  metrics={"port": {"label": "端口", "value": str(port)}})


def notify_c2(alerts, cfg=None):
    count = len(alerts) if isinstance(alerts, (list, tuple)) else 1
    timeline = []
    for item in (alerts or [])[:10]:
        if isinstance(item, dict):
            timeline.append({"title": str(item.get("ip") or "未知 IP"),
                             "text": str(item.get("detail") or item.get("reason") or "疑似 C2 反向连线")[:1000],
                             "tone": "danger"})
    return notify("c2", "🚨 疑似 C2 反向连线失陷告警（%d 条）" % count,
                  "检测到主机与可疑 C2 地址建立连接，请立即排查进程与出站规则。",
                  level="critical", timeline=timeline, cfg=cfg)


def notify_ops(action, detail="", cfg=None):
    return notify("ops", "⚙️ 运维事件：%s" % action,
                  "%s\n时间：%s" % (detail, time.strftime("%Y-%m-%d %H:%M:%S")),
                  level="active", cfg=cfg)


def notify_cluster(action, detail="", cfg=None):
    return notify("cluster", "🌐 集群与策略事件：%s" % action,
                  "%s\n节点：%s" % (detail, str((get_poster_config(cfg)).get("source") or "portguard")),
                  level="active", cfg=cfg)


# ---------------------------------------------------------------------------
# 统计、实时卡与周期报表
# ---------------------------------------------------------------------------

def _natural_day_start():
    """返回本地时区当天 00:00:00 的 Unix 时间戳（自然日起点）。"""
    now = time.localtime()
    return int(time.mktime((now.tm_year, now.tm_mon, now.tm_mday, 0, 0, 0, 0, 0, -1)))


_REPORT_STATE_KEY = "daily_report_date"


def get_report_sent_date(state_key=None):
    """读取持久化的日报发送日期（YYYY-MM-DD，本地时区）。"""
    conn = None
    try:
        conn = get_db()
        conn.execute("CREATE TABLE IF NOT EXISTS poster_state (key TEXT PRIMARY KEY, value TEXT)")
        row = conn.execute("SELECT value FROM poster_state WHERE key = ?",
                           (state_key or _REPORT_STATE_KEY,)).fetchone()
        return str(row[0]) if row and row[0] else ""
    except Exception:
        return ""
    finally:
        try:
            if conn is not None:
                conn.close()
        except Exception:
            pass


def mark_report_sent(date_str, state_key=None):
    """持久化记录日报发送日期，避免服务重启后当天重复推送。"""
    conn = None
    try:
        conn = get_db()
        conn.execute("CREATE TABLE IF NOT EXISTS poster_state (key TEXT PRIMARY KEY, value TEXT)")
        key = state_key or _REPORT_STATE_KEY
        conn.execute("INSERT OR REPLACE INTO poster_state (key, value) VALUES (?, ?)",
                     (key, str(date_str)))
        conn.commit()
        if key == _REPORT_STATE_KEY:
            global _LAST_REPORT_DATE
            _LAST_REPORT_DATE = str(date_str)
        return True
    except Exception:
        return False
    finally:
        try:
            if conn is not None:
                conn.close()
        except Exception:
            pass


def should_send_daily_report(pc, today=None, sent_date=None, hour=None):
    """判断当前是否满足日报发送条件（纯函数，便于测试）。"""
    pc = pc or {}
    today = today or time.strftime("%Y-%m-%d")
    if sent_date is None:
        sent_date = get_report_sent_date() or _LAST_REPORT_DATE
    if hour is None:
        try:
            hour = max(0, min(23, int(pc.get("report_hour") or 9)))
        except (TypeError, ValueError):
            hour = 9
    try:
        current_hour = time.localtime().tm_hour
    except Exception:
        current_hour = 0
    return bool(pc.get("enabled") and pc.get("notify_report")
                and current_hour >= hour and sent_date != today)


def collect_stats(include_details=False):
    """从 SQLite 汇总今日安全数据，供实时卡和日报使用。

    统计窗口为本地时区自然日（当天 00:00 起），而非滚动 24 小时。
    """
    result = {"today_events": 0, "today_ips": 0, "active_bans": 0,
              "top_country": "-", "top_port": "-", "top_port_name": "",
              "ban_details": []}
    conn = None
    try:
        conn = get_db()
        cur = conn.cursor()
        day_start = _natural_day_start()
        cur.execute("SELECT COUNT(*), COUNT(DISTINCT ip) FROM events WHERE timestamp >= ?", (day_start,))
        row = cur.fetchone()
        if row:
            result["today_events"] = int(row[0] or 0)
            result["today_ips"] = int(row[1] or 0)
        cur.execute("SELECT COUNT(*) FROM blacklist WHERE ban_expire IS NULL OR ban_expire > ?", (int(time.time()),))
        row = cur.fetchone()
        if row:
            result["active_bans"] = int(row[0] or 0)
        cur.execute("SELECT country, COUNT(*) AS c FROM events WHERE timestamp >= ? AND country NOT IN ('', '未知地域', '分析中...') GROUP BY country ORDER BY c DESC LIMIT 1", (day_start,))
        row = cur.fetchone()
        if row:
            result["top_country"] = str(row[0] or "-")
        cur.execute("SELECT port, port_name, COUNT(*) AS c FROM events WHERE timestamp >= ? GROUP BY port, port_name ORDER BY c DESC LIMIT 1", (day_start,))
        row = cur.fetchone()
        if row:
            result["top_port"] = str(row[0] or "-")
            result["top_port_name"] = str(row[1] or "")
        if include_details:
            cur.execute(
                "SELECT e.ip, e.port, e.port_name, e.category, e.level, e.attack_time, b.reason "
                "FROM events e LEFT JOIN blacklist b ON b.ip = e.ip "
                "WHERE e.timestamp >= ? ORDER BY e.timestamp DESC LIMIT 20",
                (day_start,))
            for row in cur.fetchall():
                result["ban_details"].append({
                    "ip": str(row[0] or "-"),
                    "port": str(row[1] or "-"),
                    "port_name": str(row[2] or ""),
                    "category": str(row[3] or ""),
                    "level": str(row[4] or ""),
                    "attack_time": str(row[5] or ""),
                    "reason": str(row[6] or ""),
                })
    except Exception:
        pass
    finally:
        try:
            if conn is not None:
                conn.close()
        except Exception:
            pass
    return result


def _build_live_card_payload(pc, task=None):
    """用当前统计生成实时卡载荷，供周期任务与立即推送共用。"""
    stats = collect_stats()
    payload = build_payload(
        "ops", "PortGuard 安全概览", "今日 00:00 至今威胁态势（实时卡静默更新）", pc=pc,
        metrics={
            "events": {"label": "今日事件", "value": str(stats["today_events"])},
            "ips": {"label": "攻击 IP", "value": str(stats["today_ips"])},
            "bans": {"label": "生效封禁", "value": str(stats["active_bans"]), "tone": "danger"},
            "country": {"label": "Top 地域", "value": stats["top_country"][:120]},
            "port": {"label": "Top 端口", "value": stats["top_port"]},
        },
        timeline=[{"title": "更新于", "text": time.strftime("%Y-%m-%d %H:%M:%S")}],
        card_key=_task_card_key(task) if task is not None else OVERVIEW_CARD_KEY,
    )
    payload["notify"] = False
    payload["kind"] = "live_card"
    payload["card_mode"] = "monitor"
    payload["card_state"] = "live"
    card_key = _task_card_key(task) if task is not None else OVERVIEW_CARD_KEY
    return payload, card_key


def _push_live_card_sync(pc, task=None):
    """立即推送：同步刷新实时卡并返回结果。"""
    ok, err = validate_endpoint(pc.get("base_url"), pc.get("allow_private_endpoint"))
    if not ok:
        return False, err
    if not str(pc.get("push_key") or "").strip():
        return False, "未配置 Poster Push Key"
    payload, card_key = _build_live_card_payload(pc, task)
    try:
        result = _build_client(pc).upsert_live_card(card_key, payload)
        return True, str(result.get("msg") or result.get("message") or "实时卡已刷新")
    except Exception as exc:
        return False, "实时卡刷新失败: %s" % str(exc)[:200]


def update_live_card(cfg=None, task=None):
    """创建/静默刷新安全概览实时卡，默认不弹通知、不增加未读。"""
    pc = get_poster_config(cfg)
    if task is not None:
        pc = _task_pc(pc, task)
    if not pc.get("enabled"):
        return False
    if task is None and not pc.get("live_card_enabled"):
        return False
    ok, err = validate_endpoint(pc.get("base_url"), pc.get("allow_private_endpoint"))
    if not ok or not str(pc.get("push_key") or "").strip():
        return False
    payload, card_key = _build_live_card_payload(pc, task)
    def _runner():
        try:
            _build_client(pc).upsert_live_card(card_key, payload)
        except Exception:
            pass
    if not _SEMA.acquire(blocking=False):
        return False
    threading.Thread(target=_runner, daemon=True, name="PosterCard").start()
    return True


def _build_report_payload(pc, task=None):
    """用当前自然日统计生成日报载荷，供周期任务与立即推送共用。"""
    stats = collect_stats(include_details=True)
    lines = [
        "### PortGuard 安全日报", "",
        "- 统计周期：今日 00:00 至今（本地时间）",
        "- 安全事件：**%d** 条" % stats["today_events"],
        "- 攻击 IP：**%d** 个" % stats["today_ips"],
        "- 当前生效封禁：**%d** 个" % stats["active_bans"],
        "- 高频来源地域：%s" % stats["top_country"],
        "- 高频目标端口：%s %s" % (stats["top_port"], stats["top_port_name"]),
    ]
    details = stats["ban_details"]
    if details:
        lines += ["", "**今日拦截明细（最近 %d 条）**" % len(details)]
        for d in details:
            target = "/".join(x for x in (d["port"], d["port_name"]) if x)
            lines.append("- %s → %s · %s · %s · %s" % (
                d["ip"], target, d["level"] or "未知等级",
                d["attack_time"], d["reason"] or d["category"] or "端口探测"))
    lines += ["", "生成时间：%s" % time.strftime("%Y-%m-%d %H:%M:%S")]
    md = "\n".join(lines) + "\n"
    timeline = [{
        "title": "%s → %s" % (d["ip"], "/".join(x for x in (d["port"], d["port_name"]) if x)),
        "text": "%s · %s · %s" % (d["level"] or "未知等级", d["attack_time"],
                                  d["reason"] or d["category"] or "端口探测"),
    } for d in details[:10]]
    return build_payload(
        "report", "📊 PortGuard 安全日报", "今日威胁态势汇总（本地自然日）",
        level="active", markdown=md, timeline=timeline, pc=pc,
        metrics={
            "events": {"label": "安全事件", "value": str(stats["today_events"])},
            "ips": {"label": "攻击 IP", "value": str(stats["today_ips"])},
            "bans": {"label": "生效封禁", "value": str(stats["active_bans"])},
        })


def send_daily_report(cfg=None, task=None):
    pc = get_poster_config(cfg)
    if task is not None:
        pc = _task_pc(pc, task)
    if not pc.get("enabled"):
        return False
    return _dispatch_async(_build_report_payload(pc, task), pc)


def _live_card_loop():
    interval = 60
    while True:
        try:
            pc = get_poster_config()
            tasks = [t for t in (pc.get("tasks") or [])
                     if t.get("enabled") and t.get("type") == "scheduled"
                     and "live_card" in t.get("events", [])]
            if tasks:
                interval = max(30, min(t.get("interval", 60) for t in tasks))
                if pc.get("enabled"):
                    for task in tasks:
                        update_live_card(pc, task)
            else:
                interval = max(30, int(pc.get("live_card_interval_seconds") or 60))
                if pc.get("enabled") and pc.get("live_card_enabled"):
                    update_live_card(pc)
        except Exception:
            pass
        time.sleep(interval)


def _daily_report_loop():
    while True:
        try:
            pc = get_poster_config()
            tasks = [t for t in (pc.get("tasks") or [])
                     if t.get("enabled") and t.get("type") == "scheduled"
                     and "report" in t.get("events", [])]
            if tasks:
                today = time.strftime("%Y-%m-%d")
                check_pc = dict(pc)
                check_pc["notify_report"] = True
                for task in tasks:
                    state_key = "daily_report_date:" + str(task.get("id") or "task")
                    if should_send_daily_report(check_pc, hour=task.get("hour", 9),
                                                sent_date=get_report_sent_date(state_key)):
                        if send_daily_report(pc, task):
                            mark_report_sent(today, state_key)
            elif should_send_daily_report(pc):
                today = time.strftime("%Y-%m-%d")
                if send_daily_report(pc):
                    mark_report_sent(today)
        except Exception:
            pass
        time.sleep(300)


def start_workers():
    """幂等启动后台任务；由 web_server.run_server() 调用。"""
    global _WORKERS_STARTED
    with _WORKERS_LOCK:
        if _WORKERS_STARTED:
            return
        _WORKERS_STARTED = True
    threading.Thread(target=_live_card_loop, daemon=True, name="PosterLiveCard").start()
    threading.Thread(target=_daily_report_loop, daemon=True, name="PosterDailyReport").start()
