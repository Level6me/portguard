# -*- coding: utf-8 -*-
"""PortGuard -> Poster 推送桥接层。

设计目标：
1. 只依赖标准库 + core/poster_client.py，符合 PortGuard 零重型依赖的定位；
2. 所有推送都在后台线程里做，失败静默，绝不影响内核封禁主链路；
3. Push Key 只从 config.json 读取，不写日志、不随响应返回；
4. Base URL 做 SSRF 校验，默认拒绝私网/环回地址（可显式开启）。
"""
import hashlib
import html as _html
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
    """把用户输入规整为 Poster 频道/子频道标识，保留中英文与数字，剔除换行、路径穿越及非法符号。"""
    text = re.sub(r"[\r\n\t]+", " ", str(value or "")).strip()
    text = text.replace("..", "")
    pattern = r"[^A-Za-z0-9\u4e00-\u9fff_./-]+" if allow_slash else r"[^A-Za-z0-9\u4e00-\u9fff_.-]+"
    text = re.sub(pattern, "-", text).strip("-").lower()
    return text[:limit].strip("-")


def _poster_slug_and_name(value, *, limit=32, prefix="sub"):
    """将频道/子频道文本转为 Poster 服务端兼容的 (ASCII slug, 可选中文显示名)。

    Poster 服务端 normalize_slug 仅接受 ASCII 字符，纯中文会被清空导致子频道丢失；
    这里为含中文/非 ASCII 的名称生成确定性短 ASCII slug，并保留原名称供 channel_name 展示。
    """
    cleaned = _safe_slug(value, limit=limit, allow_slash=False)
    if not cleaned:
        return "", ""
    ascii_only = re.sub(r"[^A-Za-z0-9_.-]+", "-", cleaned).strip("-").lower()[:limit].strip("-")
    if ascii_only == cleaned:
        return ascii_only, ""
    digest = hashlib.sha1(cleaned.encode("utf-8")).hexdigest()[:8]
    if ascii_only:
        slug = ("%s-%s" % (ascii_only[: max(1, limit - 9)].strip("-"), digest))[:limit].strip("-")
    else:
        slug = ("%s-%s" % (prefix, digest))[:limit].strip("-")
    return slug, cleaned[:limit]


def _resolve_poster_channel_fields(pc):
    """解析推送到 Poster 的 (channel_slug, subchannel_slug, channel_name)。"""
    raw_ch = _safe_slug((pc or {}).get("channel"), 48, allow_slash=True) or "portguard"
    raw_sub = _safe_slug((pc or {}).get("subchannel"), 32, allow_slash=False)
    if not raw_sub and "/" in raw_ch:
        parts = [seg.strip() for seg in raw_ch.split("/") if seg.strip()]
        if len(parts) >= 2:
            raw_ch, raw_sub = parts[0], parts[1]
        elif len(parts) == 1:
            raw_ch = parts[0]

    ch_slug, ch_name = _poster_slug_and_name(raw_ch, limit=32, prefix="ch")
    ch_slug = ch_slug or "portguard"
    sub_slug, sub_name = _poster_slug_and_name(raw_sub, limit=32, prefix="sub") if raw_sub else ("", "")
    if sub_slug and sub_slug == ch_slug:
        sub_slug, sub_name = "", ""
    display_name = sub_name if sub_slug else ch_name
    return ch_slug, sub_slug, display_name


# 后台并发上限，防止推送风暴拖垮防御进程
_MAX_CONCURRENT = 8
_SEMA = threading.BoundedSemaphore(_MAX_CONCURRENT)

_WORKERS_STARTED = False
_WORKERS_LOCK = threading.Lock()
_LAST_REPORT_DATE = ""

_RECENT_BANS = deque(maxlen=512)
_RECENT_BANS_LOCK = threading.Lock()
_LAST_WAVE_TS = 0.0
_LAST_WAVE_TS_BY_TASK = {}

_LIVE_CARD_LAST_RUN = {}
_LIVE_CARD_LAST_STATE = {}
_LIVE_CARD_STATE_LOCK = threading.Lock()
_WAVE_CARD_STATE = {}  # task_id -> incident dict

_C2_COOLDOWN_SECONDS = 300.0
_C2_LAST_LOCK = threading.Lock()
_C2_LAST_FP = ""
_C2_LAST_TS = 0.0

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
TASK_TYPES = ("realtime", "scheduled", "live_card")
_REALTIME_STRATEGIES = ("ban", "wave", "unban", "new_port", "c2", "ops", "cluster")
_SCHEDULED_STRATEGIES = ("report", "live_card")
_LIVE_CARD_STRATEGIES = ("live_overview", "live_wave")
_LEGACY_LIVE_CARD_ALIASES = ("live_card", "live_traffic", "live_cluster")
_ALL_LIVE_CARD_EVENTS = _LIVE_CARD_STRATEGIES + _LEGACY_LIVE_CARD_ALIASES
TASK_STRATEGIES = _REALTIME_STRATEGIES + _SCHEDULED_STRATEGIES + _LIVE_CARD_STRATEGIES + _LEGACY_LIVE_CARD_ALIASES
_STRATEGY_LABELS = {
    "ban": "封禁告警", "wave": "攻击潮聚合", "unban": "人工解封",
    "new_port": "新增监听端口", "c2": "C2 失陷告警", "ops": "运维事件",
    "cluster": "集群与策略变更", "report": "每日安全日报",
    "live_card": "24H 安全态势总览卡",
    "live_overview": "24H 安全态势总览卡",
    "live_wave": "攻击潮动态追踪卡",
    "live_traffic": "流量与访问审计卡（已合并）",
    "live_cluster": "节点与集群健康卡（已合并）",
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
            if ttype == "live_card":
                mapped = [("live_overview" if e in _LEGACY_LIVE_CARD_ALIASES else e) for e in events]
                events = []
                for e in mapped:
                    if e in _LIVE_CARD_STRATEGIES and e not in events:
                        events.append(e)
            elif ttype == "scheduled":
                events = [e for e in events if e in _SCHEDULED_STRATEGIES]
            else:
                events = [e for e in events if e in _REALTIME_STRATEGIES]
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
                "stale_after": _clamp_int(item.get("stale_after", 0), 0, 0, 604800),
                "notify_on_alert": bool(item.get("notify_on_alert", True)),
                "auto_unpin_after": _clamp_int(item.get("auto_unpin_after", 600), 600, 60, 86400),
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
            "stale_after": 0, "notify_on_alert": True, "auto_unpin_after": 600,
        })
    if scheduled:
        tasks.append({
            "id": "legacy_scheduled", "name": "周期汇总（兼容旧配置）",
            "type": "scheduled", "events": scheduled, "enabled": True, "channel": "", "subchannel": "",
            "hour": _clamp_int(legacy.get("report_hour"), 9, 0, 23),
            "interval": _clamp_int(legacy.get("live_card_interval_seconds"), 60, 30, 86400),
            "threshold": 8, "window": 60,
            "stale_after": 0, "notify_on_alert": True, "auto_unpin_after": 600,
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


def _task_card_key(task, strategy=None):
    tid = str((task or {}).get("id") or "default")
    if strategy in (None, "", "live_card"):
        return OVERVIEW_CARD_KEY + ":" + tid
    slug = str(strategy).replace("_", "-")
    return "portguard-%s:%s" % (slug, tid)


def _iter_live_card_entries(tasks):
    """枚举配置列表中所有已启用的实时卡 (task, strategy, card_key)（兼容旧 scheduled/live_card）。"""
    out = []
    for task in (tasks or []):
        if not isinstance(task, dict) or not task.get("enabled"):
            continue
        ttype = task.get("type")
        events = task.get("events") or []
        if ttype == "live_card":
            for ev in events:
                if ev in _LIVE_CARD_STRATEGIES:
                    out.append((task, ev, _task_card_key(task, ev)))
        elif ttype == "scheduled" and "live_card" in events:
            out.append((task, "live_card", _task_card_key(task, "live_card")))
    return out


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
    if not isinstance(raw, dict) and isinstance(cfg, dict):
        # 兼容直接传入内层 poster_push 字典的调用方（空字典 {} 仍走默认禁用）
        if any(k in cfg for k in ("enabled", "base_url", "push_key", "tasks", "channel", "notify_report", "live_card_enabled")):
            raw = cfg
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
                  timeline=None, markdown=None, html_blocks=None, tags=None, actions=None,
                  card_key=None, summary=None, subtitle=None, footer=None,
                  progress=None, pc=None):
    """构造符合 poster.push.v1 规范的消息体。"""
    pc = pc or get_poster_config()
    level = _canonical_level(level or _level_of(event if event == "c2" else title))
    raw_tags = ["PortGuard", _event_thread(event)] + [str(t or "").strip()[:32] for t in (tags or [])[:8]]
    clean_tags = []
    for t in raw_tags:
        if t and t not in ("-", "分析中", "分析中...", "未知地域") and t not in clean_tags:
            clean_tags.append(t)
    ch_slug, sub_slug, ch_display = _resolve_poster_channel_fields(pc)
    payload = {
        "channel": ch_slug,
        "thread": _event_thread(event),
        "title": str(title)[:300],
        "subtitle": str(subtitle or "")[:300],
        "footer": str(footer or "")[:240],
        "level": level,
        "tone": tone or _tone_of(level),
        "source": str(pc.get("source") or "portguard"),
        "tags": clean_tags[:8],
        "body": str(body or "")[:200000],
        "meta": {"schema_version": 1, "source": "portguard", "event": event},
    }
    if sub_slug:
        payload["subchannel"] = sub_slug
    if ch_display:
        payload["channel_name"] = ch_display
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
    if isinstance(progress, dict) and progress.get("percent") is not None:
        try:
            percent = max(0, min(100, int(progress.get("percent") or 0)))
        except (TypeError, ValueError):
            percent = 0
        blocks.append({
            "type": "progress",
            "label": str(progress.get("label") or "进度")[:80],
            "status": str(progress.get("status") or "")[:48],
            "percent": percent,
            "tone": progress.get("tone") or tone or _tone_of(level),
        })
    if html_blocks:
        seq = [html_blocks] if isinstance(html_blocks, str) else list(html_blocks)
        for h in seq[:6]:
            text = str(h or "").strip()
            if text:
                blocks.append({"type": "html", "mode": "inline", "html": text[:32000]})
    if timeline:
        blocks.append({"type": "timeline", "items": list(timeline)[:30]})
    if markdown:
        blocks.append({"type": "markdown", "text": str(markdown)[:200000]})
    if blocks:
        payload["blocks"] = blocks
    if actions:
        payload["actions"] = [a for a in actions if isinstance(a, dict)][:8]
    return payload


_TONE_COLORS = {
    "danger": ("#ff453a", "rgba(255,69,58,0.10)"),
    "warning": ("#ff9f0a", "rgba(255,159,10,0.10)"),
    "success": ("#30d158", "rgba(48,209,88,0.10)"),
    "indigo": ("#5e5ce6", "rgba(94,92,230,0.10)"),
    "accent": ("#0a84ff", "rgba(10,132,255,0.10)"),
    "neutral": ("#8e8e93", "rgba(142,142,147,0.10)"),
}


def _esc(value):
    return _html.escape(str(value or ""), quote=True)


def _html_detail_card(rows, *, tone="accent", badge="", note=""):
    """渲染紧凑的左侧色条结构化信息卡（仅放 metrics 未覆盖的补充详情，零重复）。"""
    fg, bg = _TONE_COLORS.get(tone, _TONE_COLORS["accent"])
    parts = [
        '<section style="padding:10px 12px;border-left:3px solid %s;border-radius:10px;background:%s;font-size:12.5px;line-height:1.55">'
        % (fg, bg)
    ]
    if badge:
        parts.append(
            '<div style="margin-bottom:6px"><span style="display:inline-block;padding:2px 8px;border-radius:99px;'
            'background:%s;color:#fff;font-size:11px;font-weight:600">%s</span></div>'
            % (fg, _esc(badge))
        )
    for idx, (label, val) in enumerate(rows):
        if val is None or str(val).strip() == "":
            continue
        top = "margin-top:4px;" if idx > 0 else ""
        parts.append(
            '<div style="%sdisplay:flex;justify-content:space-between;gap:10px;align-items:baseline">'
            '<span style="color:#8e8e93;font-size:12px;flex-shrink:0">%s</span>'
            '<span style="font-weight:600;text-align:right;word-break:break-word">%s</span>'
            '</div>' % (top, _esc(label), _esc(val))
        )
    if note:
        parts.append(
            '<div style="margin-top:8px;padding-top:6px;border-top:1px solid rgba(128,128,128,0.18);'
            'font-size:11.5px;color:#8e8e93">%s</div>' % _esc(note)
        )
    parts.append("</section>")
    return "".join(parts)


def _html_callout_banner(title, text, *, tone="danger"):
    """渲染高辨识度警示/提示横幅，替代冗长 Markdown 清单。"""
    fg, bg = _TONE_COLORS.get(tone, _TONE_COLORS["danger"])
    return (
        '<section style="padding:10px 12px;border-left:3px solid %s;border-radius:10px;background:%s">'
        '<div style="font-size:12.5px;font-weight:700;color:%s;margin-bottom:3px">%s</div>'
        '<div style="font-size:12px;line-height:1.5;color:#8e8e93">%s</div>'
        '</section>' % (fg, bg, fg, _esc(title), _esc(text))
    )


def _html_bar_breakdown(title, items, *, pills=None, tone="accent"):
    """渲染 Top 来源/分布内联横向条形图与威胁等级徽章。"""
    fg, _ = _TONE_COLORS.get(tone, _TONE_COLORS["accent"])
    parts = [
        '<section style="padding:10px 12px;border-radius:10px;background:rgba(128,128,128,0.07);font-size:12px">'
        '<div style="font-size:11.5px;font-weight:700;color:#8e8e93;margin-bottom:6px">%s</div>' % _esc(title)
    ]
    if pills:
        pill_html = []
        for lbl, cnt, p_tone in pills:
            p_fg, p_bg = _TONE_COLORS.get(p_tone, _TONE_COLORS["neutral"])
            pill_html.append(
                '<span style="display:inline-block;padding:2px 8px;border-radius:99px;background:%s;color:%s;'
                'font-size:11px;font-weight:600">%s %d</span>' % (p_bg, p_fg, _esc(lbl), int(cnt))
            )
        parts.append('<div style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:8px">%s</div>' % "".join(pill_html))
    total = sum(max(0, int(c)) for _, c in items) or 1
    max_cnt = max((int(c) for _, c in items), default=1) or 1
    for idx, (label, cnt) in enumerate(items[:5]):
        cnt = int(cnt)
        pct = int(round(cnt * 100.0 / total))
        bar_w = max(8, int(round(cnt * 100.0 / max_cnt)))
        top = "margin-top:6px;" if idx > 0 else ""
        parts.append(
            '<div style="%s">'
            '<div style="display:flex;justify-content:space-between;font-size:11.5px;margin-bottom:3px">'
            '<span style="font-weight:600">%s</span>'
            '<span style="color:#8e8e93">%d (%d%%)</span>'
            '</div>'
            '<div style="height:5px;border-radius:99px;background:rgba(128,128,128,0.16);overflow:hidden">'
            '<div style="height:5px;width:%d%%;border-radius:99px;background:%s"></div>'
            '</div></div>' % (top, _esc(label), cnt, pct, bar_w, fg)
        )
    parts.append("</section>")
    return "".join(parts)


def _format_delta(today_val, yesterday_val):
    """生成较昨日变化量文案，用于 Poster metrics 卡片 delta 角标。"""
    t = int(today_val or 0)
    y = int(yesterday_val or 0)
    if y <= 0:
        return ("+%d" % t) if t > 0 else ""
    diff = t - y
    if diff == 0:
        return "持平"
    pct = int(round(diff * 100.0 / y))
    return ("%+d%%" % pct) if abs(pct) <= 999 else ("%+d" % diff)


def _md_escape(value):
    """转义 Markdown 表格单元格，避免管道符或换行破坏排版。"""
    return str(value or "").replace("|", "\\|").replace("\r", " ").replace("\n", " ")[:500]


def _md_table(headers, rows):
    """生成 GFM 表格，Poster Web/iOS 均原生渲染。"""
    lines = ["| " + " | ".join(_md_escape(h) for h in headers) + " |",
             "| " + " | ".join("---" for _ in headers) + " |"]
    for row in rows:
        lines.append("| " + " | ".join(_md_escape(c) for c in row) + " |")
    return "\n".join(lines)


def _copy_action(label, value, tone="neutral"):
    """构造 Poster copy 动作，便于一键复制 IP / 报表内容。"""
    text = str(value or "").strip()
    if not text:
        return None
    return {"type": "copy", "label": str(label)[:48], "value": text[:4000], "tone": tone}


def _actions(*candidates):
    return [a for a in candidates if isinstance(a, dict)]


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
    try:
        threading.Thread(target=_runner, daemon=True, name="PosterPush").start()
    except Exception:
        _SEMA.release()
        return False
    return True


def _send_event(event, title, body="", pc=None, **kwargs):
    """按给定配置直接异步推送，不再做任务匹配（供定时任务与测试复用）。"""
    pc = pc or get_poster_config()
    payload = build_payload(event, title, body, pc=pc, **kwargs)
    return _dispatch_async(payload, pc)


def notify(event, title, body="", **kwargs):
    """异步推送一个事件。

    - 若配置采用任务模式（pc["tasks"] 为 list，含空列表或已停用任务），
      则严格只分发给匹配该事件的启用中实时任务，绝不回退到旧版默认开关；
    - 仅当旧版/极简配置不含 tasks 列表时，才回退到旧版事件开关。
    """
    pc = get_poster_config(kwargs.pop("cfg", None))
    if not pc.get("enabled"):
        return False
    raw_tasks = pc.get("tasks")
    if isinstance(raw_tasks, list):
        tasks = [t for t in raw_tasks
                 if isinstance(t, dict) and t.get("enabled")
                 and t.get("type") == "realtime" and event in (t.get("events") or [])]
        if not tasks:
            return False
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
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    target = _target_channel(pc)
    detail_html = _html_detail_card(
        [("校验时间", now), ("协议版本", "poster.push.v1"), ("认证方式", "Bearer Push Key")],
        tone="success",
        badge="连通性校验通过",
        note="看到此卡片即表示 Poster 通道配置正确，后续告警将按任务策略自动送达。",
    )
    payload = build_payload(
        "ops", "✅ PortGuard 推送连通性测试", "",
        subtitle="目标频道：%s" % target,
        summary="Poster 推送通道已连通（%s）" % target,
        pc=pc, level="active", tone="success",
        metrics={
            "status": {"label": "连通状态", "value": "OK", "tone": "success"},
            "channel": {"label": "目标频道", "value": target[:120], "tone": "accent"},
            "source": {"label": "来源节点", "value": str(pc.get("source") or "portguard")[:120]},
        },
        html_blocks=detail_html,
        footer="PortGuard · 推送通道校验",
    )
    ok, msg = _send_sync(payload, pc)
    return {"success": ok, "msg": msg if ok else "测试失败: " + msg}


def _query_one(sql, params=()):
    """只读查询单行，异常时返回 None，不影响推送主流程。"""
    rows = _query_all(sql, params, limit=1)
    return rows[0] if rows else None


def _query_all(sql, params=(), limit=50):
    """只读查询多行，异常时返回空列表。"""
    conn = None
    try:
        conn = get_db()
        rows = conn.execute(sql, tuple(params)).fetchall()
        return [dict(r) for r in rows][:limit]
    except Exception:
        return []
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _build_ban_kwargs(ip, *, port_text, port_name="", level="高危", reason="端口探测",
                      country="分析中", category="端口探测", attack_time=""):
    attack_time = str(attack_time or time.strftime("%Y-%m-%d %H:%M:%S"))
    tone = _level_tone(level)
    port_display = "%s (%s)" % (port_text, port_name) if (port_name and port_name != "-") else port_text
    detail_html = _html_detail_card(
        [("命中原因", reason), ("攻击分类", category), ("处置动作", "已下发内核阻断")],
        tone=tone,
        badge=level,
    )
    copy_summary = "IP: %s | 端口: %s | 等级: %s | 地域: %s | 原因: %s | 时间: %s" % (
        ip, port_display, level, country, reason, attack_time)
    return {
        "title": "🛡️ 已封禁 %s" % ip,
        "body": "",
        "subtitle": "%s · 端口 %s · %s" % (level, port_display, attack_time),
        "summary": "命中「%s」已由内核阻断 · %s" % (reason, country),
        "level": _level_of(level),
        "tone": tone,
        "metrics": {
            "ip": {"label": "攻击 IP", "value": ip[:120], "tone": "danger"},
            "port": {"label": "目标端口", "value": port_display[:120], "tone": "accent"},
            "country": {"label": "来源地域", "value": country[:120], "tone": "neutral"},
        },
        "html_blocks": detail_html,
        "footer": "PortGuard · 内核主动诱捕防御",
        "tags": [level, category, country],
        "actions": _actions(
            _copy_action("复制攻击 IP", ip, tone="danger"),
            _copy_action("复制拦截摘要", copy_summary, tone="neutral"),
        ),
    }


def _build_c2_kwargs(alerts, now_text=None):
    now_text = now_text or time.strftime("%Y-%m-%d %H:%M:%S")
    count = len(alerts)
    timeline = []
    ips = []
    procs = set()
    outbound_cnt = 0
    lines = []
    for a in alerts[:10]:
        if not isinstance(a, dict):
            continue
        remote = str(a.get("remote_ip") or a.get("ip") or "未知 IP")
        if remote not in ips:
            ips.append(remote)
        proc = str(a.get("process") or "未知进程")
        procs.add(proc)
        direction = str(a.get("direction") or "-")
        if direction == "OUTBOUND":
            outbound_cnt += 1
        local_ep = "%s:%s" % (a.get("local_ip") or "-", a.get("local_port") or "-")
        reason = str(a.get("reason") or "黑名单活跃连接")
        detail = "%s · 本地 %s · 进程 %s · %s" % (
            a.get("direction_desc") or direction, local_ep, proc, reason)
        timeline.append({
            "time": a.get("time") or now_text,
            "title": remote,
            "text": detail[:400],
            "tone": "danger",
        })
        lines.append("%s | %s | %s | %s | %s" % (remote, local_ep, direction, proc, reason))
    banner = _html_callout_banner(
        "主机失陷高危警告",
        "检测到本机与黑名单地址存在活跃 TCP 连接，请立即核查对应进程、隔离异常会话并审计出站规则。",
        tone="danger",
    )
    return {
        "title": "🚨 疑似 C2 反向连线失陷（%d 条）" % count,
        "body": "",
        "subtitle": "严重告警 · 检测时间 %s" % now_text,
        "summary": "发现 %d 条与黑名单地址的活跃连接（出站 %d 条）" % (count, outbound_cnt),
        "level": "critical",
        "tone": "danger",
        "metrics": {
            "alerts": {"label": "活跃连接", "value": str(count), "tone": "danger"},
            "outbound": {"label": "出站反连", "value": str(outbound_cnt), "tone": "danger" if outbound_cnt else "warning"},
            "procs": {"label": "涉及进程", "value": str(len(procs)), "tone": "warning"},
        },
        "html_blocks": banner,
        "timeline": timeline,
        "footer": "PortGuard · 失陷检测",
        "tags": ["C2失陷", "高危"],
        "actions": _actions(
            _copy_action("复制可疑 IP", "\n".join(ips), tone="danger"),
            _copy_action("复制连接明细", "\n".join(lines), tone="neutral"),
        ),
    }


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
        kw = _build_ban_kwargs(
            str(row.get("ip") or "-"),
            port_text=str(row.get("port") or "-"),
            port_name=str(row.get("port_name") or ""),
            level=str(row.get("level") or "高危"),
            reason=str(row.get("reason") or row.get("category") or "端口探测"),
            country=str(row.get("country") or "分析中"),
            category=str(row.get("category") or "端口探测"),
            attack_time=row.get("attack_time") or now_text,
        )
        title = kw.pop("title")
        body = kw.pop("body")
        return build_payload("ban", title, body, pc=pc, **kw), ""

    if event == "wave":
        window = _clamp_int(task.get("window"), 60, 5, 86400)
        threshold = _clamp_int(task.get("threshold"), 8, 2, 1000)
        row = _query_one(
            "SELECT COUNT(*) AS c, COUNT(DISTINCT ip) AS ips FROM events "
            "WHERE status = 'BANNED' AND timestamp >= ?",
            (int(time.time()) - window,))
        total = int((row or {}).get("c") or 0)
        ip_count = int((row or {}).get("ips") or 0)
        if not total:
            return None, "当前 %d 秒窗口内暂无封禁事件" % window
        kw = _build_wave_kwargs(ip_count, window, threshold, total_events=total)
        title = kw.pop("title")
        body = kw.pop("body")
        return build_payload("wave", title, body, pc=pc, **kw), ""

    if event == "unban":
        row = _query_one(
            "SELECT ip, unban_time, source_node FROM unbanned_ips "
            "ORDER BY timestamp DESC LIMIT 1")
        if not row:
            return None, "当前暂无解封记录"
        ip = str(row.get("ip") or "-")
        operator = str(row.get("source_node") or "控制台")
        unban_time = str(row.get("unban_time") or now_text)
        detail_html = _html_detail_card(
            [("解封时间", unban_time), ("执行状态", "已从内核黑名单与防火墙移除")],
            tone="success",
            badge="解封完成",
        )
        payload = build_payload(
            "unban", "🔓 已解封 %s" % ip, "",
            subtitle="操作来源：%s · %s" % (operator, unban_time),
            summary="%s 已由 %s 解封" % (ip, operator),
            level="passive", tone="success", pc=pc,
            metrics={
                "ip": {"label": "已解封 IP", "value": ip[:120], "tone": "success"},
                "operator": {"label": "操作来源", "value": operator[:120], "tone": "accent"},
            },
            html_blocks=detail_html,
            footer="PortGuard · 封禁管理",
            actions=_actions(_copy_action("复制 IP", ip, tone="neutral")),
        )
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
        rows = [(str(i.get("port") or "-"), str(i.get("process") or "未知进程"), str(i.get("pid") or "-"))
                for i in items]
        md = _md_table(["端口", "进程", "PID"], rows)
        if len(details) > len(items):
            md += "\n\n*仅展示前 %d 个，共 %d 个监听端口*" % (len(items), len(details))
        payload = build_payload(
            "new_port", "🆕 当前监听端口快照（%d 个）" % len(details), "",
            subtitle="内核 LISTEN · %s" % now_text,
            summary="当前共 %d 个活跃监听端口" % len(details),
            level="active", tone="accent", pc=pc,
            metrics={
                "ports": {"label": "监听端口", "value": str(len(details)), "tone": "accent"},
                "shown": {"label": "展示条数", "value": str(len(items)), "tone": "neutral"},
            },
            markdown=md,
            footer="PortGuard · 监听端口巡检",
            actions=_actions(_copy_action("复制端口列表", ", ".join(r[0] for r in rows), tone="accent")),
        )
        return payload, ""

    if event == "c2":
        try:
            from sentry_daemon import check_c2_compromise_connections
            alerts = check_c2_compromise_connections(force=True) or []
        except Exception:
            alerts = []
        if not alerts:
            return None, "当前未发现 C2 失陷告警"
        kw = _build_c2_kwargs(alerts, now_text=now_text)
        title = kw.pop("title")
        body = kw.pop("body")
        return build_payload("c2", title, body, pc=pc, **kw), ""

    if event in ("ops", "cluster"):
        cfg = load_config()
        if event == "ops":
            raw_traps = cfg.get("trap_ports") if isinstance(cfg.get("trap_ports"), list) else (cfg.get("traps") or [])
            traps = [t for t in raw_traps if not isinstance(t, dict) or t.get("enabled", True)]
            paused = bool(cfg.get("defense_paused"))
            node_name = str(cfg.get("node_name") or "本机节点")
            mode_val = str(cfg.get("defense_mode") or "standard")
            web_port = str(cfg.get("web_port") or 9099)
            clean_days = int(cfg.get("auto_clean_days", 30) if cfg.get("auto_clean_days") is not None else 30)
            detail_html = _html_detail_card(
                [("节点名称", node_name),
                 ("日志保留", ("%d 天" % clean_days) if clean_days > 0 else "永久保留"),
                 ("自动纳管监听", "已开启" if cfg.get("auto_manage_listen_ports", True) else "已关闭"),
                 ("快照时间", now_text)],
                tone="warning" if paused else "success",
                badge="防御已暂停" if paused else "防御运行中",
            )
            copy_text = "节点:%s 状态:%s 模式:%s 诱捕端口:%d 控制台端口:%s 时间:%s" % (
                node_name, "已暂停" if paused else "运行中", mode_val, len(traps), web_port, now_text)
            payload = build_payload(
                "ops", "⚙️ PortGuard 运维态势快照", "",
                subtitle="%s · %s" % (node_name, now_text),
                summary="防御%s · 诱捕端口 %d 个 · 模式 %s" % ("已暂停" if paused else "运行中", len(traps), mode_val),
                level="active", tone="warning" if paused else "success", pc=pc,
                metrics={
                    "paused": {"label": "防御状态", "value": "已暂停" if paused else "运行中",
                               "tone": "warning" if paused else "success"},
                    "mode": {"label": "防御模式", "value": mode_val, "tone": "accent"},
                    "traps": {"label": "诱捕端口", "value": str(len(traps)), "tone": "accent"},
                    "web_port": {"label": "控制台端口", "value": web_port, "tone": "neutral"},
                },
                html_blocks=detail_html,
                footer="PortGuard · 运维审计",
                actions=_actions(_copy_action("复制态势摘要", copy_text, tone="neutral")),
            )
            return payload, ""
        cs = cfg.get("cluster_sync") if isinstance(cfg.get("cluster_sync"), dict) else {}
        nodes = cs.get("cluster_nodes") if isinstance(cs.get("cluster_nodes"), list) else []
        rows = [(str(n.get("ip") or "-"), str(n.get("port") or "-"), str(n.get("remark") or "-"),
                 str(n.get("status") or "-")) for n in nodes[:15] if isinstance(n, dict)]
        sync_on = bool(cs.get("enabled"))
        html_note = None if rows else _html_callout_banner("暂无协同节点", "当前未配置多机联防协同节点。", tone="indigo")
        md = _md_table(["节点 IP", "端口", "备注", "状态"], rows) if rows else None
        payload = build_payload(
            "cluster", "🌐 集群协同态势（%d 个节点）" % len(nodes), "",
            subtitle="集群同步：%s · %s" % ("已启用" if sync_on else "未启用", now_text),
            summary="集群同步%s · 共 %d 个协同节点" % ("已启用" if sync_on else "未启用", len(nodes)),
            level="active", tone="indigo", pc=pc,
            metrics={
                "enabled": {"label": "集群同步", "value": "已启用" if sync_on else "未启用",
                            "tone": "success" if sync_on else "neutral"},
                "nodes": {"label": "协同节点", "value": str(len(nodes)), "tone": "indigo"},
            },
            html_blocks=html_note,
            markdown=md,
            footer="PortGuard · 集群协同",
            actions=_actions(_copy_action("复制节点列表", "\n".join("%s:%s (%s)" % (r[0], r[1], r[2]) for r in rows), tone="neutral")),
        )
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
        if event in _ALL_LIVE_CARD_EVENTS:
            ok, msg = _push_live_card_sync(pc, task, strategy=event)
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


def delete_live_card_task(cfg=None, task=None):
    """手动撤回指定实时卡任务对应的所有 Poster 卡片（同步返回结果）。"""
    pc = get_poster_config(cfg)
    task = task if isinstance(task, dict) else {}
    pc = _task_pc(pc, task)
    ok, err = validate_endpoint(pc.get("base_url"), pc.get("allow_private_endpoint"))
    if not ok:
        return {"success": False, "msg": err}
    if not str(pc.get("push_key") or "").strip():
        return {"success": False, "msg": "未配置 Poster Push Key"}
    events = [str(e) for e in (task.get("events") or []) if str(e) in _ALL_LIVE_CARD_EVENTS]
    if not events:
        return {"success": False, "msg": "该任务不是实时卡任务"}
    client = _build_client(pc)
    results = []
    for ev in events:
        ckey = _task_card_key(task, ev)
        try:
            client.delete_card(ckey)
            results.append((ev, True, "已撤回"))
        except Exception as exc:
            # 404 表示卡片本来就不存在，视作已清理
            if getattr(exc, "status", None) == 404:
                results.append((ev, True, "卡片已不存在"))
            else:
                results.append((ev, False, str(exc)[:160]))
        with _LIVE_CARD_STATE_LOCK:
            _LIVE_CARD_LAST_STATE.pop(ckey, None)
        if ev == "live_wave":
            _WAVE_CARD_STATE.pop(str(task.get("id") or "default"), None)
    success = any(ok_i for _, ok_i, _ in results)
    parts = ["%s：%s" % (_STRATEGY_LABELS.get(ev, ev), msg) for ev, _, msg in results]
    return {"success": success, "msg": "；".join(parts)}


def retract_removed_live_cards(old_pp, new_pp):
    """配置保存后：对被停用、修改策略、删除或总开关关闭的实时卡自动异步撤回。"""
    old_pc = get_poster_config({"poster_push": old_pp}) if isinstance(old_pp, dict) else None
    new_pc = get_poster_config({"poster_push": new_pp}) if isinstance(new_pp, dict) else None
    if not old_pc:
        return 0
    old_entries = list(_iter_live_card_entries(old_pc.get("tasks"))) if old_pc.get("enabled") else []
    # 兼容清理：旧配置中已合并的 live_traffic / live_cluster 卡片也一并纳入待撤回集合
    if old_pc.get("enabled") and isinstance(old_pp.get("tasks"), list):
        seen_old_keys = {ck for _, _, ck in old_entries}
        for raw_task in old_pp.get("tasks"):
            if not isinstance(raw_task, dict) or not raw_task.get("enabled"):
                continue
            if raw_task.get("type") != "live_card":
                continue
            for ev in (raw_task.get("events") or []):
                if ev in ("live_traffic", "live_cluster"):
                    ck = _task_card_key(raw_task, ev)
                    if ck not in seen_old_keys:
                        seen_old_keys.add(ck)
                        old_entries.append((raw_task, ev, ck))
    if not old_entries:
        return 0
    new_keys = set()
    if new_pc and new_pc.get("enabled"):
        for _, _, ckey in _iter_live_card_entries(new_pc.get("tasks")):
            new_keys.add(ckey)
    to_retract = [(task, ev, ckey) for task, ev, ckey in old_entries if ckey not in new_keys]
    if not to_retract:
        return 0
    conn_pc = new_pc if (new_pc and str(new_pc.get("base_url") or "").strip() and str(new_pc.get("push_key") or "").strip()) else old_pc
    ok, _ = validate_endpoint(conn_pc.get("base_url"), conn_pc.get("allow_private_endpoint"))
    if not ok or not str(conn_pc.get("push_key") or "").strip():
        return 0
    retracted = 0
    for task, ev, ckey in to_retract:
        with _LIVE_CARD_STATE_LOCK:
            _LIVE_CARD_LAST_STATE.pop(ckey, None)
        if ev == "live_wave":
            _WAVE_CARD_STATE.pop(str(task.get("id") or "default"), None)
        if not _SEMA.acquire(blocking=False):
            continue
        def _run_del(card_key=ckey, target_pc=_task_pc(conn_pc, task)):
            try:
                _build_client(target_pc).delete_card(card_key)
            except Exception:
                pass
            finally:
                _SEMA.release()
        try:
            threading.Thread(target=_run_del, daemon=True, name="PosterCardDel").start()
            retracted += 1
        except Exception:
            _SEMA.release()
    return retracted


# ---------------------------------------------------------------------------
# 具体事件
# ---------------------------------------------------------------------------

def _level_tone(level):
    text = str(level or "")
    if "极高危" in text or "严重" in text or "高危" in text:
        return "danger"
    if "中危" in text or "警告" in text:
        return "warning"
    return "accent"


def notify_ban(ip, reason="", level="", port=0, country="", category="", cfg=None):
    kw = _build_ban_kwargs(
        str(ip or "-"),
        port_text=str(port or "-"),
        level=str(level or "高危"),
        reason=str(reason or "未知"),
        country=str(country or "分析中"),
        category=str(category or "端口探测"),
    )
    title = kw.pop("title")
    body = kw.pop("body")
    ok = notify("ban", title, body, cfg=cfg, **kw)
    _record_ban(ip, cfg, port=port, level=level, reason=reason)
    return ok


def _record_ban(ip, cfg=None, port=0, level="", reason=""):
    pc = get_poster_config(cfg)
    if not pc.get("enabled"):
        return
    now = time.time()
    now_str = time.strftime("%H:%M:%S")
    raw_tasks = pc.get("tasks")
    to_fire_tasks = []
    wave_card_actions = []  # (mode: 'upsert'|'patch', task, snapshot_dict)
    fire_legacy = None

    with _RECENT_BANS_LOCK:
        _RECENT_BANS.append((now, str(ip)))
        if isinstance(raw_tasks, list):
            wave_tasks = [t for t in raw_tasks
                          if isinstance(t, dict) and t.get("enabled")
                          and t.get("type") == "realtime" and "wave" in (t.get("events") or [])]
            for task in wave_tasks:
                tid = str(task.get("id") or "wave")
                window = _clamp_int(task.get("window"), 60, 5, 86400)
                threshold = _clamp_int(task.get("threshold"), 8, 2, 1000)
                recent_ips = {x[1] for x in _RECENT_BANS if now - x[0] <= window}
                last_ts = _LAST_WAVE_TS_BY_TASK.get(tid, 0.0)
                if len(recent_ips) >= threshold and now - last_ts >= window:
                    _LAST_WAVE_TS_BY_TASK[tid] = now
                    to_fire_tasks.append((task, len(recent_ips), window, threshold))

            # 联动「攻击潮动态追踪实时卡」(live_wave)
            wave_card_tasks = [t for t in raw_tasks
                               if isinstance(t, dict) and t.get("enabled")
                               and t.get("type") == "live_card" and "live_wave" in (t.get("events") or [])]
            for task in wave_card_tasks:
                tid = str(task.get("id") or "wave_card")
                window = _clamp_int(task.get("window"), 60, 5, 86400)
                threshold = _clamp_int(task.get("threshold"), 8, 2, 1000)
                recent_entries = [x for x in _RECENT_BANS if now - x[0] <= window]
                recent_ips = {x[1] for x in recent_entries}
                st = _WAVE_CARD_STATE.get(tid)
                item_tl = {
                    "time": now_str,
                    "title": str(ip),
                    "text": "端口 %s · %s" % (port or "-", level or reason or "恶意封禁"),
                    "tone": "danger",
                }
                if st and st.get("active"):
                    st["last_ban_ts"] = now
                    st["ips"].add(str(ip))
                    st["events_count"] = int(st.get("events_count") or 0) + 1
                    st["peak_ips"] = max(int(st.get("peak_ips") or 0), len(recent_ips))
                    if now - float(st.get("last_patch_ts") or 0.0) >= 3.0:
                        st["last_patch_ts"] = now
                        wave_card_actions.append(("patch", task, {
                            "ip_count": len(st["ips"]),
                            "window_ips": len(recent_ips),
                            "events_count": st["events_count"],
                            "window": window,
                            "threshold": threshold,
                            "duration": max(1, int(now - st["started_ts"])),
                            "timeline_item": item_tl,
                        }))
                elif len(recent_ips) >= threshold:
                    st = {
                        "active": True,
                        "started_ts": now,
                        "last_ban_ts": now,
                        "last_patch_ts": now,
                        "ips": set(recent_ips),
                        "events_count": len(recent_entries),
                        "peak_ips": len(recent_ips),
                        "card_key": _task_card_key(task, "live_wave"),
                    }
                    _WAVE_CARD_STATE[tid] = st
                    wave_card_actions.append(("upsert", task, {
                        "ip_count": len(recent_ips),
                        "window_ips": len(recent_ips),
                        "events_count": len(recent_entries),
                        "window": window,
                        "threshold": threshold,
                        "duration": 0,
                        "timeline_item": item_tl,
                    }))
        elif pc.get("notify_wave"):
            window = max(5, int(pc.get("wave_window_seconds") or 60))
            threshold = max(2, int(pc.get("wave_threshold") or 8))
            recent_ips = {x[1] for x in _RECENT_BANS if now - x[0] <= window}
            global _LAST_WAVE_TS
            if len(recent_ips) >= threshold and now - _LAST_WAVE_TS >= window:
                _LAST_WAVE_TS = now
                fire_legacy = (len(recent_ips), window, threshold)

    # 在释放锁后再查 SQLite 并异步推送，避免持锁阻塞封禁主链路
    for task, count, window, threshold in to_fire_tasks:
        try:
            _send_wave_for_pc(count, window, threshold, _task_pc(pc, task))
        except Exception:
            pass
    for mode, task, snap in wave_card_actions:
        try:
            _dispatch_wave_live_card(_task_pc(pc, task), task, mode, snap)
        except Exception:
            pass
    if fire_legacy is not None:
        count, window, threshold = fire_legacy
        try:
            notify_wave(count, window, cfg=cfg, threshold=threshold)
        except Exception:
            pass


def _build_wave_kwargs(count, window, threshold, total_events=None):
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    percent = min(100, int(count * 100 / threshold))
    recent = _query_all(
        "SELECT ip, port, level, attack_time, timestamp FROM events "
        "WHERE status = 'BANNED' AND timestamp >= ? ORDER BY timestamp DESC LIMIT 6",
        (int(time.time()) - window,))
    ips = []
    for r in recent:
        ip_val = str(r.get("ip") or "").strip()
        if ip_val and ip_val not in ips:
            ips.append(ip_val)
    timeline = [{
        "time": r.get("attack_time") or now,
        "title": str(r.get("ip") or "未知 IP"),
        "text": "端口 %s · %s" % (r.get("port") or "-", r.get("level") or "高危"),
        "tone": "danger",
    } for r in recent]
    banner = _html_callout_banner(
        "短时高频攻击触发聚合阈值",
        "建议检查云安全组与对外暴露端口，确认是否存在扫描扫段或异常业务探测。",
        tone="danger",
    )
    metrics = {
        "ips": {"label": "攻击 IP", "value": str(count), "tone": "danger"},
        "window": {"label": "统计窗口", "value": str(window), "unit": "秒", "tone": "accent"},
        "threshold": {"label": "触发阈值", "value": str(threshold), "unit": "IP", "tone": "warning"},
    }
    if total_events is not None:
        metrics["events"] = {"label": "拦截次数", "value": str(total_events), "tone": "danger"}
    return {
        "title": "🚨 攻击潮聚合：%d 个 IP 在 %d 秒内被阻断" % (count, window),
        "body": "",
        "subtitle": "%d 秒窗口 · 阈值 %d IP · %s" % (window, threshold, now),
        "summary": "%d 个 IP 在 %d 秒内被阻断（阈值 %d）" % (count, window, threshold),
        "level": "critical",
        "tone": "danger",
        "tags": ["攻击潮"],
        "metrics": metrics,
        "progress": {"label": "攻击潮阈值进度", "status": "%d / %d IP" % (count, threshold),
                     "percent": percent, "tone": "danger"},
        "html_blocks": banner,
        "timeline": timeline,
        "footer": "PortGuard · 攻击潮聚合",
        "actions": _actions(_copy_action("复制攻击 IP", "\n".join(ips), tone="danger")),
    }


def _send_wave_for_pc(count, window_seconds, threshold, pc):
    threshold = max(2, int(threshold or 8))
    window = max(5, int(window_seconds or 60))
    kw = _build_wave_kwargs(count, window, threshold)
    title = kw.pop("title")
    body = kw.pop("body")
    return _send_event("wave", title, body, pc=pc, **kw)


def notify_wave(count, window_seconds, cfg=None, threshold=None):
    threshold = max(2, int(threshold or get_poster_config(cfg).get("wave_threshold") or 8))
    window = max(5, int(window_seconds or 60))
    kw = _build_wave_kwargs(count, window, threshold)
    title = kw.pop("title")
    body = kw.pop("body")
    return notify("wave", title, body, cfg=cfg, **kw)


def notify_unban(ip, operator="", cfg=None):
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    ip = str(ip or "-")
    operator = str(operator or "控制台")
    detail_html = _html_detail_card(
        [("解封时间", now), ("执行状态", "已从内核黑名单与防火墙移除")],
        tone="success",
        badge="解封完成",
    )
    return notify(
        "unban", "🔓 已解封 %s" % ip, "",
        subtitle="操作来源：%s · %s" % (operator, now),
        summary="%s 已由 %s 解封" % (ip, operator),
        level="passive", tone="success", cfg=cfg,
        metrics={
            "ip": {"label": "已解封 IP", "value": ip[:120], "tone": "success"},
            "operator": {"label": "操作来源", "value": operator[:120], "tone": "accent"},
        },
        html_blocks=detail_html,
        footer="PortGuard · 封禁管理",
        actions=_actions(_copy_action("复制 IP", ip, tone="neutral")))


def notify_new_port(port, name="", process="", pid=0, action="", cfg=None, proc_name=""):
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    port = str(port or "-")
    name = str(name or "-")
    process = str(process or proc_name or "-")
    pid_text = str(pid or "-")
    action = str(action or "已自动纳管")
    detail_html = _html_detail_card(
        [("进程信息", "%s (PID %s)" % (process, pid_text)),
         ("自动处置", action),
         ("发现时间", now)],
        tone="accent",
        badge="新增监听",
        note="如非预期业务端口，请及时核查对应进程并收紧防火墙策略。",
    )
    return notify(
        "new_port", "🆕 新增监听端口 %s" % port, "",
        subtitle="%s · %s" % (name, process),
        summary="检测到新增监听端口 %s（%s / %s），%s" % (port, name, process, action),
        level="active", tone="accent", cfg=cfg,
        metrics={
            "port": {"label": "监听端口", "value": port, "tone": "accent"},
            "service": {"label": "识别服务", "value": name[:120], "tone": "neutral"},
            "pid": {"label": "进程 PID", "value": pid_text, "tone": "neutral"},
        },
        html_blocks=detail_html,
        footer="PortGuard · 监听端口巡检",
        actions=_actions(_copy_action("复制端口", port, tone="accent")))


def _c2_fingerprint(alerts):
    parts = []
    for item in alerts[:20]:
        if not isinstance(item, dict):
            continue
        parts.append("%s:%s:%s:%s" % (
            item.get("remote_ip") or item.get("ip") or "",
            item.get("local_port") or "",
            item.get("direction") or "",
            item.get("pid") or "",
        ))
    parts.sort()
    return "|".join(parts)


def notify_c2(alerts, cfg=None, force=False):
    alerts = alerts if isinstance(alerts, (list, tuple)) else []
    if not alerts:
        return False
    if not force:
        fp = _c2_fingerprint(alerts)
        now_mono = time.monotonic()
        with _C2_LAST_LOCK:
            global _C2_LAST_FP, _C2_LAST_TS
            if fp and fp == _C2_LAST_FP and (now_mono - _C2_LAST_TS) < _C2_COOLDOWN_SECONDS:
                return False
            _C2_LAST_FP = fp
            _C2_LAST_TS = now_mono
    kw = _build_c2_kwargs(alerts)
    title = kw.pop("title")
    body = kw.pop("body")
    return notify("c2", title, body, cfg=cfg, **kw)


def notify_ops(action, detail="", cfg=None):
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    action = str(action or "运维事件")
    detail = str(detail or "-")
    node = str((get_poster_config(cfg)).get("source") or "portguard")
    detail_html = _html_detail_card(
        [("变更详情", detail), ("触发时间", now)],
        tone="accent",
        badge=action,
    )
    return notify(
        "ops", "⚙️ %s" % action, "",
        subtitle="节点：%s · %s" % (node, now),
        summary="%s：%s" % (action, detail[:100]),
        level="active", tone="accent", cfg=cfg,
        metrics={
            "event": {"label": "运维事件", "value": action[:120], "tone": "accent"},
            "node": {"label": "所属节点", "value": node[:120], "tone": "neutral"},
        },
        html_blocks=detail_html,
        footer="PortGuard · 运维审计",
        actions=_actions(_copy_action("复制详情", "%s | %s | %s" % (action, detail, now), tone="neutral")))


def notify_cluster(action, detail="", cfg=None):
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    action = str(action or "集群事件")
    detail = str(detail or "-")
    node = str((get_poster_config(cfg)).get("source") or "portguard")
    detail_html = _html_detail_card(
        [("变更内容", detail), ("同步时间", now)],
        tone="indigo",
        badge=action,
    )
    return notify(
        "cluster", "🌐 %s" % action, "",
        subtitle="本地节点：%s · %s" % (node, now),
        summary="%s：%s" % (action, detail[:100]),
        level="active", tone="indigo", cfg=cfg,
        metrics={
            "event": {"label": "集群事件", "value": action[:120], "tone": "indigo"},
            "node": {"label": "本地节点", "value": node[:120], "tone": "neutral"},
        },
        html_blocks=detail_html,
        footer="PortGuard · 集群协同",
        actions=_actions(_copy_action("复制详情", "%s | %s | %s" % (action, detail, now), tone="neutral")))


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
        raw_hour = pc.get("report_hour")
        hour = _clamp_int(9 if raw_hour is None else raw_hour, 9, 0, 23)
    else:
        hour = _clamp_int(hour, 9, 0, 23)
    try:
        current_hour = time.localtime().tm_hour
    except Exception:
        current_hour = 0
    return bool(pc.get("enabled") and pc.get("notify_report")
                and current_hour >= hour and sent_date != today)


def _hidden_ips_filter_sql(conn, table_alias=""):
    """与 stats_controller 口径对齐：存在隐藏 IP 时自动过滤，表不存在时静默跳过。"""
    try:
        row = conn.execute("SELECT 1 FROM hidden_ips LIMIT 1").fetchone()
        if not row:
            return ""
    except Exception:
        return ""
    col = ("%s.ip" % table_alias) if table_alias else "ip"
    return " AND %s NOT IN (SELECT ip FROM hidden_ips)" % col


def collect_stats(include_details=False):
    """从 SQLite 汇总今日安全数据，供实时卡和日报使用。

    统计窗口为本地时区自然日（当天 00:00 起），并自动排除 hidden_ips。
    """
    result = {
        "today_events": 0,
        "yesterday_events": 0,
        "last_hour_events": 0,
        "today_ips": 0,
        "active_bans": 0,
        "high_risk_events": 0,
        "top_country": "-",
        "top_port": "-",
        "top_port_name": "",
        "top_countries": [],
        "level_counts": [],
        "ban_details": [],
    }
    conn = None
    try:
        conn = get_db()
        cur = conn.cursor()
        now_ts = int(time.time())
        day_start = _natural_day_start()
        h_and = _hidden_ips_filter_sql(conn)
        h_and_e = _hidden_ips_filter_sql(conn, "e")

        cur.execute("SELECT COUNT(*), COUNT(DISTINCT ip) FROM events WHERE timestamp >= ?" + h_and, (day_start,))
        row = cur.fetchone()
        if row:
            result["today_events"] = int(row[0] or 0)
            result["today_ips"] = int(row[1] or 0)
        cur.execute(
            "SELECT COUNT(*) FROM events WHERE timestamp >= ? AND timestamp < ?" + h_and,
            (day_start - 86400, day_start),
        )
        row = cur.fetchone()
        if row:
            result["yesterday_events"] = int(row[0] or 0)
        cur.execute("SELECT COUNT(*) FROM events WHERE timestamp >= ?" + h_and, (now_ts - 3600,))
        row = cur.fetchone()
        if row:
            result["last_hour_events"] = int(row[0] or 0)
        cur.execute("SELECT COUNT(*) FROM blacklist WHERE (ban_expire IS NULL OR ban_expire > ?)" + h_and, (now_ts,))
        row = cur.fetchone()
        if row:
            result["active_bans"] = int(row[0] or 0)
        cur.execute(
            "SELECT country, COUNT(*) AS c FROM events "
            "WHERE timestamp >= ? AND country NOT IN ('', '未知地域', '分析中', '分析中...')" + h_and +
            " GROUP BY country ORDER BY c DESC LIMIT 4",
            (day_start,),
        )
        c_rows = cur.fetchall()
        if c_rows:
            result["top_country"] = str(c_rows[0][0] or "-")
            result["top_countries"] = [(str(r[0]), int(r[1] or 0)) for r in c_rows if r[0]]
        cur.execute(
            "SELECT level, COUNT(*) AS c FROM events WHERE timestamp >= ?" + h_and +
            " GROUP BY level ORDER BY c DESC LIMIT 4",
            (day_start,),
        )
        l_rows = cur.fetchall()
        if l_rows:
            levels = [(str(r[0] or "未分级"), int(r[1] or 0)) for r in l_rows]
            result["level_counts"] = levels
            result["high_risk_events"] = sum(
                cnt for lv, cnt in levels if ("极高危" in lv or "高危" in lv or "严重" in lv)
            )
        cur.execute("SELECT port, port_name, COUNT(*) AS c FROM events WHERE timestamp >= ?" + h_and + " GROUP BY port, port_name ORDER BY c DESC LIMIT 1", (day_start,))
        row = cur.fetchone()
        if row:
            result["top_port"] = str(row[0] or "-")
            result["top_port_name"] = str(row[1] or "")
        if include_details:
            cur.execute(
                "SELECT e.ip, e.port, e.port_name, e.category, e.level, e.attack_time, b.reason "
                "FROM events e LEFT JOIN blacklist b ON b.ip = e.ip "
                "WHERE e.timestamp >= ?" + h_and_e + " ORDER BY e.timestamp DESC LIMIT 20",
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


def collect_analytics_24h():
    """按「多维分析 24H」完全一致的口径汇总最近 24 小时安全与流量数据（自动过滤 hidden_ips）。"""
    result = {
        "total_probes": 0,
        "raw_port_probes": 0,
        "total_intercepted": 0,
        "prev_24h_intercepted": 0,
        "unique_attackers": 0,
        "unique_countries": 0,
        "total_web_requests": 0,
        "abnormal_web_requests": 0,
        "ban_rate": 0.0,
        "active_bans": 0,
        "high_risk_events": 0,
        "top_countries": [],
        "top_ports": [],
        "level_counts": [],
        "top_paths": [],
        "top_probe_ports": [],
    }
    conn = None
    try:
        conn = get_db()
        cur = conn.cursor()
        now_ts = int(time.time())
        end_ts = now_ts + 1
        cutoff_ts = now_ts - 86400
        prev_cutoff_ts = cutoff_ts - 86400
        h_and = _hidden_ips_filter_sql(conn)

        # 1. 事件表核心指标（与 handle_analytics range=24h 完全一致）
        cur.execute(
            "SELECT COUNT(*), COUNT(DISTINCT ip) FROM events WHERE timestamp >= ? AND timestamp < ?" + h_and,
            (cutoff_ts, end_ts),
        )
        row = cur.fetchone()
        if row:
            result["total_intercepted"] = int(row[0] or 0)
            result["unique_attackers"] = int(row[1] or 0)

        cur.execute(
            "SELECT COUNT(*) FROM events WHERE timestamp >= ? AND timestamp < ?" + h_and,
            (prev_cutoff_ts, cutoff_ts),
        )
        row = cur.fetchone()
        if row:
            result["prev_24h_intercepted"] = int(row[0] or 0)

        cur.execute(
            "SELECT COUNT(DISTINCT country) FROM events "
            "WHERE timestamp >= ? AND timestamp < ? "
            "AND country NOT IN ('分析中...', '分析中', '', '未知地域', 'Localhost', '本地回环')" + h_and,
            (cutoff_ts, end_ts),
        )
        row = cur.fetchone()
        if row:
            result["unique_countries"] = int(row[0] or 0)

        cur.execute(
            "SELECT country, COUNT(*) AS c FROM events "
            "WHERE timestamp >= ? AND timestamp < ? "
            "AND country NOT IN ('分析中...', '分析中', '', '未知地域', 'Localhost', '本地回环')" + h_and +
            " GROUP BY country ORDER BY c DESC LIMIT 4",
            (cutoff_ts, end_ts),
        )
        result["top_countries"] = [(str(r[0]), int(r[1] or 0)) for r in cur.fetchall() if r[0]]

        cur.execute(
            "SELECT port, MAX(port_name), COUNT(*) AS c FROM events "
            "WHERE timestamp >= ? AND timestamp < ?" + h_and +
            " GROUP BY port ORDER BY c DESC LIMIT 4",
            (cutoff_ts, end_ts),
        )
        result["top_ports"] = [
            ("%s %s" % (r[0], r[1]) if r[1] else ("端口 %s" % r[0]), int(r[2] or 0))
            for r in cur.fetchall()
        ]

        cur.execute(
            "SELECT COALESCE(level, '高危'), COUNT(*) AS c FROM events "
            "WHERE timestamp >= ? AND timestamp < ?" + h_and +
            " GROUP BY COALESCE(level, '高危') ORDER BY c DESC LIMIT 4",
            (cutoff_ts, end_ts),
        )
        levels = [(str(r[0] or "高危"), int(r[1] or 0)) for r in cur.fetchall()]
        result["level_counts"] = levels
        result["high_risk_events"] = sum(
            cnt for lv, cnt in levels if ("极高危" in lv or "高危" in lv or "严重" in lv)
        )

        # 2. 黑名单生效封禁数
        try:
            cur.execute("SELECT COUNT(*) FROM blacklist WHERE (ban_expire IS NULL OR ban_expire > ?)" + h_and, (end_ts,))
            row = cur.fetchone()
            if row:
                result["active_bans"] = int(row[0] or 0)
        except Exception:
            pass

        # 3. 端口探测明细（与 handle_analytics 一致：action != 'WHITELIST'）
        non_intercepted_probes = 0
        try:
            cur.execute(
                "SELECT COUNT(*) FROM port_access_logs "
                "WHERE timestamp >= ? AND timestamp < ? AND action != 'WHITELIST'" + h_and,
                (cutoff_ts, end_ts),
            )
            row = cur.fetchone()
            if row:
                result["raw_port_probes"] = int(row[0] or 0)

            cur.execute(
                "SELECT COUNT(*) FROM port_access_logs "
                "WHERE timestamp >= ? AND timestamp < ? AND action NOT IN ('INTERCEPTED', 'WHITELIST')" + h_and,
                (cutoff_ts, end_ts),
            )
            row = cur.fetchone()
            if row:
                non_intercepted_probes = int(row[0] or 0)

            cur.execute(
                "SELECT port, MAX(port_name), COUNT(*) AS c FROM port_access_logs "
                "WHERE timestamp >= ? AND timestamp < ? AND action != 'WHITELIST'" + h_and +
                " GROUP BY port ORDER BY c DESC LIMIT 4",
                (cutoff_ts, end_ts),
            )
            result["top_probe_ports"] = [
                ("%s %s" % (r[0], r[1]) if r[1] else ("端口 %s" % r[0]), int(r[2] or 0))
                for r in cur.fetchall()
            ]
        except Exception:
            pass

        total_probes = max(
            result["raw_port_probes"],
            result["total_intercepted"] + non_intercepted_probes,
            result["unique_attackers"],
        )
        result["total_probes"] = total_probes
        if total_probes > 0:
            result["ban_rate"] = round(min(100.0, max(0.0, (result["total_intercepted"] / total_probes) * 100.0)), 1)
        else:
            result["ban_rate"] = 100.0 if result["total_intercepted"] > 0 else 0.0

        # 4. Web 访问日志（与 handle_analytics 异常判定完全一致）
        try:
            cur.execute(
                "SELECT COUNT(*) FROM access_logs WHERE timestamp >= ? AND timestamp < ?" + h_and,
                (cutoff_ts, end_ts),
            )
            row = cur.fetchone()
            if row:
                result["total_web_requests"] = int(row[0] or 0)

            cur.execute(
                "SELECT COUNT(*) FROM access_logs WHERE timestamp >= ? AND timestamp < ? "
                "AND (status_code >= 400 OR path LIKE '%.env%' OR path LIKE '%.git%' "
                "OR path LIKE '%php%' OR path LIKE '%admin%' OR path LIKE '%actuator%')" + h_and,
                (cutoff_ts, end_ts),
            )
            row = cur.fetchone()
            if row:
                result["abnormal_web_requests"] = int(row[0] or 0)

            cur.execute(
                "SELECT path, COUNT(*) AS c FROM access_logs WHERE timestamp >= ? AND timestamp < ? "
                "AND (status_code >= 400 OR path LIKE '%.env%' OR path LIKE '%.git%' "
                "OR path LIKE '%php%' OR path LIKE '%admin%' OR path LIKE '%actuator%')" + h_and +
                " GROUP BY path ORDER BY c DESC LIMIT 4",
                (cutoff_ts, end_ts),
            )
            top_abn = [(str(r[0] or "/")[:48], int(r[1] or 0)) for r in cur.fetchall() if r[0]]
            if not top_abn:
                cur.execute(
                    "SELECT path, COUNT(*) AS c FROM access_logs WHERE timestamp >= ? AND timestamp < ?" + h_and +
                    " GROUP BY path ORDER BY c DESC LIMIT 4",
                    (cutoff_ts, end_ts),
                )
                top_abn = [(str(r[0] or "/")[:48], int(r[1] or 0)) for r in cur.fetchall() if r[0]]
            result["top_paths"] = top_abn
        except Exception:
            pass
    except Exception:
        pass
    finally:
        try:
            if conn is not None:
                conn.close()
        except Exception:
            pass
    return result


def collect_traffic_stats():
    """兼容封装：返回与多维分析 24H 完全一致的 Web 与端口探测统计。"""
    a24 = collect_analytics_24h()
    return {
        "web_total": a24["total_web_requests"],
        "web_abnormal": a24["abnormal_web_requests"],
        "port_probes": a24["total_probes"],
        "port_intercepted": a24["total_intercepted"],
        "ban_rate": a24["ban_rate"],
        "top_paths": a24["top_paths"],
        "top_probe_ports": a24["top_probe_ports"] or a24["top_ports"],
    }


def _resolve_stale_after(task, pc):
    explicit = _clamp_int((task or {}).get("stale_after"), 0, 0, 604800)
    if explicit > 0:
        return explicit
    interval = _clamp_int((task or {}).get("interval") or pc.get("live_card_interval_seconds"), 60, 30, 86400)
    return max(180, interval * 3)


def _should_notify_state_transition(card_key, new_state, task, *, manual=False):
    """仅当状态从正常跃迁到异常（warning/error）且启用异常提醒时触发带声提醒。"""
    if manual:
        return False
    notify_on_alert = bool((task or {}).get("notify_on_alert", True))
    with _LIVE_CARD_STATE_LOCK:
        prev_state = _LIVE_CARD_LAST_STATE.get(card_key)
        _LIVE_CARD_LAST_STATE[card_key] = new_state
    if not notify_on_alert:
        return False
    return new_state in ("warning", "error") and prev_state not in ("warning", "error")


def _stats_progress_and_html(stats, *, max_countries=4, title="今日威胁来源分布"):
    total = int(stats.get("today_events") or 0)
    high = int(stats.get("high_risk_events") or 0)
    progress = None
    if total > 0:
        pct = min(100, int(round(high * 100.0 / total)))
        p_tone = "danger" if pct >= 50 else ("warning" if pct >= 20 else "success")
        progress = {
            "label": "高危 / 极高危占比",
            "status": "%d / %d (%d%%)" % (high, total, pct),
            "percent": pct,
            "tone": p_tone,
        }
    pills = [(lv, cnt, _level_tone(lv)) for lv, cnt in (stats.get("level_counts") or []) if cnt > 0]
    countries = list(stats.get("top_countries") or [])[:max_countries]
    html_block = None
    if countries or pills:
        html_block = _html_bar_breakdown(title, countries, pills=pills, tone="accent")
    elif total == 0:
        html_block = _html_callout_banner("今日暂无拦截记录", "当前防护运行正常，本地自然日 00:00 至今未触发恶意封禁。", tone="success")
    return progress, html_block


def _build_live_overview_payload(pc, task=None, *, strategy="live_overview", manual=False):
    """模板 1：🛡️ 24H 安全态势总览卡（多维分析 24H 唯一常驻总览，融合 Web 异常与集群健康状态）。"""
    a24 = collect_analytics_24h()
    cfg = load_config()
    now = time.strftime("%H:%M:%S")
    node_name = str(cfg.get("node_name") or "本机节点")
    paused = bool(cfg.get("defense_paused"))
    cs = cfg.get("cluster_sync") if isinstance(cfg.get("cluster_sync"), dict) else {}
    nodes = [n for n in (cs.get("cluster_nodes") or []) if isinstance(n, dict)]
    offline_nodes = [n for n in nodes if _is_cluster_node_offline(n)]
    online_cnt = len(nodes) - len(offline_nodes)
    wave_th = _clamp_int((task or {}).get("threshold") or pc.get("wave_threshold"), 8, 2, 1000)
    now_ts = time.time()
    with _RECENT_BANS_LOCK:
        recent_60_ips = len({x[1] for x in _RECENT_BANS if now_ts - x[0] <= 60})
    if recent_60_ips >= wave_th:
        c_state, c_label, c_tone, level = "error", "遭受高频攻击", "danger", "critical"
    elif paused:
        c_state, c_label, c_tone, level = "warning", "防御已暂停", "warning", "timeSensitive"
    elif offline_nodes:
        c_state, c_label, c_tone, level = "warning", "%d 个节点异常" % len(offline_nodes), "warning", "timeSensitive"
    else:
        c_state, c_label, c_tone, level = "live", "防护运行中", "success", "active"

    card_key = _task_card_key(task, strategy) if task is not None else OVERVIEW_CARD_KEY
    delta_ev = _format_delta(a24["total_intercepted"], a24["prev_24h_intercepted"])

    progress = None
    if a24["total_probes"] > 0 or a24["total_intercepted"] > 0:
        ban_pct = int(round(a24["ban_rate"]))
        progress = {
            "label": "24H 拦截封禁率",
            "status": "%d / %d (%.1f%%)" % (a24["total_intercepted"], a24["total_probes"], a24["ban_rate"]),
            "percent": min(100, max(0, ban_pct)),
            "tone": "success" if ban_pct >= 80 else ("warning" if ban_pct >= 40 else "accent"),
        }

    html_blocks = []
    pills = [(lv, cnt, _level_tone(lv)) for lv, cnt in (a24["level_counts"] or []) if cnt > 0]
    if a24["top_countries"] or pills:
        html_blocks.append(_html_bar_breakdown("近 24H Top 攻击来源", a24["top_countries"][:3], pills=pills, tone="accent"))
    top_ports = a24["top_ports"] or a24["top_probe_ports"]
    if top_ports:
        html_blocks.append(_html_bar_breakdown("近 24H Top 受攻击端口", top_ports[:3], tone="warning"))
    if a24["top_paths"]:
        html_blocks.append(_html_bar_breakdown("近 24H Top 异常 Web 路径", a24["top_paths"][:3], tone="danger"))
    if not html_blocks:
        html_blocks.append(_html_callout_banner("近 24H 暂无拦截记录", "当前防护运行正常，近 24 小时未触发恶意封禁。", tone="success"))

    metrics = {
        "probes": {"label": "24H 总探测", "value": str(a24["total_probes"]), "tone": "accent"},
        "events": {"label": "24H 拦截", "value": str(a24["total_intercepted"]), "delta": delta_ev, "tone": "danger"},
        "bans": {"label": "生效封禁", "value": str(a24["active_bans"]), "tone": "danger"},
    }
    if a24["total_web_requests"] > 0:
        metrics["web"] = {
            "label": "Web 异常/请求",
            "value": "%d / %d" % (a24["abnormal_web_requests"], a24["total_web_requests"]),
            "tone": "warning" if a24["abnormal_web_requests"] > 0 else "accent",
        }
    else:
        metrics["ips"] = {"label": "独立攻击源", "value": str(a24["unique_attackers"]), "tone": "warning"}

    cluster_seg = ("协同 %d/%d · " % (online_cnt, len(nodes))) if nodes else ""
    payload = build_payload(
        "ops", "🛡️ PortGuard 24H 安全态势总览", "",
        subtitle="%s · %s · %s多维分析 24H · %s" % (node_name, c_label, cluster_seg, now),
        summary="近 24H 探测 %d / 拦截 %d（%.1f%%）/ 攻击源 %d 个 / 生效封禁 %d" % (
            a24["total_probes"], a24["total_intercepted"], a24["ban_rate"],
            a24["unique_attackers"], a24["active_bans"]),
        level=level, tone=c_tone, pc=pc,
        metrics=metrics,
        progress=progress,
        html_blocks=html_blocks,
        footer="PortGuard · 24H 安全态势总览卡",
        card_key=card_key,
    )
    payload["notify"] = _should_notify_state_transition(card_key, c_state, task, manual=manual)
    payload["kind"] = "live_card"
    payload["card_mode"] = "monitor"
    payload["card_state"] = c_state
    payload["state_label"] = c_label
    payload["stale_after"] = _resolve_stale_after(task, pc)
    return payload, card_key


def _build_live_wave_payload(pc, task, snap=None, *, standby=False):
    """模板 2：🚨 攻击潮动态追踪卡（事件态激活 → 增量追加 → 自动平息取消置顶）。"""
    now = time.strftime("%H:%M:%S")
    window = _clamp_int((task or {}).get("window"), 60, 5, 86400)
    threshold = _clamp_int((task or {}).get("threshold"), 8, 2, 1000)
    auto_unpin = _clamp_int((task or {}).get("auto_unpin_after"), 600, 60, 86400)
    card_key = _task_card_key(task, "live_wave")

    if snap is None:
        row = _query_one(
            "SELECT COUNT(*) AS c, COUNT(DISTINCT ip) AS ips FROM events "
            "WHERE status = 'BANNED' AND timestamp >= ?",
            (int(time.time()) - window,))
        total_ev = int((row or {}).get("c") or 0)
        ip_cnt = int((row or {}).get("ips") or 0)
        recent = _query_all(
            "SELECT ip, port, level, attack_time FROM events "
            "WHERE status = 'BANNED' AND timestamp >= ? ORDER BY timestamp DESC LIMIT 6",
            (int(time.time()) - window,))
        is_wave = ip_cnt >= threshold and not standby
    else:
        total_ev = int(snap.get("events_count") or 0)
        ip_cnt = int(snap.get("ip_count") or 0)
        recent = _query_all(
            "SELECT ip, port, level, attack_time FROM events "
            "WHERE status = 'BANNED' AND timestamp >= ? ORDER BY timestamp DESC LIMIT 6",
            (int(time.time()) - window,))
        is_wave = not standby

    pct = min(100, int(round(ip_cnt * 100.0 / threshold))) if threshold > 0 else 0
    timeline = [{
        "time": r.get("attack_time") or now,
        "title": str(r.get("ip") or "未知 IP"),
        "text": "端口 %s · %s" % (r.get("port") or "-", r.get("level") or "高危"),
        "tone": "danger",
    } for r in recent]
    if not timeline and snap and snap.get("timeline_item"):
        timeline = [snap["timeline_item"]]

    if is_wave:
        c_state, c_label, c_tone, level = "live", "攻击潮进行中", "danger", "critical"
        title = "🚨 攻击潮动态追踪：%d 个 IP 被阻断" % ip_cnt
        banner = _html_callout_banner(
            "高频攻击潮正在持续",
            "本卡将原地实时刷新拦截进度与攻击流；窗口恢复平静后将自动标记平息并在 %d 秒后取消置顶。" % auto_unpin,
            tone="danger",
        )
    else:
        c_state, c_label, c_tone, level = "live", "待命监控中", "success", "active"
        title = "🛡️ 攻击潮追踪看板（待命中）"
        banner = _html_callout_banner(
            "当前窗口内未触发攻击潮",
            "监控规则：%d 秒内封禁 ≥ %d 个独立 IP 自动激活追踪卡，平息 %d 秒后自动取消置顶。" % (window, threshold, auto_unpin),
            tone="success",
        )

    payload = build_payload(
        "wave", title, "",
        subtitle="%s · %d 秒窗口 / 阈值 %d IP · %s" % (c_label, window, threshold, now),
        summary="%s：%d 个 IP / %d 次封禁" % (c_label, ip_cnt, total_ev),
        level=level, tone=c_tone, pc=pc,
        metrics={
            "ips": {"label": "封禁 IP", "value": str(ip_cnt), "tone": "danger" if is_wave else "success"},
            "events": {"label": "累计拦截", "value": str(total_ev), "tone": "warning" if total_ev else "neutral"},
            "window": {"label": "监控窗口", "value": str(window), "unit": "秒", "tone": "accent"},
            "threshold": {"label": "触发阈值", "value": str(threshold), "unit": "IP", "tone": "neutral"},
        },
        progress={"label": "攻击潮阈值进度", "status": "%d / %d IP" % (ip_cnt, threshold),
                  "percent": pct, "tone": "danger" if is_wave else "accent"},
        html_blocks=banner,
        timeline=timeline or None,
        footer="PortGuard · 攻击潮动态追踪卡",
        card_key=card_key,
    )
    payload["notify"] = bool(is_wave and (task or {}).get("notify_on_alert", True) and snap is not None)
    payload["kind"] = "live_card"
    payload["card_mode"] = "task"
    payload["card_state"] = c_state
    payload["state_label"] = c_label
    payload["stale_after"] = _clamp_int((task or {}).get("stale_after"), 0, 0, 604800) or max(180, window * 3)
    return payload, card_key


def _dispatch_wave_live_card(pc, task, mode, snap):
    ok, _ = validate_endpoint(pc.get("base_url"), pc.get("allow_private_endpoint"))
    if not ok or not str(pc.get("push_key") or "").strip():
        return False
    card_key = _task_card_key(task, "live_wave")
    if not _SEMA.acquire(blocking=False):
        return False
    def _runner():
        try:
            client = _build_client(pc)
            if mode == "upsert":
                payload, _ = _build_live_wave_payload(pc, task, snap=snap)
                client.upsert_live_card(card_key, payload)
            else:
                ip_cnt = int(snap.get("ip_count") or 0)
                ev_cnt = int(snap.get("events_count") or 0)
                th = max(2, int(snap.get("threshold") or 8))
                win = max(5, int(snap.get("window") or 60))
                dur = int(snap.get("duration") or 0)
                pct = min(100, int(round(int(snap.get("window_ips") or ip_cnt) * 100.0 / th)))
                client.patch_live_card(
                    card_key,
                    title="🚨 攻击潮动态追踪：%d 个 IP 被阻断" % ip_cnt,
                    subtitle="攻击潮进行中 · 已持续 %d 秒 · %s" % (dur, time.strftime("%H:%M:%S")),
                    metrics={
                        "ips": {"label": "封禁 IP", "value": str(ip_cnt), "tone": "danger"},
                        "events": {"label": "累计拦截", "value": str(ev_cnt), "tone": "warning"},
                        "window": {"label": "监控窗口", "value": str(win), "unit": "秒", "tone": "accent"},
                        "threshold": {"label": "触发阈值", "value": str(th), "unit": "IP", "tone": "neutral"},
                    },
                    progress={"label": "攻击潮阈值进度", "status": "%d / %d IP" % (ip_cnt, th),
                              "percent": pct, "tone": "danger"},
                    timeline_append=snap.get("timeline_item"),
                    card_state="live",
                    state_label="攻击潮进行中",
                    tone="danger",
                    notify=False,
                )
        except Exception:
            pass
        finally:
            _SEMA.release()
    try:
        threading.Thread(target=_runner, daemon=True, name="PosterWaveCard").start()
    except Exception:
        _SEMA.release()
        return False
    return True


def _settle_wave_card_if_quiet(pc, task, now_ts=None):
    """攻击潮动态追踪卡在窗口恢复平静后，自动流转为 completed 并定时取消置顶。"""
    now_ts = time.time() if now_ts is None else float(now_ts)
    tid = str((task or {}).get("id") or "wave_card")
    window = _clamp_int((task or {}).get("window"), 60, 5, 86400)
    auto_unpin = _clamp_int((task or {}).get("auto_unpin_after"), 600, 60, 86400)
    settled_info = None
    with _RECENT_BANS_LOCK:
        st = _WAVE_CARD_STATE.get(tid)
        if st and st.get("active") and (now_ts - float(st.get("last_ban_ts") or 0.0)) >= max(30, window):
            st["active"] = False
            settled_info = {
                "card_key": st.get("card_key") or _task_card_key(task, "live_wave"),
                "ip_count": len(st.get("ips") or set()),
                "events_count": int(st.get("events_count") or 0),
                "duration": max(1, int(float(st.get("last_ban_ts") or now_ts) - float(st.get("started_ts") or now_ts))),
            }
    if not settled_info:
        return False
    target_pc = _task_pc(pc, task)
    ok, _ = validate_endpoint(target_pc.get("base_url"), target_pc.get("allow_private_endpoint"))
    if not ok or not str(target_pc.get("push_key") or "").strip():
        return False
    if not _SEMA.acquire(blocking=False):
        return False
    now_str = time.strftime("%H:%M:%S")
    def _runner():
        try:
            _build_client(target_pc).patch_live_card(
                settled_info["card_key"],
                title="✅ 攻击潮已平息（共阻断 %d 个 IP）" % settled_info["ip_count"],
                subtitle="持续 %d 秒 · 拦截 %d 次 · 平息于 %s" % (
                    settled_info["duration"], settled_info["events_count"], now_str),
                card_state="completed",
                state_label="攻击已平息",
                tone="success",
                auto_unpin_after=auto_unpin,
                complete_ttl=max(3600, auto_unpin * 2),
                timeline_append={
                    "time": now_str,
                    "title": "攻击潮平息",
                    "text": "窗口内已无新增封禁，%d 秒后自动取消置顶" % auto_unpin,
                    "tone": "success",
                },
                notify=False,
            )
        except Exception:
            pass
        finally:
            _SEMA.release()
    try:
        threading.Thread(target=_runner, daemon=True, name="PosterWaveSettle").start()
    except Exception:
        _SEMA.release()
        return False
    return True


def _build_live_traffic_payload(pc, task, *, manual=False):
    """模板 3：🌍 流量与访问审计卡（与多维分析 24H Web/端口探测口径 100% 一致）。"""
    tstats = collect_traffic_stats()
    now = time.strftime("%H:%M:%S")
    web_total = tstats["web_total"]
    web_abn = tstats["web_abnormal"]
    port_probes = tstats["port_probes"]
    port_inter = tstats["port_intercepted"]
    ban_rate = float(tstats.get("ban_rate") or 0.0)

    abn_pct = int(round(web_abn * 100.0 / web_total)) if web_total > 0 else 0

    if web_total > 0:
        progress = {
            "label": "24H Web 异常探测占比",
            "status": "%d / %d (%d%%)" % (web_abn, web_total, abn_pct),
            "percent": min(100, abn_pct),
            "tone": "danger" if abn_pct >= 50 else ("warning" if abn_pct >= 20 else "success"),
        }
    elif port_probes > 0:
        progress = {
            "label": "24H 端口探测封禁率",
            "status": "%d / %d (%.1f%%)" % (port_inter, port_probes, ban_rate),
            "percent": min(100, int(round(ban_rate))),
            "tone": "warning" if ban_rate >= 50 else "accent",
        }
    else:
        progress = None

    high_anomaly = (web_abn >= 20 and abn_pct >= 50) or port_inter >= 50
    c_state = "warning" if high_anomaly else "live"
    c_label = "异常探测偏高" if high_anomaly else "流量审计正常"
    c_tone = "warning" if high_anomaly else "accent"

    html_blocks = []
    if tstats["top_paths"]:
        html_blocks.append(_html_bar_breakdown("近 24H Top 敏感/异常路径", tstats["top_paths"], tone="warning"))
    if tstats["top_probe_ports"]:
        html_blocks.append(_html_bar_breakdown("近 24H Top 被探测端口", tstats["top_probe_ports"], tone="accent"))
    if not html_blocks:
        html_blocks.append(_html_callout_banner("近 24H 流量平稳", "近 24 小时暂无异常 Web 扫描或端口探测记录。", tone="success"))

    card_key = _task_card_key(task, "live_traffic")
    payload = build_payload(
        "ops", "🌍 流量与访问审计（24H）", "",
        subtitle="%s · 多维分析 24H · %s" % (c_label, now),
        summary="24H Web %d 次（异常 %d）· 端口探测 %d（拦截 %d）" % (web_total, web_abn, port_probes, port_inter),
        level="timeSensitive" if high_anomaly else "active",
        tone=c_tone, pc=pc,
        metrics={
            "web_total": {"label": "24H Web请求", "value": str(web_total), "tone": "accent"},
            "web_abn": {"label": "24H 异常请求", "value": str(web_abn), "tone": "warning" if web_abn else "neutral"},
            "port_probes": {"label": "24H 端口探测", "value": str(port_probes), "tone": "accent"},
            "port_inter": {"label": "24H 拦截封禁", "value": str(port_inter), "tone": "danger" if port_inter else "success"},
        },
        progress=progress,
        html_blocks=html_blocks,
        footer="PortGuard · 多维分析 24H 流量卡",
        card_key=card_key,
    )
    payload["notify"] = _should_notify_state_transition(card_key, c_state, task, manual=manual)
    payload["kind"] = "live_card"
    payload["card_mode"] = "monitor"
    payload["card_state"] = c_state
    payload["state_label"] = c_label
    payload["stale_after"] = _resolve_stale_after(task, pc)
    return payload, card_key


def _is_cluster_node_offline(node):
    status = str((node or {}).get("status") or "").strip().lower()
    if not status:
        return False
    return any(k in status for k in ("离线", "异常", "失败", "超时", "断开", "offline", "error", "fail", "down", "unreachable"))


def _build_live_cluster_payload(pc, task, *, manual=False):
    """模板 4：🌐 节点与集群健康卡（本机防御 + 协同节点健康 + 近 24H 拦截与生效封禁）。"""
    cfg = load_config()
    a24 = collect_analytics_24h()
    now = time.strftime("%H:%M:%S")
    node_name = str(cfg.get("node_name") or "本机节点")
    paused = bool(cfg.get("defense_paused"))
    raw_traps = cfg.get("trap_ports") if isinstance(cfg.get("trap_ports"), list) else (cfg.get("traps") or [])
    active_traps = sum(1 for t in raw_traps if not isinstance(t, dict) or t.get("enabled", True))
    cs = cfg.get("cluster_sync") if isinstance(cfg.get("cluster_sync"), dict) else {}
    sync_on = bool(cs.get("enabled"))
    nodes = [n for n in (cs.get("cluster_nodes") or []) if isinstance(n, dict)]
    offline_nodes = [n for n in nodes if _is_cluster_node_offline(n)]
    online_cnt = len(nodes) - len(offline_nodes)

    try:
        from sentry_daemon import get_raw_kernel_listen_ports_with_details
        listen_cnt = len(get_raw_kernel_listen_ports_with_details() or {})
    except Exception:
        listen_cnt = 0

    if paused:
        c_state, c_label, c_tone, level = "warning", "本机防御已暂停", "warning", "timeSensitive"
    elif offline_nodes:
        c_state, c_label, c_tone, level = "warning", "%d 个节点异常" % len(offline_nodes), "warning", "timeSensitive"
    else:
        c_state = "live"
        c_label = ("全部 %d 节点在线" % len(nodes)) if nodes else "单机防护正常"
        c_tone = "success"
        level = "active"

    rows = [
        ("本机节点", "%s (%s)" % (node_name, "防御已暂停" if paused else "防护运行中")),
        ("启用诱捕 / 监听", "%d / %s" % (active_traps, ("%d" % listen_cnt) if listen_cnt else "-")),
        ("集群同步", "已启用" if sync_on else "未启用"),
    ]
    for n in nodes[:6]:
        ep = "%s:%s" % (n.get("ip") or "-", n.get("port") or "-")
        remark = str(n.get("remark") or "").strip()
        n_label = "%s (%s)" % (remark, ep) if remark else ep
        n_status = str(n.get("status") or "待检测")
        prefix = "🔴 " if _is_cluster_node_offline(n) else "🟢 "
        rows.append((n_label[:36], prefix + n_status[:24]))

    detail_html = _html_detail_card(rows, tone=c_tone, badge=c_label)
    card_key = _task_card_key(task, "live_cluster")
    node_metric_val = ("%d / %d" % (online_cnt, len(nodes))) if nodes else "单机"
    payload = build_payload(
        "cluster", "🌐 节点与集群健康（24H）", "",
        subtitle="%s · %s · %s" % (node_name, c_label, now),
        summary="防御%s · 协同 %s · 24H 拦截 %d · 生效封禁 %d" % (
            "已暂停" if paused else "运行中", node_metric_val, a24["total_intercepted"], a24["active_bans"]),
        level=level, tone=c_tone, pc=pc,
        metrics={
            "defense": {"label": "防御状态", "value": "已暂停" if paused else "运行中",
                        "tone": "warning" if paused else "success"},
            "nodes": {"label": "协同在线", "value": node_metric_val,
                      "tone": "danger" if offline_nodes else ("success" if nodes else "neutral")},
            "events_24h": {"label": "24H 拦截", "value": str(a24["total_intercepted"]), "tone": "accent"},
            "bans": {"label": "生效封禁", "value": str(a24["active_bans"]), "tone": "danger"},
        },
        html_blocks=detail_html,
        footer="PortGuard · 节点健康实时卡",
        card_key=card_key,
    )
    payload["notify"] = _should_notify_state_transition(card_key, c_state, task, manual=manual)
    payload["kind"] = "live_card"
    payload["card_mode"] = "monitor"
    payload["card_state"] = c_state
    payload["state_label"] = c_label
    payload["stale_after"] = _resolve_stale_after(task, pc)
    return payload, card_key


def _build_live_card_payload(pc, task=None, strategy=None, *, manual=False):
    """按模板策略生成对应 Poster 实时卡载荷（精简为总览卡 + 攻击潮追踪卡，兼容旧别名）。"""
    eff = strategy
    if not eff and isinstance(task, dict):
        evs = task.get("events") or []
        for candidate in evs:
            if candidate in _ALL_LIVE_CARD_EVENTS:
                eff = candidate
                break
    eff = eff or "live_card"
    if eff == "live_wave":
        return _build_live_wave_payload(pc, task, snap=None)
    if eff in ("live_traffic", "live_cluster"):
        eff = "live_overview"
    return _build_live_overview_payload(pc, task, strategy=eff, manual=manual)


def _push_live_card_sync(pc, task=None, strategy=None):
    """立即刷新：同步推送实时卡并返回结果。"""
    ok, err = validate_endpoint(pc.get("base_url"), pc.get("allow_private_endpoint"))
    if not ok:
        return False, err
    if not str(pc.get("push_key") or "").strip():
        return False, "未配置 Poster Push Key"
    payload, card_key = _build_live_card_payload(pc, task, strategy=strategy, manual=True)
    try:
        result = _build_client(pc).upsert_live_card(card_key, payload)
        return True, str(result.get("msg") or result.get("message") or "实时卡已刷新")
    except Exception as exc:
        return False, "实时卡刷新失败: %s" % str(exc)[:200]


def update_live_card(cfg=None, task=None, strategy=None):
    """创建/静默刷新指定实时卡，异常状态跃迁时按配置触发提醒。"""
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
    payload, card_key = _build_live_card_payload(pc, task, strategy=strategy, manual=False)
    if not _SEMA.acquire(blocking=False):
        return False
    def _runner():
        try:
            _build_client(pc).upsert_live_card(card_key, payload)
        except Exception:
            pass
        finally:
            _SEMA.release()
    try:
        threading.Thread(target=_runner, daemon=True, name="PosterCard").start()
    except Exception:
        _SEMA.release()
        return False
    return True


def _build_report_payload(pc, task=None):
    """用当前自然日统计生成结构化日报载荷，各区块零重复。"""
    stats = collect_stats(include_details=True)
    today_str = time.strftime("%Y-%m-%d")
    now = time.strftime("%H:%M:%S")
    details = stats["ban_details"]
    delta_ev = _format_delta(stats["today_events"], stats["yesterday_events"])
    top_port_val = str(stats["top_port"])
    if stats.get("top_port_name"):
        top_port_val = "%s %s" % (top_port_val, stats["top_port_name"])
    progress, dist_html = _stats_progress_and_html(stats, max_countries=4, title="今日威胁来源与等级分布")
    timeline = [{
        "time": d["attack_time"],
        "title": "%s → %s" % (d["ip"], "/".join(x for x in (d["port"], d["port_name"]) if x)),
        "text": "%s · %s" % (d["level"] or "高危", d["reason"] or d["category"] or "端口探测"),
        "tone": _level_tone(d["level"]),
    } for d in details[:8]]
    unique_ips = []
    for d in details:
        if d["ip"] and d["ip"] != "-" and d["ip"] not in unique_ips:
            unique_ips.append(d["ip"])
    copy_summary = (
        "PortGuard 安全日报 (%s 00:00~%s)\n"
        "今日拦截: %d | 攻击 IP: %d | 生效封禁: %d | 高频地域: %s | 高频端口: %s"
    ) % (today_str, now, stats["today_events"], stats["today_ips"], stats["active_bans"],
         stats["top_country"], top_port_val)
    return build_payload(
        "report", "📊 PortGuard 安全日报", "",
        subtitle="%s · 本地自然日 00:00 至 %s" % (today_str, now),
        summary="今日 %d 条拦截 / %d 个攻击 IP / %d 个生效封禁" % (
            stats["today_events"], stats["today_ips"], stats["active_bans"]),
        level="active", tone="accent", pc=pc,
        metrics={
            "events": {"label": "今日拦截", "value": str(stats["today_events"]), "delta": delta_ev, "tone": "accent"},
            "ips": {"label": "攻击 IP", "value": str(stats["today_ips"]), "tone": "warning"},
            "bans": {"label": "生效封禁", "value": str(stats["active_bans"]), "tone": "danger"},
            "port": {"label": "高频端口", "value": top_port_val[:120], "tone": "neutral"},
        },
        progress=progress,
        html_blocks=dist_html,
        timeline=timeline or None,
        footer="PortGuard · 每日安全日报",
        actions=_actions(
            _copy_action("复制日报摘要", copy_summary, tone="accent"),
            _copy_action("复制攻击 IP", "\n".join(unique_ips), tone="neutral"),
        ),
    )


def send_daily_report(cfg=None, task=None, sync=False):
    pc = get_poster_config(cfg)
    if task is not None:
        pc = _task_pc(pc, task)
    if not pc.get("enabled"):
        return False
    payload = _build_report_payload(pc, task)
    if sync:
        ok, _ = _send_sync(payload, pc)
        return ok
    return _dispatch_async(payload, pc)


def _run_live_card_tick(now_mono=None):
    """单次实时卡调度步进：常驻卡按各自 interval 独立刷新，攻击潮追踪卡在平息后自动归档。"""
    now_mono = time.monotonic() if now_mono is None else float(now_mono)
    pc = get_poster_config()
    if not pc.get("enabled"):
        return 15
    raw_tasks = pc.get("tasks")
    next_wait = 30.0
    if isinstance(raw_tasks, list):
        entries = _iter_live_card_entries(raw_tasks)
        active_keys = set()
        for task, strategy, ckey in entries:
            if strategy == "live_wave":
                _settle_wave_card_if_quiet(pc, task)
                next_wait = min(next_wait, 15.0)
                continue
            active_keys.add(ckey)
            interval = max(30, _clamp_int(task.get("interval"), 60, 30, 86400))
            last_run = _LIVE_CARD_LAST_RUN.get(ckey)
            if last_run is None or (now_mono - last_run) >= interval:
                if update_live_card({"poster_push": pc}, task, strategy=strategy):
                    _LIVE_CARD_LAST_RUN[ckey] = now_mono
                next_wait = min(next_wait, float(interval))
            else:
                next_wait = min(next_wait, max(5.0, interval - (now_mono - last_run)))
        for stale in [k for k in list(_LIVE_CARD_LAST_RUN) if k not in active_keys]:
            _LIVE_CARD_LAST_RUN.pop(stale, None)
    elif pc.get("live_card_enabled"):
        interval = max(30, int(pc.get("live_card_interval_seconds") or 60))
        last_run = _LIVE_CARD_LAST_RUN.get("__legacy__")
        if last_run is None or (now_mono - last_run) >= interval:
            if update_live_card({"poster_push": pc}):
                _LIVE_CARD_LAST_RUN["__legacy__"] = now_mono
            next_wait = min(next_wait, float(interval))
        else:
            next_wait = min(next_wait, max(5.0, interval - (now_mono - last_run)))
    return max(5, min(30, int(next_wait)))


def _live_card_loop():
    while True:
        sleep_sec = 15
        try:
            sleep_sec = _run_live_card_tick()
        except Exception:
            pass
        time.sleep(sleep_sec)


def _run_daily_report_tick(today=None):
    """单次日报调度步进：确认真实送达后才落盘标记今日已发。"""
    pc = get_poster_config()
    if not pc.get("enabled"):
        return 0
    sent_count = 0
    today = today or time.strftime("%Y-%m-%d")
    raw_tasks = pc.get("tasks")
    if isinstance(raw_tasks, list):
        tasks = [t for t in raw_tasks
                 if isinstance(t, dict) and t.get("enabled")
                 and t.get("type") == "scheduled"
                 and "report" in (t.get("events") or [])]
        check_pc = dict(pc)
        check_pc["notify_report"] = True
        for task in tasks:
            state_key = "daily_report_date:" + str(task.get("id") or "task")
            if should_send_daily_report(check_pc, today=today, hour=task.get("hour", 9),
                                        sent_date=get_report_sent_date(state_key)):
                if send_daily_report({"poster_push": pc}, task, sync=True):
                    mark_report_sent(today, state_key)
                    sent_count += 1
    elif should_send_daily_report(pc, today=today):
        if send_daily_report({"poster_push": pc}, sync=True):
            mark_report_sent(today)
            sent_count += 1
    return sent_count


def _daily_report_loop():
    while True:
        try:
            _run_daily_report_tick()
        except Exception:
            pass
        time.sleep(300)


def _has_enabled_event_subscription(pc, event):
    if not pc.get("enabled"):
        return False
    raw_tasks = pc.get("tasks")
    if isinstance(raw_tasks, list):
        return any(
            isinstance(t, dict) and t.get("enabled")
            and t.get("type") == "realtime" and event in (t.get("events") or [])
            for t in raw_tasks
        )
    switch = _EVENT_SWITCH.get(event)
    return bool(pc.get(switch)) if switch else False


def _c2_watch_loop():
    """后台定期执行 C2 反向连线巡检，避免仅打开控制台页面时才触发告警。"""
    while True:
        try:
            pc = get_poster_config()
            if _has_enabled_event_subscription(pc, "c2"):
                from sentry_daemon import check_c2_compromise_connections
                alerts = check_c2_compromise_connections(force=True) or []
                if alerts:
                    notify_c2(alerts, cfg={"poster_push": pc})
        except Exception:
            pass
        time.sleep(60)


def start_workers():
    """幂等启动后台任务；由 web_server.run_server() 调用。"""
    global _WORKERS_STARTED
    with _WORKERS_LOCK:
        if _WORKERS_STARTED:
            return
        _WORKERS_STARTED = True
    threading.Thread(target=_live_card_loop, daemon=True, name="PosterLiveCard").start()
    threading.Thread(target=_daily_report_loop, daemon=True, name="PosterDailyReport").start()
    threading.Thread(target=_c2_watch_loop, daemon=True, name="PosterC2Watch").start()
