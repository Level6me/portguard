#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PortGuard Core Daemon v2.0 - 智能端口诱捕与主动威胁防御引擎
"""
import glob
import io
import ipaddress
import json
import os
import re
import select
import socket
import sqlite3
import struct
import subprocess
import sys
import threading
import time
import urllib.request
import queue
import hmac
import shutil
import hashlib
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from contextlib import closing

# ==============================================================================
# 核心架构解耦导入与向前兼容再导出 (Core Modular Architecture Re-exports)
# ==============================================================================
from core.db import (
    BASE_DIR, DB_PATH, CONFIG_PATH, CONFIG_SNAPSHOTS_DIR,
    DEFAULT_CONFIG, DEFAULT_HTTP_TRAPS, PORT_DESCRIPTIONS,
    get_db, init_db, heal_cluster_geo_history,
    load_config, save_config, get_config_snapshots, rollback_config_snapshot,
    _CONFIG_CACHE, _CONFIG_CACHE_MTIME, _CONFIG_LOCK,
    get_hidden_ips_set, get_hidden_ips, add_hidden_ip, remove_hidden_ip, clear_hidden_ips,
    get_http_traps, rollup_analytics_before_cleanup,
)

from core.firewall import (
    PUBLIC_INFRASTRUCTURE_IPS, CLOUDFLARE_NETWORKS, is_infrastructure_or_cdn_ip,
    SURVEY_ENGINE_KEYWORDS, IDC_HOSTING_KEYWORDS, _SURVEY_CIDR_NETWORKS,
    is_survey_scanner_ip, is_idc_hosting_ip,
    _THREAT_TAGS_CACHE, _THREAT_TAGS_LOCK, get_ip_threat_tags,
    validate_ip,
    _IPSET_AVAILABLE, is_ipset_available, _ensure_ipset_timeout_set,
    init_firewall_ipset, flush_firewall_blocks,
    _BLACKLIST_IPS_CACHE, _BLACKLIST_IPS_CACHE_TIME, _BLACKLIST_IPS_LOCK, get_blacklisted_ips_set,
    ban_ip_firewall,
    batch_ban_ip_firewall,
    compile_whitelist_rules,
    get_compiled_whitelist,
    ThreatScoreEngine, _THREAT_ENGINE,
    run_firewall_cmd, get_local_ips,
    get_system_ssh_ports, get_active_ssh_client_ips, get_default_gateway,
    ip_in_whitelist,
    unban_ip_core,
    auto_heal_whitelist_ips,
)

from core.mesh import (
    NoRedirectHandler, _SAFE_CLUSTER_OPENER, safe_cluster_urlopen,
    _CLUSTER_NONCE_CACHE, _CLUSTER_NONCE_LOCK, MAX_CLUSTER_NONCES,
    calc_body_hash,
    generate_cluster_token, generate_cluster_response_token,
    verify_cluster_response_token, verify_cluster_token,
    parse_cluster_host_port, format_http_target_url, format_host_header,
    verify_cluster_response_strictly, validate_cluster_target, resolve_and_validate_target,
    normalize_cluster_node, clean_cluster_node_name,
    _send_cluster_msg,
    broadcast_cluster_ban, broadcast_cluster_unban, broadcast_cluster_whitelist,
    sync_cluster_mesh_state, start_cluster_autosync_worker,
)

from core.notify import (
    send_feishu_webhook, notify_new_listening_port, notify_ban_alert,
    start_feishu_ws, stop_feishu_ws, reload_feishu_ws, is_feishu_ws_connected,
    send_test_feishu_message
)

# 核心防御高优先级线程池 (专供实时阻断与高速事件处理，绝不被慢速网络或蜜罐粘滞阻塞)
_EXECUTOR = ThreadPoolExecutor(max_workers=16, thread_name_prefix="SentryWorker")
# 交互式蜜罐客户端与 Tarpit 专用隔离线程池 (与核心防御彻底物理隔离，防扫描连接池饥饿)
_TRAP_CLIENT_EXECUTOR = ThreadPoolExecutor(max_workers=24, thread_name_prefix="TrapClient")
_TRAP_ACTIVE_SEM = threading.BoundedSemaphore(24)
# 外部网络 I/O 隔离线程池 (GeoIP 溯源查询、慢速外网请求，与核心防御彻底隔离)
_GEO_EXECUTOR = ThreadPoolExecutor(max_workers=4, thread_name_prefix="GeoWorker")
# 爬虫 PTR/DNS 校验超时隔离线程池
_DNS_VERIFY_EXECUTOR = ThreadPoolExecutor(max_workers=4, thread_name_prefix="CrawlerDNS")

from collectors.packet import ParsedPacket, parse_packet, parse_port_range

def normalize_trap_item(item):
    if isinstance(item, int):
        matched = next((x for x in DEFAULT_CONFIG["trap_ports"] if x["port"] == item), None)
        if matched:
            return normalize_trap_item(matched)
        return {
            "family": "ipv4",
            "address": "",
            "port": item,
            "port_start": item,
            "port_end": item,
            "protocol": "tcp",
            "strategy": "accept",
            "description": PORT_DESCRIPTIONS.get(item, f"TCP/{item}"),
            "name": PORT_DESCRIPTIONS.get(item, f"TCP/{item}"),
            "enabled": True,
            "level": "高危",
            "category": "custom"
        }
    
    if not isinstance(item, dict):
        return None
    
    # 提取端口 (支持 port / prot / dst_port)
    raw_port = item.get("port", item.get("prot", item.get("dst_port")))
    if raw_port is None or str(raw_port).strip() == "":
        return None
    
    p_info = parse_port_range(raw_port)
    if not p_info:
        return None
    start_p, end_p, display_port = p_info
        
    # 提取协议 (protocol / proto)
    protocol = str(item.get("protocol", item.get("proto", "tcp"))).strip().lower()
    if protocol not in ("tcp", "udp"):
        protocol = "tcp"
        
    # 提取策略与开关 (strategy / enabled / status)
    raw_strat = item.get("strategy", item.get("enabled", item.get("status", "accept")))
    if isinstance(raw_strat, bool):
        enabled = raw_strat
    elif isinstance(raw_strat, str):
        s_lower = raw_strat.strip().lower()
        if s_lower in ("accept", "enabled", "enable", "open", "true", "启用", "允许", "1"):
            enabled = True
        elif s_lower in ("reject", "drop", "disabled", "disable", "close", "false", "停用", "禁止", "0"):
            enabled = False
        else:
            enabled = True
    else:
        enabled = bool(raw_strat)
        
    strategy = "accept" if enabled else "reject"
    
    # 提取描述 (description / desc / name / remark)
    desc = item.get("description", item.get("desc", item.get("name", item.get("remark", ""))))
    if not desc:
        if start_p == end_p:
            desc = PORT_DESCRIPTIONS.get(start_p, f"{protocol.upper()}/{start_p}")
        else:
            desc = f"{protocol.upper()} 端口段 ({start_p}-{end_p})"
    desc = str(desc).strip()
    
    # 类别判定
    cat = item.get("category", "")
    if not cat:
        if start_p == end_p:
            if start_p in (80, 443, 8080, 8888, 8000, 8848, 8088):
                cat = "web"
            elif start_p in (3389, 5900, 5901, 22):
                cat = "rdp"
            elif start_p in (1433, 3306, 6379, 27017, 5432, 9200):
                cat = "db"
            elif start_p in (445, 135, 139):
                cat = "smb"
            elif start_p in (21, 20):
                cat = "ftp"
            elif start_p in (23,):
                cat = "telnet"
            else:
                cat = "custom"
        else:
            cat = "custom"
            
    # 威胁等级判定
    level = item.get("level", "")
    if not level:
        if start_p == end_p and start_p in (445, 3389, 6379, 1433):
            level = "极高危"
        elif start_p == end_p and start_p in (139, 8888, 8080):
            level = "中危"
        else:
            level = "高危"
            
    family = item.get("family", "ipv4")
    address = item.get("address", "")
    is_business = bool(item.get("is_business", False) or item.get("trap_business", False))
    
    return {
        "family": family,
        "address": address,
        "port": display_port,
        "port_start": start_p,
        "port_end": end_p,
        "protocol": protocol,
        "strategy": strategy,
        "description": desc,
        "name": desc,
        "enabled": enabled,
        "level": level,
        "category": cat,
        "is_business": is_business,
        "trap_business": is_business
    }

# [REFACTORED] get_db, init_db, hidden_ips, http_traps moved to core/db.py

_IP_404_RATE_CACHE = {}
_IP_404_LOCK = threading.Lock()

_CRAWLER_VERIFY_CACHE = {}
_CRAWLER_CACHE_LOCK = threading.Lock()

def _is_private_or_internal_ip(ip_str):
    """基于 RFC 标准精确判定回环、私网 (10/8, 172.16/12, 192.168/16, fc00::/7)、链路本地及组播地址"""
    if not ip_str:
        return True
    try:
        obj = ipaddress.ip_address(str(ip_str).strip())
        return bool(obj.is_loopback or obj.is_private or obj.is_link_local or obj.is_unspecified or obj.is_multicast)
    except Exception:
        return False

def verify_search_engine_crawler(ip, user_agent):
    """
    RFC 标准搜索引擎爬虫反向 DNS (PTR) 双向校验（兼容 IPv4/IPv6 并带 2.5s 超时保护）：
    防止黑客伪造 Googlebot / Baiduspider / Bingbot 等 UA 逃逸诱捕。
    """
    ua = (user_agent or "").lower()
    crawler_name = None
    expected_suffixes = []

    if "googlebot" in ua:
        crawler_name = "Googlebot"
        expected_suffixes = [".googlebot.com", ".google.com"]
    elif "baiduspider" in ua:
        crawler_name = "Baiduspider"
        expected_suffixes = [".baidu.com", ".baidu.jp"]
    elif "bingbot" in ua or "msnbot" in ua:
        crawler_name = "Bingbot"
        expected_suffixes = [".bing.com", ".search.msn.com"]
    elif "yandexbot" in ua:
        crawler_name = "YandexBot"
        expected_suffixes = [".yandex.ru", ".yandex.net", ".yandex.com"]

    if not crawler_name:
        return True, None

    cache_key = (ip, crawler_name)
    with _CRAWLER_CACHE_LOCK:
        if cache_key in _CRAWLER_VERIFY_CACHE:
            cached_time, is_valid, msg = _CRAWLER_VERIFY_CACHE[cache_key]
            if time.time() - cached_time < 3600:
                return is_valid, msg

    def _do_dns_verify():
        host, _, _ = socket.gethostbyaddr(ip)
        host = host.lower().rstrip(".")
        if not any(host.endswith(sfx) for sfx in expected_suffixes):
            return (False, f"冒充 {crawler_name} 搜索引擎爬虫 (PTR: {host})")
        resolved_ips = set()
        if ":" not in str(ip):
            try:
                resolved_ips.update(socket.gethostbyname_ex(host)[2])
            except Exception:
                pass
        if not resolved_ips:
            try:
                for item in socket.getaddrinfo(host, None):
                    if item and len(item) >= 5 and item[4]:
                        resolved_ips.add(item[4][0])
            except Exception:
                pass
        if ip not in resolved_ips:
            return (False, f"冒充 {crawler_name} 爬虫 (PTR解析IP不一致: {host})")
        return (True, crawler_name)

    try:
        fut = _DNS_VERIFY_EXECUTOR.submit(_do_dns_verify)
        res = fut.result(timeout=2.5)
    except FuturesTimeoutError:
        res = (False, f"伪造 {crawler_name} 爬虫 (PTR反向解析超时)")
    except Exception:
        res = (False, f"伪造 {crawler_name} 爬虫 (无权威PTR反向记录)")

    with _CRAWLER_CACHE_LOCK:
        if len(_CRAWLER_VERIFY_CACHE) > 10000:
            _CRAWLER_VERIFY_CACHE.clear()
        _CRAWLER_VERIFY_CACHE[cache_key] = (time.time(), res[0], res[1])
    return res


# [REFACTORED] cluster mesh & hmac synergy moved to core/mesh.py

def match_status_code(status_code, pattern):
    """
    匹配 HTTP 响应状态码，支持多种灵活格式：
    1. 空或未配置：默认匹配常见探测错误码 404, 403, 400
    2. 单状态码：如 '302', '500', '404'
    3. 多状态码列表（逗号/空格/分号/竖线分隔）：如 '400,403,404', '301|302', '500 502 503 504'
    4. 状态码范围：如 '400-499', '500-599', '300-399'
    5. 正则表达式：如 '^30[1-8]$', '^(401|403)$', '4\\d\\d'
    6. 特殊关键字：'all_4xx'/'4xx', 'all_5xx'/'5xx', 'all_3xx'/'3xx', 'all_2xx'/'2xx', 'any_error' (4xx+5xx)
    """
    try:
        sc = int(status_code)
    except (ValueError, TypeError):
        return False

    if not pattern or not str(pattern).strip():
        return sc in (404, 403, 400)

    pat_str = str(pattern).strip().lower()

    # 快捷关键字
    if pat_str in ("all_4xx", "4xx"):
        return 400 <= sc <= 499
    if pat_str in ("all_5xx", "5xx"):
        return 500 <= sc <= 599
    if pat_str in ("all_3xx", "3xx"):
        return 300 <= sc <= 399
    if pat_str in ("all_2xx", "2xx"):
        return 200 <= sc <= 299
    if pat_str in ("any_error", "error", "errors"):
        return 400 <= sc <= 599

    # 若包含显式正则语法特征，优先按完整正则表达式匹配，防止被 | 或空格错误拆分
    if any(ch in pat_str for ch in ("^", "$", "\\", "[", "]", "(", ")", "+", "*", "?", "{")):
        try:
            return bool(re.search(pat_str, str(sc)))
        except Exception:
            return False

    # 范围匹配 400-499
    if "-" in pat_str and not pat_str.startswith("-") and all(x not in pat_str for x in (",", "|", ";", " ")):
        parts = pat_str.split("-", 1)
        try:
            low, high = int(parts[0].strip()), int(parts[1].strip())
            return low <= sc <= high
        except ValueError:
            pass

    # 分隔列表 301,302 / 400|403|404 / 500 502
    delimiters = [",", "|", ";", " "]
    for d in delimiters:
        if d in pat_str:
            tokens = [t.strip() for t in pat_str.split(d) if t.strip()]
            for tok in tokens:
                if "-" in tok:
                    p = tok.split("-", 1)
                    try:
                        if int(p[0]) <= sc <= int(p[1]):
                            return True
                    except ValueError:
                        pass
                elif tok.isdigit():
                    if sc == int(tok):
                        return True
                else:
                    try:
                        if re.search(tok, str(sc)):
                            return True
                    except Exception:
                        pass
            return False

    # 单纯数字如 "302"
    if pat_str.isdigit():
        return sc == int(pat_str)

    # 正则表达式匹配
    try:
        return bool(re.search(pat_str, str(sc)))
    except Exception:
        return False


_CACHED_SERVER_PUBLIC_IP = None
_PUBLIC_IP_LOCK = threading.Lock()

def get_local_public_ip():
    global _CACHED_SERVER_PUBLIC_IP
    if _CACHED_SERVER_PUBLIC_IP:
        return _CACHED_SERVER_PUBLIC_IP
    with _PUBLIC_IP_LOCK:
        if _CACHED_SERVER_PUBLIC_IP:
            return _CACHED_SERVER_PUBLIC_IP
        try:
            cfg = load_config()
            if cfg.get("server_ip") and validate_ip(cfg.get("server_ip")):
                _CACHED_SERVER_PUBLIC_IP = str(cfg["server_ip"]).strip()
                return _CACHED_SERVER_PUBLIC_IP
            if cfg.get("public_ip") and validate_ip(cfg.get("public_ip")):
                _CACHED_SERVER_PUBLIC_IP = str(cfg["public_ip"]).strip()
                return _CACHED_SERVER_PUBLIC_IP
        except Exception:
            pass

        # 尝试从公网快速解析接口获取真实公网弹性 IP（严格按 RFC 私网范围过滤，不误伤 172.64+ 公网云主机）
        urls = [
            "https://icanhazip.com",
            "https://ifconfig.me/ip",
            "https://api.ipify.org",
            "http://checkip.amazonaws.com"
        ]
        for u in urls:
            try:
                req = urllib.request.Request(u, headers={"User-Agent": "curl/7.88.1"})
                with urllib.request.urlopen(req, timeout=1.5) as resp:
                    cand = resp.read().decode("utf-8", errors="ignore").strip()
                    v_cand = validate_ip(cand)
                    if v_cand and "/" not in v_cand and not _is_private_or_internal_ip(v_cand):
                        _CACHED_SERVER_PUBLIC_IP = v_cand
                        return v_cand
            except Exception:
                pass

        # 备用：从本地网络套接字获取
        for test_target in [("8.8.8.8", 80), ("1.1.1.1", 80)]:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    s.settimeout(1.0)
                    s.connect(test_target)
                    ip = s.getsockname()[0]
                finally:
                    s.close()
                if ip and not ip.startswith("127."):
                    _CACHED_SERVER_PUBLIC_IP = ip
                    return ip
            except Exception:
                pass
        return ""


def check_http_request_traps(ip, req_domain, method, path, status_code, ua):
    """根据 http_traps 规则库实时分析 HTTP 请求是否命中恶意扫描或高危敏感蜜罐特征"""
    if not ip or ip in ("127.0.0.1", "::1", "localhost") or ip.startswith("127.") or ip_in_whitelist(ip):
        return False

    # 0. 检验伪造的搜索引擎爬虫 (Fake Googlebot / Baiduspider / Bingbot)
    is_valid_crawler, crawler_err = verify_search_engine_crawler(ip, ua)
    if not is_valid_crawler:
        ban_ip(ip, reason=f"爬虫防御: {crawler_err}", category="fake_crawler", level="极高危")
        return True

    rules = get_http_traps()
    if not rules:
        return False

    now = time.time()
    safe_path = str(path or "")[:1024]
    safe_ua = str(ua or "")[:512]
    for rule in rules:
        if not rule.get("enabled"):
            continue
        mtype = rule.get("match_type", "path_keyword")
        rname = rule.get("name", "Web特征检测")
        rlevel = rule.get("level", "高危")

        # 1. 路径敏感特征匹配
        if mtype == "path_keyword":
            pat = rule.get("pattern", "")
            try:
                if pat and re.search(pat, safe_path, re.IGNORECASE):
                    reason = f"Web诱捕: 探测高危路径 {safe_path[:36]}"
                    ban_ip(ip, reason=reason, category="web", level=rlevel)
                    return True
            except re.error:
                continue

        # 2. UA 扫描器工具指纹匹配
        elif mtype == "ua_keyword":
            pat = rule.get("pattern", "")
            try:
                if pat and safe_ua and re.search(pat, safe_ua, re.IGNORECASE):
                    reason = f"Web防护: 扫描工具特征 {safe_ua[:28]}"
                    ban_ip(ip, reason=reason, category="web", level=rlevel)
                    return True
            except re.error:
                continue

        # 3. HTTP 响应状态码 / 频次限制 (支持任意状态码如 302, 500, 404, 400-499, 500-599 等)
        elif mtype in ("status_rate", "status_code"):
            pat = rule.get("pattern", "")
            if match_status_code(status_code, pat):
                threshold = int(rule.get("threshold") or 1)
                window = int(rule.get("window") or 30)
                rule_key = str(rule.get("rule_id") or rule.get("id") or "status")
                cache_key = f"{ip}:{rule_key}"
                with _IP_404_LOCK:
                    history = _IP_404_RATE_CACHE.setdefault(cache_key, [])
                    history = [item for item in history if now - item[0] <= window]
                    history.append((now, path, status_code))
                    # 容量保护：防止海量唯一 (ip, rule) 键导致缓存无界增长
                    if len(_IP_404_RATE_CACHE) > 20000:
                        for stale_key in list(_IP_404_RATE_CACHE.keys())[:10000]:
                            _IP_404_RATE_CACHE.pop(stale_key, None)
                    _IP_404_RATE_CACHE[cache_key] = history
                    if len(history) >= threshold:
                        _IP_404_RATE_CACHE[cache_key] = []
                        target_code_desc = pat if pat else f"{status_code}"
                        if threshold <= 1:
                            reason = f"Web状态码限制: 触发 {status_code} ({path[:24]})"
                        else:
                            reason = f"Web状态码超频: {window}s内触发 {len(history)}次 [{target_code_desc}] ({path[:20]})"
                        ban_ip(ip, reason=reason, category="web", level=rlevel)
                        return True

        # 4. 全网测绘引擎检测 (Censys, Shodan, Onyphe 等)
        elif mtype == "survey_engine":
            pat = rule.get("pattern", "")
            matched_pat = False
            if pat and safe_ua:
                try:
                    matched_pat = bool(re.search(pat, safe_ua, re.IGNORECASE))
                except re.error:
                    matched_pat = False
            if is_survey_scanner_ip(ip) or matched_pat:
                reason = f"测绘拦截: 网络空间测绘引擎探测 ({safe_ua[:20] if safe_ua else 'Censys/Onyphe/Shodan'})"
                ban_ip(ip, reason=reason, category="survey", level=rlevel)
                return True

        # 5. 禁止纯 IP 直连 Web 探测
        elif mtype == "direct_ip":
            is_direct_ip = False
            if req_domain:
                r_clean = req_domain.strip()
                if "纯IP" in r_clean or "全局反代" in r_clean or re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(:\d+)?$", r_clean):
                    is_direct_ip = True
                elif r_clean.startswith("纯IP直连") or "默认站点" in r_clean:
                    is_direct_ip = True

            if is_direct_ip:
                target_str = req_domain if req_domain else ip
                reason = f"Web防护: 禁止纯IP直连探测 ({target_str})"
                ban_ip(ip, reason=reason, category="web", level=rlevel)
                return True
    return False

_WEB_PORT_LOG_CACHE = {}
_WEB_PORT_LOG_LOCK = threading.Lock()

def log_access_entry(ip, method, path, status_code=200, user_agent=""):
    try:
        if ip in ("127.0.0.1", "::1", "localhost") or ip.startswith("127."):
            return
        # 严格过滤控制台内部轮询与静态资源，避免管理轮询高频写入产生锁竞争与无用日志膨胀
        if path and (path.startswith("/api/") or path in ("/favicon.ico", "/robots.txt")):
            return
        now_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
        now_ts = int(time.time())
        geo = _GEO_CACHE.get(ip) or resolve_ip_geo_local(ip) or {}
        country = geo.get("country") or "公网节点"
        region = geo.get("region", "")
        city = geo.get("city", "")
        isp = geo.get("isp", "")

        should_log_port = False
        with _WEB_PORT_LOG_LOCK:
            if len(_WEB_PORT_LOG_CACHE) > 50000:
                _WEB_PORT_LOG_CACHE.clear()
            last_t = _WEB_PORT_LOG_CACHE.get(ip, 0)
            if (now_ts - last_t) >= 5:
                _WEB_PORT_LOG_CACHE[ip] = now_ts
                should_log_port = True

        with closing(get_db()) as conn:
            cursor = conn.cursor()
            cursor.execute("""
            INSERT INTO access_logs (ip, domain, method, path, status_code, user_agent, country, region, city, isp, access_time, timestamp)
            VALUES (?, 'Web控制台', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (ip, method, path, status_code, (user_agent or "")[:200], country, region, city, isp, now_str, now_ts))

            if should_log_port:
                cfg = load_config()
                web_port = int(cfg.get("web_port", 9099))
                is_white = ip_in_whitelist(ip, cfg.get("whitelist", []))
                act = "WHITELIST" if is_white else "BUSINESS"
                desc = f"安全白名单访问: Web控制台 (端口 {web_port})" if is_white else f"正常业务连接: PortGuard Web控制台 (端口 {web_port})"
                cursor.execute("""
                INSERT INTO port_access_logs (ip, port, proto, port_name, country, region, city, isp, action, access_time, timestamp)
                VALUES (?, ?, 'TCP', ?, ?, ?, ?, ?, ?, ?, ?)
                """, (ip, web_port, desc, country, region, city, isp, act, now_str, now_ts))

            conn.commit()
    except Exception:
        pass

_PORT_LOG_QUEUE = queue.Queue(maxsize=10000)
_BATCH_WORKER_STARTED = False
_BATCH_WORKER_LOCK = threading.Lock()

def _ensure_batch_log_worker():
    """按需懒启动批量日志落盘工作线程，消除模块导入时的副作用并确保任意入口可靠落盘"""
    global _BATCH_WORKER_STARTED
    if _BATCH_WORKER_STARTED:
        return
    with _BATCH_WORKER_LOCK:
        if _BATCH_WORKER_STARTED:
            return
        _BATCH_WORKER_STARTED = True
        t = threading.Thread(target=_batch_log_worker, daemon=True, name="BatchLogWorker")
        t.start()

def log_port_access_entry(ip, port, port_name="诱捕探针", action="INTERCEPTED", geo=None):
    """将访问日志压入内存队列，由后台 Worker 异步批量事务落盘，彻底解决高并发 SQLite 锁库"""
    try:
        _ensure_batch_log_worker()
        now_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
        now_ts = int(time.time())
        geo = geo or {}
        country = geo.get("country", "分析中..." if ip not in ("127.0.0.1", "::1", "localhost") else "本地测试")
        region = geo.get("region", "")
        city = geo.get("city", "")
        isp = geo.get("isp", "")
        
        try:
            _PORT_LOG_QUEUE.put_nowait({
                "ip": ip, "port": port, "proto": "TCP", "port_name": port_name,
                "country": country, "region": region, "city": city, "isp": isp,
                "action": action, "access_time": now_str, "timestamp": now_ts
            })
        except queue.Full:
            pass

        if not geo and ip not in ("127.0.0.1", "::1", "localhost"):
            _GEO_EXECUTOR.submit(resolve_ip_geo, ip)
    except Exception:
        pass


def _batch_log_worker():
    """后台批量落盘工作线程：合并多条记录单事务提交，提升写入吞吐 50 倍以上"""
    while True:
        try:
            items = []
            try:
                item = _PORT_LOG_QUEUE.get(timeout=1.0)
                items.append(item)
                while len(items) < 200:
                    item = _PORT_LOG_QUEUE.get_nowait()
                    items.append(item)
            except (queue.Empty, Exception):
                pass
            
            if items:
                with closing(get_db()) as conn:
                    cur = conn.cursor()
                    rows = [
                        (it["ip"], it["port"], it["proto"], it["port_name"],
                         it["country"], it["region"], it["city"], it["isp"],
                         it["action"], it["access_time"], it["timestamp"])
                        for it in items
                    ]
                    cur.executemany("""
                    INSERT INTO port_access_logs (ip, port, proto, port_name, country, region, city, isp, action, access_time, timestamp)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """, rows)
                    conn.commit()
        except Exception:
            time.sleep(0.5)


# [REFACTORED] load_config and unban_ip_core moved to core/db.py and core/firewall.py

def cleanup_expired_bans():
    """定期清理过期封禁，并对 SQLite 历史过期审计日志进行自动归档瘦身与空间压缩 (VACUUM)。"""
    try:
        cfg = load_config()
        auto_clean_days = int(cfg.get("auto_clean_days", 30) or 30)
        now_ts = int(time.time())
        with closing(get_db()) as conn:
            c = conn.cursor()

            # 1. 清理过期黑名单
            if auto_clean_days > 0:
                c.execute("SELECT ip FROM blacklist WHERE ban_expire IS NOT NULL AND ban_expire < ?", (now_ts,))
                expired = [r["ip"] for r in c.fetchall()]
                for ip in expired:
                    unban_ip_core(ip, status_event="EXPIRED")
                if expired:
                    print(f"[CLEANUP] 已清理 {len(expired)} 条过期封禁")

            # 2. SQLite 历史数据归档与瘦身：先将超期明细按天聚合归档至多维分析汇总表，再清理明细日志防止数据库膨胀
            if auto_clean_days > 0:
                expire_cutoff = now_ts - (auto_clean_days * 86400)
                try:
                    cutoff_midnight = rollup_analytics_before_cleanup(conn, expire_cutoff)
                except Exception as re_err:
                    print(f"[CLEANUP] 多维分析历史归档异常: {re_err}")
                    cutoff_midnight = expire_cutoff
                c.execute("DELETE FROM port_access_logs WHERE timestamp < ?", (cutoff_midnight,))
                del_access = c.rowcount
                c.execute("DELETE FROM access_logs WHERE timestamp < ?", (cutoff_midnight,))
                del_web = c.rowcount
                # 保留已被拉黑的核心安全事件，仅删除过期的常规探测/非封禁日志
                c.execute("DELETE FROM events WHERE timestamp < ? AND status NOT IN ('BANNED')", (cutoff_midnight,))
                del_events = c.rowcount

                # 容量天花板保护：若单表超过 100,000 条记录，先归档对应完整自然日再清理最旧的数据
                for table_name in ("port_access_logs", "access_logs", "events"):
                    try:
                        c.execute(f"SELECT COUNT(*) FROM {table_name}")
                        t_cnt = c.fetchone()[0]
                        if t_cnt > 100000:
                            overflow = t_cnt - 80000
                            c.execute(f"SELECT MAX(timestamp) FROM (SELECT timestamp FROM {table_name} ORDER BY id ASC LIMIT ?)", (overflow,))
                            max_del_ts_row = c.fetchone()
                            if max_del_ts_row and max_del_ts_row[0]:
                                try:
                                    rollup_analytics_before_cleanup(conn, int(max_del_ts_row[0]) + 86400)
                                except Exception:
                                    pass
                            c.execute(f"DELETE FROM {table_name} WHERE id IN (SELECT id FROM {table_name} ORDER BY id ASC LIMIT ?)", (overflow,))
                    except Exception:
                        pass

                conn.commit()
                if (del_access + del_web + del_events) > 0:
                    print(f"[CLEANUP] 历史日志自动归档完成：已清理 {del_access} 条端口日志、{del_web} 条Web日志、{del_events} 条常规事件")

        # 3. 每天一次低负载时段自动执行 VACUUM 回收磁盘物理碎片 (存放在受控数据目录，避免 /tmp 符号链接竞态)
        vacuum_dir = os.path.dirname(os.path.abspath(DB_PATH)) or BASE_DIR
        last_vacuum_file = os.path.join(vacuum_dir, ".portguard_last_vacuum")
        need_vacuum = True
        try:
            if os.path.exists(last_vacuum_file):
                if (now_ts - os.path.getmtime(last_vacuum_file)) < 86400:
                    need_vacuum = False
        except Exception:
            pass

        if need_vacuum:
            try:
                with closing(get_db()) as v_conn:
                    v_conn.execute("VACUUM")
                with open(last_vacuum_file, "w") as f:
                    f.write(str(now_ts))
                print("[CLEANUP] 成功执行 SQLite 磁盘空间碎片整理 (VACUUM)")
            except Exception as e:
                print(f"[CLEANUP] VACUUM 异常: {e}")

    except Exception as e:
        print(f"[CLEANUP] 清理失败: {e}")


def cleanup_loop():
    while True:
        time.sleep(3600)
        cleanup_expired_bans()

# [REFACTORED] save_config and snapshots moved to core/db.py

_C2_CACHE = None
_C2_CACHE_TIME = 0.0
_C2_CACHE_LOCK = threading.Lock()

def _find_process_by_socket_inode(target_inode):
    """按需反查目标 socket 对应的进程 PID 与名称，彻底避免无差别全盘深度扫描 /proc"""
    target = f"socket:[{target_inode}]"
    try:
        for p in glob.glob("/proc/[0-9]*"):
            pid = os.path.basename(p)
            fd_dir = os.path.join(p, "fd")
            if not os.path.isdir(fd_dir):
                continue
            try:
                for fd in os.listdir(fd_dir):
                    try:
                        if os.readlink(os.path.join(fd_dir, fd)) == target:
                            comm = ""
                            try:
                                with open(os.path.join(p, "comm"), "r") as cf:
                                    comm = cf.read().strip()
                            except Exception:
                                pass
                            return {"pid": pid, "process": comm or "未知进程"}
                    except Exception:
                        pass
            except Exception:
                pass
    except Exception:
        pass
    return {"pid": "--", "process": "未知进程"}

def _parse_proc_tcp_endpoint(endpoint_str, is_v6=False):
    """解析 /proc/net/tcp 与 /proc/net/tcp6 的十六进制地址端口对，自动还原 ::ffff: 双栈映射 IPv4"""
    ip_hex, port_hex = endpoint_str.split(":")
    port_num = int(port_hex, 16)
    if not is_v6:
        ip_str = socket.inet_ntoa(struct.pack("<L", int(ip_hex, 16)))
        return ip_str, port_num
    if len(ip_hex) == 32:
        raw16 = struct.pack(
            "<IIII",
            int(ip_hex[0:8], 16),
            int(ip_hex[8:16], 16),
            int(ip_hex[16:24], 16),
            int(ip_hex[24:32], 16),
        )
        v6_obj = ipaddress.IPv6Address(raw16)
        if v6_obj.ipv4_mapped:
            return str(v6_obj.ipv4_mapped), port_num
        return str(v6_obj), port_num
    return "", port_num

def check_c2_compromise_connections(force=False):
    """反向连线检测 (Compromise Assessment)：审计本机活跃 IPv4/IPv6/双栈 TCP 连接，检测是否存在主机失陷、反弹 C2 或黑名单异常连线"""
    global _C2_CACHE, _C2_CACHE_TIME
    now_mono = time.monotonic()
    if not force:
        with _C2_CACHE_LOCK:
            if _C2_CACHE is not None and (now_mono - _C2_CACHE_TIME) < 30.0:
                return list(_C2_CACHE)

    alerts = []
    try:
        with closing(get_db()) as conn:
            c = conn.cursor()
            c.execute("SELECT ip, reason FROM blacklist")
            black_dict = {row["ip"]: row["reason"] for row in c.fetchall() if row["ip"]}

        if not black_dict:
            with _C2_CACHE_LOCK:
                _C2_CACHE = []
                _C2_CACHE_TIME = now_mono
            return alerts

        black_nets = []
        for b_key, b_reason in black_dict.items():
            if "/" in b_key:
                try:
                    black_nets.append((ipaddress.ip_network(b_key, strict=False), b_reason))
                except Exception:
                    pass

        active_system_ports = None

        # 扫描 /proc/net/tcp 与 /proc/net/tcp6 中的 ESTABLISHED 连接 (状态 01，完整覆盖双栈映射 IPv4 与原生 IPv6)
        for proc_file, is_v6 in [("/proc/net/tcp", False), ("/proc/net/tcp6", True)]:
            if not os.path.exists(proc_file):
                continue
            try:
                with open(proc_file, "r") as f:
                    lines = f.readlines()[1:]
            except Exception:
                continue

            for line in lines:
                parts = line.strip().split()
                if len(parts) < 10 or parts[3] != "01":
                    continue
                loc_address = parts[1]
                rem_address = parts[2]
                inode = parts[9]
                try:
                    local_ip, local_port = _parse_proc_tcp_endpoint(loc_address, is_v6=is_v6)
                    remote_ip, remote_port = _parse_proc_tcp_endpoint(rem_address, is_v6=is_v6)
                    if not remote_ip:
                        continue

                    matched_reason = black_dict.get(remote_ip)
                    if matched_reason is None and black_nets:
                        try:
                            rem_obj = ipaddress.ip_address(remote_ip)
                            for b_net, b_rsn in black_nets:
                                if rem_obj.version == b_net.version and rem_obj in b_net:
                                    matched_reason = b_rsn
                                    break
                        except Exception:
                            pass

                    if matched_reason is not None:
                        if active_system_ports is None:
                            active_system_ports = get_active_system_ports()
                        proc_info = _find_process_by_socket_inode(inode)
                        is_inbound = local_port in active_system_ports
                        direction = "INBOUND" if is_inbound else "OUTBOUND"
                        direction_desc = f"入站连接 (对端访问本机监听端口 {local_port})" if is_inbound else f"出站反连 (本机主动连向外部端口 {remote_port})"
                        
                        geo = _GEO_CACHE.get(remote_ip) or resolve_ip_geo_local(remote_ip) or {}
                        country = geo.get("country") or "公网节点"
                        city = geo.get("city") or ""
                        isp = geo.get("isp") or ""
                        geo_desc = f"{country} {city} ({isp})".strip() if (country or isp) else "公网未知"

                        alerts.append({
                            "remote_ip": remote_ip,
                            "remote_port": remote_port,
                            "local_ip": local_ip,
                            "local_port": local_port,
                            "direction": direction,
                            "direction_desc": direction_desc,
                            "pid": proc_info.get("pid", "--"),
                            "process": proc_info.get("process", "未知进程"),
                            "reason": matched_reason,
                            "country": country,
                            "city": city,
                            "isp": isp,
                            "geo_desc": geo_desc,
                            "time": time.strftime("%Y-%m-%d %H:%M:%S")
                        })
                        print(f"[SECURITY ALERT] 发现黑名单活跃连接！{direction}: {local_ip}:{local_port} <-> {remote_ip}:{remote_port} (PID: {proc_info.get('pid')}, 进程: {proc_info.get('process')})")
                except Exception:
                    pass
    except Exception:
        pass

    with _C2_CACHE_LOCK:
        _C2_CACHE = alerts
        _C2_CACHE_TIME = now_mono
    return alerts

# [REFACTORED] ssh protection, gateway, ip_in_whitelist moved to core/firewall.py

from geo import (
    GEO_COUNTRY_CN, translate_country_cn,
    XdbSearcher, MMDBReader, resolve_ip_geo, resolve_ip_geo_local,
    _GEO_CACHE
)

_BAN_IP_STRIPED_LOCKS = [threading.Lock() for _ in range(64)]
_RECENT_BAN_DEDUP = {}
_RECENT_BAN_DEDUP_LOCK = threading.Lock()

def ban_ip(ip, port=None, port_info=None, reason=None, category=None, level=None):
    cfg = load_config()
    now_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
    now_ts = int(time.time())

    # 严格校验 IP/CIDR：非法输入只记录日志，绝不拼入任何命令
    valid_ip = validate_ip(ip)
    if not valid_ip:
        print(f"[SKIP] 非法 IP 输入被拒绝: {ip!r}")
        return
    ip = valid_ip

    # 核心防自锁盾：禁止封禁宿主机默认路由网关
    gw = get_default_gateway()
    if gw and ip == gw:
        print(f"[GATEWAY] 核心防自锁触发：禁止封禁宿主机默认网关 IP: {ip}")
        return
    
    # 0. 暂停防御模式检查 (如果管理员暂停了拦截服务，绝不下发任何黑洞/防火墙封禁，仅记录日志)
    if cfg.get("defense_paused", False) or cfg.get("paused", False):
        print(f"[PAUSED] 防御拦截已处于暂停状态，忽略封禁: {ip}")
        if port:
            log_port_access_entry(ip, port, (port_info or {}).get("name", f"TCP/{port}"), action="PAUSED")
        return

    # 1. 白名单拦截保护
    if ip_in_whitelist(ip):
        print(f"[WHITELIST] 忽略安全白名单 IP: {ip}")
        if port:
            log_port_access_entry(ip, port, (port_info or {}).get("name", f"TCP/{port}"), action="WHITELIST")
        return

    port_info = port_info or {}
    port_val = port if port is not None else (port_info.get("port") or 443)
    port_name = reason or port_info.get("name") or f"TCP/{port_val}"
    event_category = category or port_info.get("category") or ("web" if port_val in (80, 443, 8080, 8888) else "other")
    event_level = level or port_info.get("level", "高危")
    ban_reason = reason or f"探测蜜罐端口 {port_val} ({port_name})"

    # 按目标 IP 分段互斥锁串行化阈值检查与封禁落库，根治并发 TOCTOU 漏计与重复封禁告警风暴
    stripe_lock = _BAN_IP_STRIPED_LOCKS[hash(ip) & 63]
    with stripe_lock:
        now_mono = time.monotonic()
        if category != "manual":
            with _RECENT_BAN_DEDUP_LOCK:
                last_b_mono = _RECENT_BAN_DEDUP.get(ip, 0.0)
                if (now_mono - last_b_mono) < 3.0 and ip in get_blacklisted_ips_set():
                    return

        # 2. 蜜罐阈值判定（若非直接指定原因或业务诱捕，按阈值防抖）
        defense_mode = str(cfg.get("defense_mode", "standard")).strip().lower()
        is_biz = bool(port_info.get("is_business", False) or "业务诱捕" in str(port_name))

        if reason or defense_mode in ("strict", "aggressive", "秒级响应", "严苛") or is_biz or event_category in ("scan", "business") or cfg.get("trap_all_ports", False) or cfg.get("trap_all_unopened_ports", False):
            threshold = 1
        else:
            threshold = int(cfg.get("trap_threshold", 3) or 3)

        window = int(cfg.get("trap_window_seconds", 30) or 30)
        try:
            with closing(get_db()) as conn_tmp:
                cur_tmp = conn_tmp.cursor()
                cur_tmp.execute(
                    "SELECT COUNT(*) AS cnt FROM events WHERE ip=? AND timestamp >= ? AND status != 'WHITELIST'",
                    (ip, now_ts - window)
                )
                hit_count = int(cur_tmp.fetchone()["cnt"] or 0) + 1
        except Exception:
            hit_count = threshold

        if hit_count < threshold:
            print(f"[WATCH] IP {ip} 窗口内第 {hit_count} 次探测 (阈值 {threshold})，暂不封禁")
            try:
                with closing(get_db()) as conn_w:
                    cw = conn_w.cursor()
                    cw.execute(
                        "INSERT INTO events (ip, port, proto, port_name, category, level, country, region, city, isp, attack_time, timestamp, status, hit_count) "
                        "VALUES (?, ?, 'TCP', ?, ?, ?, '分析中...', '', '', '', ?, ?, 'WATCH', ?)",
                        (ip, port_val, port_name, event_category, event_level, now_str, now_ts, hit_count)
                    )
                    w_event_id = cw.lastrowid
                    cw.execute(
                        "INSERT INTO port_access_logs (ip, port, proto, port_name, country, region, city, isp, action, access_time, timestamp) "
                        "VALUES (?, ?, 'TCP', ?, '分析中...', '', '', '', 'WATCH', ?, ?)",
                        (ip, port_val, port_name, now_str, now_ts)
                    )
                    w_port_id = cw.lastrowid
                    conn_w.commit()

                def _async_geo_watch(e_id, p_id, target_ip):
                    try:
                        geo = resolve_ip_geo(target_ip)
                        with closing(get_db()) as c_geo:
                            cur = c_geo.cursor()
                            if e_id:
                                cur.execute("UPDATE events SET country=?, region=?, city=?, isp=? WHERE id=?",
                                            (geo["country"], geo["region"], geo["city"], geo["isp"], e_id))
                            if p_id:
                                cur.execute("UPDATE port_access_logs SET country=?, region=?, city=?, isp=? WHERE id=?",
                                            (geo["country"], geo["region"], geo["city"], geo["isp"], p_id))
                            c_geo.commit()
                    except Exception:
                        pass

                _GEO_EXECUTOR.submit(_async_geo_watch, w_event_id, w_port_id, ip)
            except Exception:
                pass
            return
            
        auto_clean_days = int(cfg.get("auto_clean_days", 30) or 30)
        
        # 阶梯惩罚模型：查询历史违规频次，阶梯设定解封时间
        try:
            with closing(get_db()) as conn_h:
                ch = conn_h.cursor()
                ch.execute("SELECT COUNT(*) AS cnt FROM events WHERE ip = ?", (ip,))
                hist_count = int(ch.fetchone()["cnt"] or 0)
        except Exception:
            hist_count = 0

        if event_category == "survey" or "测绘" in str(port_name):
            expire_secs = 1800
        elif hist_count <= 1 and event_level not in ("极高危", "critical"):
            expire_secs = 900
        elif hist_count <= 2 and event_level not in ("极高危", "critical"):
            expire_secs = 3600
        elif hist_count <= 5 and auto_clean_days > 0:
            expire_secs = 86400
        else:
            expire_secs = auto_clean_days * 86400 if auto_clean_days > 0 else 2147483

        ban_expire = now_ts + expire_secs

        # 3. 达到阈值：使用 ipset (动态 timeout) 与黑洞路由毫秒级下发内核阻断
        if cfg.get("ban_action_iptables", True) or cfg.get("ban_action_blackhole", True):
            ban_ip_firewall(ip, expire_seconds=expire_secs, cfg=cfg)

        geo = (_GEO_CACHE.get(ip) or resolve_ip_geo_local(ip) or {}) if "/" not in ip else {}
        geo_country = geo.get("country") or ("网段封禁" if "/" in ip else "公网节点")
        geo_region = geo.get("region", "")
        geo_city = geo.get("city", "")
        geo_isp = geo.get("isp", "")

        # 4. 写入事件与黑名单库与端口访问日志
        with closing(get_db()) as conn:
            c = conn.cursor()
            c.execute("""
            INSERT INTO events (ip, port, proto, port_name, category, level, country, region, city, isp, attack_time, timestamp, status)
            VALUES (?, ?, 'TCP', ?, ?, ?, ?, ?, ?, ?, ?, ?, 'BANNED')
            """, (ip, port_val, port_name, event_category, event_level, geo_country, geo_region, geo_city, geo_isp, now_str, now_ts))
            
            log_port_access_entry(ip, port_val, port_name, action="INTERCEPTED", geo=geo)

            node_name = cfg.get("node_name", "本机") or "本机"
            c.execute("DELETE FROM unbanned_ips WHERE ip = ?", (ip,))
            c.execute("""
            INSERT OR REPLACE INTO blacklist (ip, reason, country, level, ban_time, timestamp, ban_expire, source_node)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (ip, ban_reason, geo_country, event_level, now_str, now_ts, ban_expire, node_name))
            conn.commit()

        import core.firewall as _fw_mod
        with _fw_mod._BLACKLIST_IPS_LOCK:
            _fw_mod._BLACKLIST_IPS_CACHE = _fw_mod._BLACKLIST_IPS_CACHE | {ip}

        with _RECENT_BAN_DEDUP_LOCK:
            if len(_RECENT_BAN_DEDUP) > 10000:
                _RECENT_BAN_DEDUP.clear()
            _RECENT_BAN_DEDUP[ip] = now_mono

    try:
        from controllers.base import invalidate_blacklist_cache
        invalidate_blacklist_cache()
    except Exception:
        pass

    # 5. 向集群联防节点异步广播黑名单情报
    broadcast_cluster_ban(ip, ban_reason, event_level, port=port_val, proto="TCP", category=event_category)

    # 6. 飞书自定义机器人告警通知 (若开启 notify_ban_ip)
    try:
        from core.notify import notify_ban_alert
        loc_str = f"{geo_country} {geo_region} {geo_city}".strip()
        notify_ban_alert(ip, port=port_val, reason=ban_reason, geo=loc_str, level=event_level, cfg=cfg)
    except Exception:
        pass

    # 7. Poster 富文本推送（封禁告警 + 攻击潮聚合），失败静默
    try:
        from core.poster_notify import notify_ban as poster_notify_ban
        poster_notify_ban(ip, reason=ban_reason, level=event_level, port=port_val,
                          country=f"{geo_country} {geo_region} {geo_city}".strip(),
                          category=event_category, cfg=cfg)
    except Exception:
        pass

_SYSTEM_PORTS_CACHE = {}
_SYSTEM_PORTS_CACHE_TIME = 0
_SYSTEM_PORTS_LOCK = threading.Lock()

KNOWN_SYSTEM_SERVICES = {
    9099: "PortGuard Web控制台",
    9098: "PortGuard 集群通信服务",
    22: "SSH 远程管理",
    29675: "SSH 非标管理端口",
    80: "HTTP 网站服务 (OpenResty/Nginx)",
    443: "HTTPS 加密网站服务",
    15633: "1Panel 运维控制面板",
    10232: "1Panel 运维控制面板",
    33941: "1Panel 运维管理面板",
    8080: "Web 业务应用端口",
    8085: "业务反向代理端口 (HSS)",
    8086: "数据/业务服务端口",
    8088: "业务服务端口",
    7000: "FRPS 内网穿透服务",
    9090: "Prometheus / 日志监控服务",
    1688: "KMS 激活服务",
    3306: "MySQL 数据库服务",
    5432: "PostgreSQL 数据库服务",
    6881: "BT/下载服务",
    9000: "Portainer 控制台",
    9443: "Portainer HTTPS 管理"
}

def is_trap_port(port, cfg=None):
    """判定指定端口是否属于已配置的诱捕蜜罐端口。正常业务列表中的端口拥有最高优先级，100% 绝对避让。"""
    try:
        port = int(port)
    except Exception:
        return None
    if cfg is None:
        cfg = load_config()
    web_port = int(cfg.get("web_port", 9099) or 9099)
    cluster_port = int(cfg.get("cluster_sync", {}).get("port", 0) or 0)
    if port == web_port or (cluster_port > 0 and port == cluster_port):
        return None
    
    # 1. 判定是否属于用户在列表中配置的正常业务端口 (P2 优先级高于蜜罐策略)
    biz_ports = set()
    for bp in cfg.get("business_ports", DEFAULT_CONFIG.get("business_ports", [])):
        if isinstance(bp, int):
            biz_ports.add(bp)
        elif isinstance(bp, dict) and "port" in bp:
            try:
                biz_ports.add(int(bp["port"]))
            except Exception:
                pass
                
    # 正常业务端口（如 80, 443, 4212 trojan 等）100% 绝对不作为蜜罐！
    if port in biz_ports:
        return None

    # 2. 检查是否命中蜜罐诱饵规则
    try:
        raw_traps = cfg.get("trap_ports", DEFAULT_CONFIG["trap_ports"])
        matching_rules = []
        for item in raw_traps:
            norm = normalize_trap_item(item)
            if not norm or not norm.get("enabled", True):
                continue
            sp = int(norm.get("port_start", norm.get("port")))
            ep = int(norm.get("port_end", norm.get("port")))
            if sp <= port <= ep:
                span = ep - sp
                matching_rules.append((span, norm))

        if matching_rules:
            # 跨度最小的精细规则优先
            matching_rules.sort(key=lambda x: x[0])
            return matching_rules[0][1]

    except Exception:
        pass

    return None

def get_active_system_ports():
    global _SYSTEM_PORTS_CACHE, _SYSTEM_PORTS_CACHE_TIME
    now = time.time()
    if _SYSTEM_PORTS_CACHE and (now - _SYSTEM_PORTS_CACHE_TIME < 30.0):
        return _SYSTEM_PORTS_CACHE

    with _SYSTEM_PORTS_LOCK:
        if _SYSTEM_PORTS_CACHE and (now - _SYSTEM_PORTS_CACHE_TIME < 30.0):
            return _SYSTEM_PORTS_CACHE

        ports_map = {}
        try:
            cfg = load_config()
            web_p = int(cfg.get("web_port", 9099) or 9099)
            ports_map[web_p] = "PortGuard Web控制台"
            custom_biz = cfg.get("business_ports", [])
            for bp in custom_biz:
                if isinstance(bp, int):
                    ports_map[bp] = KNOWN_SYSTEM_SERVICES.get(bp, f"自定义业务端口 ({bp})")
                elif isinstance(bp, dict) and "port" in bp:
                    p = int(bp["port"])
                    ports_map[p] = bp.get("name", KNOWN_SYSTEM_SERVICES.get(p, f"自定义业务 ({p})"))
        except Exception:
            pass

        # 零进程开销：直接解析 Linux 原生 /proc/net/tcp 和 /proc/net/tcp6 (耗时<0.01ms, 零 fork 子进程)
        for proc_file in ("/proc/net/tcp", "/proc/net/tcp6"):
            try:
                if os.path.exists(proc_file):
                    with open(proc_file, "r") as f:
                        lines = f.readlines()
                    for line in lines[1:]:
                        parts = line.strip().split()
                        if len(parts) >= 4 and parts[3] == "0A":  # 0A = TCP_LISTEN
                            local_addr = parts[1]
                            hex_port = local_addr.split(":")[-1]
                            port_num = int(hex_port, 16)
                            # 严格过滤所有蜜罐诱捕端口与已绑定的蜜罐探针套接字，杜绝蜜罐端口被误识别为系统服务
                            if is_trap_port(port_num, cfg) or (trap_instance and (port_num in getattr(trap_instance, "trap_map", {}) or port_num in [p for s, p in getattr(trap_instance, "sockets", {}).values()])):
                                continue
                            if port_num not in ports_map:
                                ports_map[port_num] = KNOWN_SYSTEM_SERVICES.get(port_num, "系统监听服务")
            except Exception:
                pass

        _SYSTEM_PORTS_CACHE = ports_map
        _SYSTEM_PORTS_CACHE_TIME = now
        return ports_map

def invalidate_system_ports_cache():
    """使系统监听端口缓存立即失效，促使下次调用重新扫描感知"""
    global _SYSTEM_PORTS_CACHE_TIME
    with _SYSTEM_PORTS_LOCK:
        _SYSTEM_PORTS_CACHE_TIME = 0.0

_KNOWN_KERNEL_LISTEN_PORTS = set()
_INITIAL_KERNEL_PORTS_SCANNED = False
_LISTEN_PORT_SCAN_LOCK = threading.Lock()

def get_raw_kernel_listen_ports_with_details():
    """
    零开销直接解析 Linux 原生 /proc/net/tcp 和 /proc/net/tcp6 中的所有处于 0A (TCP_LISTEN) 状态的端口。
    同时尽力通过 /proc/ 关联进程名称与 PID。
    返回: dict of port -> {"port": port, "inode": inode, "process": proc_name, "pid": pid}
    """
    inode_port_map = {}
    port_details = {}
    for proc_file in ("/proc/net/tcp", "/proc/net/tcp6"):
        if not os.path.exists(proc_file):
            continue
        try:
            with open(proc_file, "r") as f:
                lines = f.readlines()
            for line in lines[1:]:
                parts = line.strip().split()
                if len(parts) >= 10 and parts[3] == "0A":
                    hex_port = parts[1].split(":")[-1]
                    try:
                        port_num = int(hex_port, 16)
                    except Exception:
                        continue
                    if 1 <= port_num <= 65535:
                        inode = parts[9]
                        inode_port_map[inode] = port_num
                        if port_num not in port_details:
                            port_details[port_num] = {
                                "port": port_num,
                                "inode": inode,
                                "process": None,
                                "proc": None,
                                "pid": None
                            }
        except Exception:
            pass

    # 尽力匹配 PID / Process comm (轻量快速扫描 /proc/[0-9]*)
    if inode_port_map:
        try:
            for pid_entry in os.listdir("/proc"):
                if not pid_entry.isdigit():
                    continue
                fd_dir = os.path.join("/proc", pid_entry, "fd")
                if not os.path.isdir(fd_dir):
                    continue
                try:
                    for fd in os.listdir(fd_dir):
                        try:
                            target = os.readlink(os.path.join(fd_dir, fd))
                            if target.startswith("socket:["):
                                inode = target[8:-1]
                                if inode in inode_port_map:
                                    port = inode_port_map[inode]
                                    if port in port_details and port_details[port]["process"] is None:
                                        comm_path = os.path.join("/proc", pid_entry, "comm")
                                        comm = None
                                        if os.path.exists(comm_path):
                                            try:
                                                with open(comm_path, "r", encoding="utf-8", errors="replace") as cf:
                                                    comm = cf.read().strip()
                                            except Exception:
                                                pass
                                        port_details[port]["process"] = comm
                                        port_details[port]["proc"] = comm
                                        port_details[port]["pid"] = int(pid_entry)
                        except Exception:
                            pass
                except Exception:
                    pass
        except Exception:
            pass

    return port_details

def check_and_sync_new_listen_ports():
    """
    实时巡检内核监听端口变化：
    当检测到内核新增监听端口且启用了 auto_manage_listen_ports 时：
    1. 过滤蜜罐探针端口与 PortGuard 自身控制台/集群端口；
    2. 自动将其写入 config.json 中的 business_ports 业务放行列表；
    3. 触发飞书自定义机器人告警提醒通知；
    4. 刷新内部端口缓存。
    """
    global _KNOWN_KERNEL_LISTEN_PORTS, _INITIAL_KERNEL_PORTS_SCANNED
    with _LISTEN_PORT_SCAN_LOCK:
        try:
            cfg = load_config()
            auto_manage = bool(cfg.get("auto_manage_listen_ports", True))
            web_port = int(cfg.get("web_port", 9099) or 9099)
            cluster_port = int(cfg.get("cluster_sync", {}).get("port", 9098) or 9098)

            port_details = get_raw_kernel_listen_ports_with_details()
            current_ports = set(port_details.keys())

            # 首次启动初始化已发现的端口集合
            if not _INITIAL_KERNEL_PORTS_SCANNED:
                _KNOWN_KERNEL_LISTEN_PORTS = set(current_ports)
                _INITIAL_KERNEL_PORTS_SCANNED = True

                # 若开启了自动纳管，检查当前是否有遗漏的活跃系统端口未在 business_ports 中（同时尊重 excluded_business_ports 排除列表）
                if auto_manage:
                    biz_ports = cfg.get("business_ports", [])
                    excluded_set = {int(x) for x in cfg.get("excluded_business_ports", []) if str(x).isdigit()}
                    biz_set = set()
                    for b in biz_ports:
                        if isinstance(b, int):
                            biz_set.add(b)
                        elif isinstance(b, dict) and "port" in b:
                            try:
                                biz_set.add(int(b["port"]))
                            except Exception:
                                pass

                    added_any = False
                    for p, det in port_details.items():
                        if p in biz_set or p in excluded_set or p in (web_port, cluster_port):
                            continue
                        if is_trap_port(p, cfg):
                            continue
                        if trap_instance and (p in getattr(trap_instance, "trap_map", {}) or p in [s_p for s, s_p in getattr(trap_instance, "sockets", {}).values()]):
                            continue

                        svc_name = KNOWN_SYSTEM_SERVICES.get(p, f"系统原生服务 ({p})")
                        proc_name = det.get("process")
                        biz_ports.append({
                            "port": p,
                            "name": proc_name or svc_name,
                            "category": "system",
                            "remark": f"内核系统监听自动纳管 ({proc_name})" if proc_name else "内核系统监听自动纳管",
                            "block_idc": False,
                            "block_scanner": True,
                            "is_system": False,
                            "enabled": True
                        })
                        biz_set.add(p)
                        added_any = True
                        print(f"[PortGuard Sentry] 启动自愈：自动将现有内核活跃服务端口 {p} ({proc_name or svc_name}) 纳管至业务端口")

                    if added_any:
                        cfg["business_ports"] = biz_ports
                        save_config(cfg)
                        invalidate_system_ports_cache()
                return

            # 非首次启动：计算真正新增的监听端口
            new_ports = current_ports - _KNOWN_KERNEL_LISTEN_PORTS
            if not new_ports:
                return

            # 更新已知集合
            _KNOWN_KERNEL_LISTEN_PORTS.update(current_ports)

            biz_ports = cfg.get("business_ports", [])
            excluded_set = {int(x) for x in cfg.get("excluded_business_ports", []) if str(x).isdigit()}
            biz_set = set()
            for b in biz_ports:
                if isinstance(b, int):
                    biz_set.add(b)
                elif isinstance(b, dict) and "port" in b:
                    try:
                        biz_set.add(int(b["port"]))
                    except Exception:
                        pass

            added_ports = []
            for p in sorted(list(new_ports)):
                if p in biz_set or p in excluded_set or p in (web_port, cluster_port):
                    continue
                if is_trap_port(p, cfg):
                    continue
                if trap_instance and (p in getattr(trap_instance, "trap_map", {}) or p in [s_p for s, s_p in getattr(trap_instance, "sockets", {}).values()]):
                    continue

                det = port_details.get(p, {})
                proc_name = det.get("process")
                pid = det.get("pid")
                svc_name = KNOWN_SYSTEM_SERVICES.get(p, f"服务端口 ({p})")
                display_name = proc_name or svc_name

                if auto_manage:
                    biz_ports.append({
                        "port": p,
                        "name": display_name,
                        "category": "custom",
                        "remark": f"内核新增监听自动纳管 ({proc_name})" if proc_name else "内核新增监听自动纳管",
                        "block_idc": False,
                        "block_scanner": True,
                        "is_system": False,
                        "enabled": True
                    })
                    biz_set.add(p)
                    added_ports.append((p, display_name, proc_name, pid))
                    print(f"[PortGuard Sentry] 🔔 感知到内核新增监听端口 {p} ({display_name})，已自动纳管至业务端口！")

                # 触发飞书通知
                try:
                    notify_new_listening_port(p, display_name, proc_name=proc_name, pid=pid, cfg=cfg)
                except Exception as e:
                    print(f"[PortGuard Sentry] 飞书告警通知分发异常: {e}")
                try:
                    from core.poster_notify import notify_new_port as poster_notify_new_port
                    poster_notify_new_port(p, display_name, proc_name=proc_name, pid=pid,
                                           action="自动纳管放行", cfg=cfg)
                except Exception:
                    pass

            if added_ports:
                cfg["business_ports"] = biz_ports
                save_config(cfg)
                invalidate_system_ports_cache()

        except Exception as e:
            print(f"[PortGuard Sentry] 巡检内核监听端口异常: {e}")

def listen_port_watcher_loop():
    """后台监听端口自动巡检循环"""
    while True:
        try:
            check_and_sync_new_listen_ports()
        except Exception as e:
            print(f"[ListenPortWatcher] 异常: {e}")
        time.sleep(5)

def start_listen_port_watcher():
    """启动内核监听端口巡检守护线程"""
    t = threading.Thread(target=listen_port_watcher_loop, daemon=True, name="ListenPortWatcher")
    t.start()
    return t

def get_all_business_ports_info():
    """
    获取当前系统中所有正常业务端口的列表：
    100% 严格以用户在 business_ports 中配置的列表为准，绝不自动从系统监听抓取添加未配置的端口。
    """
    cfg = load_config()
    custom_biz = cfg.get("business_ports", DEFAULT_CONFIG.get("business_ports", []))
    result = []
    seen = set()
    for bp in custom_biz:
        if isinstance(bp, int):
            if bp not in seen and 1 <= bp <= 65535:
                result.append({
                    "port": bp,
                    "name": f"业务端口 ({bp})",
                    "category": "custom",
                    "remark": "自定义业务",
                    "block_idc": False,
                    "block_scanner": True,
                    "is_system": False,
                    "enabled": True
                })
                seen.add(bp)
        elif isinstance(bp, dict) and "port" in bp:
            try:
                p = int(bp["port"])
                if p not in seen and 1 <= p <= 65535:
                    result.append({
                        "port": p,
                        "name": bp.get("name", f"业务端口 ({p})"),
                        "category": bp.get("category", "custom"),
                        "remark": bp.get("remark", ""),
                        "block_idc": bool(bp.get("block_idc", False)),
                        "block_scanner": bool(bp.get("block_scanner", True)),
                        "is_system": False,
                        "enabled": True
                    })
                    seen.add(p)
            except Exception:
                pass

    result.sort(key=lambda x: x["port"])
    return result

class TrapServer:
    def __init__(self):
        self._lock = threading.RLock()
        self.sockets = {}  # fd -> (socket, port)
        self.running = False
        self.trap_map = {} # port -> item
        self.epoll = None
        
    def start(self):
        with self._lock:
            if self.running:
                return
            self.running = True
            self.reload()
        threading.Thread(target=self._loop, daemon=True, name="TrapServerLoop").start()

    def _bind_socket(self, port, backlog=64):
        """优先尝试 IPv6 双栈绑定（同时监听 IPv4 与 IPv6），失败则降级为 IPv4 单栈"""
        s = None
        try:
            s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            except (AttributeError, OSError):
                pass
            s.bind(("::", port))
            s.listen(backlog)
            s.setblocking(False)
            return s
        except Exception:
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass
        s4 = None
        try:
            s4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s4.bind(("0.0.0.0", port))
            s4.listen(backlog)
            s4.setblocking(False)
            return s4
        except Exception:
            if s4 is not None:
                try:
                    s4.close()
                except Exception:
                    pass
            return None

    def reload(self):
        with self._lock:
            old_epoll = self.epoll
            old_sockets = list(self.sockets.values())
            self.epoll = None
            self.sockets = {}
            self.trap_map = {}

            if old_epoll:
                try:
                    old_epoll.close()
                except Exception:
                    pass
            for s, _ in old_sockets:
                try:
                    s.close()
                except Exception:
                    pass
            
            new_epoll = None
            try:
                if hasattr(select, 'epoll'):
                    new_epoll = select.epoll()
            except Exception:
                new_epoll = None
            
            cfg = load_config()
            raw_trap_ports = cfg.get("trap_ports", DEFAULT_CONFIG["trap_ports"])
            active_ports_map = get_active_system_ports()
            active_ports = set(active_ports_map.keys()) | set(KNOWN_SYSTEM_SERVICES.keys())
            
            normalized_traps = []
            for item in raw_trap_ports:
                norm = normalize_trap_item(item)
                if norm:
                    normalized_traps.append(norm)
                
            MAX_TOTAL_TRAP_SOCKETS = 256
            total_bound = 0
            web_port = 9099
            try:
                web_port = int(cfg.get("web_port", 9099))
            except Exception:
                pass

            new_sockets = {}
            new_trap_map = {}

            for item in normalized_traps:
                if not item.get("enabled", True):
                    continue
                start_p = item.get("port_start", item.get("port"))
                end_p = item.get("port_end", item.get("port"))
                try:
                    start_p = int(start_p)
                    end_p = int(end_p)
                except Exception:
                    continue

                if (end_p - start_p) > 50:
                    print(f"[Trap] 检测到大端口范围 ({start_p}-{end_p})，交由底层网络感知引擎捕获，跳过 socket 占用")
                    continue

                bound_count_for_item = 0
                cluster_port = int(cfg.get("cluster_sync", {}).get("port", 0) or 0)
                ssh_ports = get_system_ssh_ports()
                for port in range(start_p, end_p + 1):
                    if port == web_port or (cluster_port > 0 and port == cluster_port) or port in active_ports or port in new_trap_map or port in ssh_ports:
                        continue
                    if total_bound >= MAX_TOTAL_TRAP_SOCKETS:
                        print(f"[Trap] 已达系统最大诱捕端口监听上限 ({MAX_TOTAL_TRAP_SOCKETS})")
                        break
                    s = self._bind_socket(port, backlog=64)
                    if s:
                        fd = s.fileno()
                        if new_epoll:
                            new_epoll.register(fd, select.EPOLLIN)
                        new_sockets[fd] = (s, port)
                        new_trap_map[port] = item
                        total_bound += 1
                        bound_count_for_item += 1

                display_port = item.get("port")
                if bound_count_for_item > 0:
                    print(f"[Trap] 激活诱捕蜜罐: {display_port} (共 {bound_count_for_item} 个端口) - {item.get('name')}")

            if bool(cfg.get("dynamic_honeypot_ports", True)) and total_bound < MAX_TOTAL_TRAP_SOCKETS:
                try:
                    import random
                    seed_ports = [random.randint(20000, 60000) for _ in range(8)]
                    dynamic_count = 0
                    cluster_port = int(cfg.get("cluster_sync", {}).get("port", 0) or 0)
                    ssh_ports = get_system_ssh_ports()
                    for dp in seed_ports:
                        if dp in active_ports or dp in new_trap_map or dp == web_port or dp == cluster_port or dp in ssh_ports:
                            continue
                        s = self._bind_socket(dp, backlog=32)
                        if s:
                            fd = s.fileno()
                            if new_epoll:
                                new_epoll.register(fd, select.EPOLLIN)
                            new_sockets[fd] = (s, dp)
                            new_trap_map[dp] = {
                                "port": dp,
                                "name": f"动态随机诱饵 (MTD-{dp})",
                                "category": "honeypot",
                                "level": "极高危",
                                "enabled": True
                            }
                            total_bound += 1
                            dynamic_count += 1
                            if dynamic_count >= 3:
                                break
                    if dynamic_count > 0:
                        print(f"[Trap] 移动目标防御 MTD 成功随机激活 {dynamic_count} 个动态浮动诱捕靶点")
                except Exception:
                    pass

            self.epoll = new_epoll
            self.sockets = new_sockets
            self.trap_map = new_trap_map

    def _handle_trap_client(self, client_sock, client_addr, port, port_info):
        """高保真交互式蜜罐服务仿真：支持多协议交互式欺骗响应并捕获攻击 Payload，提取恶意样本 URL，并在结束时伪装 TCP RST 或实施 Tarpit 粘滞减速"""
        client_ip = client_addr[0].replace("::ffff:", "")
        # 核心白名单免杀与不干扰保护：白名单 IP 绝对不进入蜜罐仿真，不发 RST，平滑关闭套接字
        if ip_in_whitelist(client_ip):
            try:
                client_sock.close()
            except Exception:
                pass
            return

        payload_captured = ""
        sample_urls_found = []
        cfg = load_config()
        use_tarpit = bool(cfg.get("enable_tarpit_delay", False))
        
        try:
            client_sock.settimeout(2.0)
            banner = None

            # 协议仿真 1: FTP
            if port == 21:
                banner = b"220 ProFTPD 1.3.5 Server (Ubuntu) ready.\r\n"
            # 协议仿真 2: SSH 交互
            elif port in (22, 2222):
                banner = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n"
            # 协议仿真 3: Telnet 交互
            elif port == 23:
                banner = b"\r\nUbuntu 22.04.4 LTS\r\nlogin: "
            # 协议仿真 4: MySQL 认证握手
            elif port == 3306:
                banner = b"N\x00\x00\x00\n5.7.42-log\x00\x01\x00\x00\x00\x0b\x0c\r\x0e\x0f\x10\x11\x12\x00\xff\xf7\x21\x02\x00\x7f\x80\x15\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x00mysql_native_password\x00"
            # 协议仿真 5: PostgreSQL 认证请求协商响应
            elif port == 5432:
                # 若客户端发送 SSLRequest 或 StartupMessage，先响应 AuthenticationCleartextPassword
                banner = b"R\x00\x00\x00\x08\x00\x00\x00\x03"
            # 协议仿真 6: RDP 3389 / VNC 5900 虚拟桌面特征协商
            elif port == 3389:
                # 标准 TPKT + X.224 Connection Confirm 握手
                banner = b"\x03\x00\x00\x0b\x06\xd0\x00\x00\x124\x00"
            elif port == 5900:
                # RFB 003.008 协议版本应答
                banner = b"RFB 003.008\n"

            if banner:
                try:
                    client_sock.sendall(banner)
                except Exception:
                    pass

            try:
                recv_data = client_sock.recv(1024)
                if recv_data:
                    raw_text = recv_data.decode("utf-8", errors="ignore").strip()
                    payload_captured = raw_text

                    # 自动提取常见恶意木马投放下发 Payload (curl http://, wget, base64 样本 URL)
                    url_matches = re.findall(r'(?:https?|ftp)://[^\s"\'<>`$()]+', raw_text)
                    for u in url_matches:
                        clean_u = u.strip().rstrip(';')
                        if clean_u and clean_u not in sample_urls_found:
                            sample_urls_found.append(clean_u[:100])

                    # 协议仿真 7: Redis 协议高保真交互响应 (捕获 AUTH / PING / INFO / CONFIG / SLAVEOF 等命令)
                    if port in (6379, 6380) or "redis" in port_info.get("name", "").lower():
                        upper_cmd = raw_text.upper()
                        if "PING" in upper_cmd:
                            client_sock.sendall(b"+PONG\r\n")
                        elif "AUTH" in upper_cmd:
                            client_sock.sendall(b"-ERR invalid password\r\n")
                        elif "INFO" in upper_cmd:
                            redis_info = (
                                b"# Server\r\nredis_version:7.0.15\r\nos:Linux 5.15.0-generic x86_64\r\n"
                                b"tcp_port:6379\r\nuptime_in_seconds:384210\r\nrole:master\r\n\r\n"
                            )
                            client_sock.sendall(b"$" + str(len(redis_info)).encode() + b"\r\n" + redis_info + b"\r\n")
                        elif "COMMAND" in upper_cmd:
                            client_sock.sendall(b"+OK\r\n")
                        elif "CONFIG GET" in upper_cmd or "CONFIG SET" in upper_cmd or "SLAVEOF" in upper_cmd or "EVAL" in upper_cmd:
                            client_sock.sendall(b"-ERR protected-mode is enabled\r\n")

                    # 协议仿真 8: MongoDB 27017 探针应答 (isMaster / ping 模拟应答)
                    elif port in (27017, 27018) or "mongo" in port_info.get("name", "").lower():
                        if b"isMaster" in recv_data or b"ismaster" in recv_data or b"ping" in recv_data:
                            # 模拟 bson isMaster 应答报文结构
                            mongo_resp = b"\x37\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\xd4\x07\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x15\x00\x00\x00\x10ismaster\x00\x01\x00\x00\x00\x01ok\x00\x00\x00\x00\x00\x00\x00\xf0?\x00"
                            try:
                                client_sock.sendall(mongo_resp)
                            except Exception:
                                pass

                    # 协议仿真 9: Web HTTP 伪装响应 (针对 80, 443, 8080, 8888 等自定义 Web 诱饵)
                    elif recv_data.startswith(b"GET ") or recv_data.startswith(b"POST ") or recv_data.startswith(b"HEAD "):
                        http_resp = (
                            b"HTTP/1.1 403 Forbidden\r\n"
                            b"Server: nginx/1.18.0 (Ubuntu)\r\n"
                            b"Content-Type: text/html; charset=UTF-8\r\n"
                            b"Connection: close\r\n\r\n"
                            b"<html><head><title>403 Forbidden</title></head><body><center><h1>403 Forbidden</h1></center><hr><center>nginx/1.18.0 (Ubuntu)</center></body></html>"
                        )
                        try:
                            client_sock.sendall(http_resp)
                        except Exception:
                            pass
            except Exception:
                pass
        except Exception:
            pass
        finally:
            try:
                # 焦油坑 (Tarpit) 粘滞减速模式：若开启，故意保持连接睡眠 3 秒消耗攻击方扫描线程并发
                if use_tarpit:
                    time.sleep(3.0)
            except Exception:
                pass

            try:
                # TCP RST 伪装关闭模式：设置 SO_LINGER 超时为 0，调用 close() 时内核直接发送 TCP RST 报文
                # 瞬间断开攻击者连接，杜绝 TIME_WAIT/CLOSE_WAIT 堆积，向扫描工具伪装端口已重置关闭
                client_sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
            except Exception:
                pass
            try:
                client_sock.close()
            except Exception:
                pass

        reason_text = f"探测蜜罐端口 {port} ({port_info.get('name')})"
        if sample_urls_found:
            reason_text += f" [提取木马下载源: {', '.join(sample_urls_found[:2])}]"
        elif payload_captured:
            printable_p = "".join(c for c in payload_captured if 32 <= ord(c) <= 126 or '\u4e00' <= c <= '\u9fff')
            clean_p = " ".join(printable_p.split())[:35]
            if clean_p:
                reason_text += f" [捕获载荷: {clean_p}]"

        print(f"[ALERT] 捕获真实攻击: IP {client_ip} 触发蜜罐 {port} - {reason_text}")
        _THREAT_ENGINE.add_score(client_ip, 100)
        ban_ip(client_ip, port, port_info, reason=reason_text, level="极高危")

    def _dispatch_accepted_client(self, client_sock, client_addr, port, port_info):
        """使用独立蜜罐交互线程池与并发信号量调度客户端仿真，满载时直接秒封降级，绝不阻塞核心防御线程池"""
        if _TRAP_ACTIVE_SEM.acquire(blocking=False):
            def _wrapped():
                try:
                    self._handle_trap_client(client_sock, client_addr, port, port_info)
                finally:
                    _TRAP_ACTIVE_SEM.release()
            _TRAP_CLIENT_EXECUTOR.submit(_wrapped)
        else:
            try:
                client_sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
            except Exception:
                pass
            try:
                client_sock.close()
            except Exception:
                pass
            client_ip = client_addr[0].replace("::ffff:", "")
            reason_text = f"探测蜜罐端口 {port} ({port_info.get('name')})"
            _THREAT_ENGINE.add_score(client_ip, 100)
            _EXECUTOR.submit(ban_ip, client_ip, port, port_info, reason=reason_text, level="极高危")

    def _loop(self):
        while self.running:
            try:
                with self._lock:
                    ep = self.epoll
                    socks_snap = dict(self.sockets)
                    trap_snap = dict(self.trap_map)

                if not socks_snap:
                    time.sleep(1)
                    continue
                
                if ep is not None:
                    try:
                        events = ep.poll(timeout=1.0)
                    except (OSError, ValueError):
                        time.sleep(0.05)
                        continue
                    for fd, event in events:
                        if (event & select.EPOLLIN) and (fd in socks_snap):
                            s, port = socks_snap[fd]
                            try:
                                client_sock, client_addr = s.accept()
                                client_ip = client_addr[0].replace("::ffff:", "")
                                
                                if client_ip in ("127.0.0.1", "::1", "localhost") or client_ip.startswith("127."):
                                    client_sock.close()
                                    continue

                                if ip_in_whitelist(client_ip):
                                    try:
                                        client_sock.close()
                                    except Exception:
                                        pass
                                    continue
                                
                                port_info = trap_snap.get(port, {"name": f"TCP/{port}", "category": "custom", "level": "高危"})
                                self._dispatch_accepted_client(client_sock, client_addr, port, port_info)
                            except Exception:
                                time.sleep(0.01)
                else:
                    sock_list = [s for s, _ in list(socks_snap.values())[:1000]]
                    readable, _, _ = select.select(sock_list, [], [], 1.0)
                    for s in readable:
                        for fd, (sock_obj, port) in list(socks_snap.items()):
                            if sock_obj == s:
                                try:
                                    client_sock, client_addr = s.accept()
                                    client_ip = client_addr[0].replace("::ffff:", "")
                                    
                                    if client_ip in ("127.0.0.1", "::1", "localhost") or client_ip.startswith("127."):
                                        client_sock.close()
                                        continue

                                    if ip_in_whitelist(client_ip):
                                        try:
                                            client_sock.close()
                                        except Exception:
                                            pass
                                        continue
                                    
                                    port_info = trap_snap.get(port, {"name": f"TCP/{port}", "category": "custom", "level": "高危"})
                                    self._dispatch_accepted_client(client_sock, client_addr, port, port_info)
                                except Exception:
                                    time.sleep(0.01)
            except Exception:
                time.sleep(0.5)


_SCAN_RECORDS_LOCK = threading.Lock()
_SCAN_RECORDS = {}  # ip -> list of (timestamp, dst_port)

def check_port_scan_attack(src_ip, dst_port, cfg):
    """
    智能恶意端口扫描与探测识别引擎：
    滑动时间窗口感知：当单个外部源 IP 在短时间（如 15 秒）内探测了 >= 3 个不同的未开放/探针端口时，
    判定为恶意扫描探测攻击（如 Nmap, Masscan, ZGrab 等），返回 True 触发拉黑。
    """
    if not cfg.get("enable_port_scan_defense", True):
        return False
    
    window = int(cfg.get("port_scan_window_seconds", 15) or 15)
    threshold = int(cfg.get("port_scan_threshold", 3) or 3)
    now = time.time()
    cutoff = now - window

    with _SCAN_RECORDS_LOCK:
        # 容量保护：分布式扫描风暴下按 IP 建立的键永不清除会导致内存无界增长
        if len(_SCAN_RECORDS) > 20000:
            for stale_ip in list(_SCAN_RECORDS.keys())[:10000]:
                _SCAN_RECORDS.pop(stale_ip, None)
        if src_ip not in _SCAN_RECORDS:
            _SCAN_RECORDS[src_ip] = []
        # 清理超出时间窗口的记录
        valid_records = [r for r in _SCAN_RECORDS[src_ip] if r[0] >= cutoff]
        valid_records.append((now, dst_port))
        _SCAN_RECORDS[src_ip] = valid_records

        # 统计窗口内探测的不同端口总数
        probed_ports = set(r[1] for r in valid_records)
        if len(probed_ports) >= threshold:
            # 触发多端口扫描识别
            _SCAN_RECORDS.pop(src_ip, None)
            return True
    return False


class GlobalPortSniffer:
    """
    基于 Linux 原生网络层数据包感知的智能网络嗅探与多端口扫描防御引擎。
    """
    def __init__(self):
        self.running = False
        self.raw_sock = None
        self.raw_sock_udp = None
        self.raw_sock_v6 = None
        self._sniffer_thread = None
        self.local_ips = set()
        self._local_ips_ts = 0.0
        self._recent_cache = {}  # (src_ip, dst_port, proto) -> timestamp

    def _get_fresh_local_ips(self):
        now = time.monotonic()
        if not self.local_ips or (now - self._local_ips_ts) > 60.0:
            self.local_ips = set(get_local_ips())
            self._local_ips_ts = now
        return self.local_ips

    def start(self):
        if self.running:
            return
        self.running = True
        self._sniffer_thread = threading.Thread(target=self._sniff_loop, daemon=True)
        self._sniffer_thread.start()
        print("[GlobalSniffer] Linux 原生网络层数据包感知与蜜罐拦截引擎已启动...")

    def stop(self):
        self.running = False
        for s in (self.raw_sock, getattr(self, "raw_sock_udp", None), getattr(self, "raw_sock_v6", None)):
            if s:
                try:
                    s.close()
                except Exception:
                    pass

    def _sniff_loop(self):
        try:
            self.raw_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        except PermissionError:
            print("[GlobalSniffer] 启动失败：需要 root 权限以监听原生网络数据包。")
            self.running = False
            return
        except Exception as e:
            print(f"[GlobalSniffer] 创建 TCP Raw Socket 异常: {e}")
            self.running = False
            return

        # 尝试启动 UDP Raw Socket 监听以捕获 UDP 探针扫描
        self.raw_sock_udp = None
        try:
            self.raw_sock_udp = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_UDP)
        except Exception:
            pass

        # 尝试启动 IPv6 TCP Raw Socket 监听以支持双栈网络
        self.raw_sock_v6 = None
        try:
            self.raw_sock_v6 = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_TCP)
        except Exception:
            pass

        while self.running:
            try:
                sock_list = [self.raw_sock]
                if self.raw_sock_udp:
                    sock_list.append(self.raw_sock_udp)
                if self.raw_sock_v6:
                    sock_list.append(self.raw_sock_v6)
                
                readable, _, _ = select.select(sock_list, [], [], 1.0)
                for sock in readable:
                    raw_data, _ = sock.recvfrom(65535)
                    parsed = parse_packet(raw_data)
                    if not parsed:
                        continue
                    src_ip, dst_port, proto_str = parsed
                    stealth_type = getattr(parsed, 'stealth_type', None)
                    dst_ip = getattr(parsed, 'dst_ip', None)

                    # 1. 严格方向判定：数据包的目的 IP (dst_ip) 必须是本机拥有的网卡 IP 或全局广播地址
                    # 避免系统主动向外发起连接时的外部回包被逆向判为恶意探测
                    local_ips_now = self._get_fresh_local_ips()
                    if dst_ip and dst_ip not in local_ips_now and not dst_ip.startswith("255.") and not dst_ip.startswith("224.") and not dst_ip.startswith("ff02"):
                        continue

                    # 2. 基于 RFC 标准精确过滤本机网卡、回环、私网 (10/8, 172.16/12, 192.168/16, fc00::/7) 与链路本地流量，杜绝误漏放 172.2/172.3/172.32+/172.200+ 公网段
                    if src_ip in local_ips_now or _is_private_or_internal_ip(src_ip):
                        continue

                    now_ts = time.time()
                    cache_key = (src_ip, dst_port, proto_str)
                    # 1秒内相同 IP + 端口去重防抖 (防单次突发报文风暴)
                    if cache_key in self._recent_cache:
                        if now_ts - self._recent_cache[cache_key] < 1.0 and not stealth_type:
                            continue
                    self._recent_cache[cache_key] = now_ts
                    
                    # 定期清理防抖缓存
                    if len(self._recent_cache) > 2000:
                        cutoff = now_ts - 15.0
                        self._recent_cache = {k: v for k, v in self._recent_cache.items() if v > cutoff}
                        
                    # 异步记录此端口连接事件
                    self._handle_port_access(src_ip, dst_port, proto=proto_str, stealth_type=stealth_type)
            except Exception:
                time.sleep(0.01)

    def _handle_port_access(self, src_ip, dst_port, proto="TCP", stealth_type=None):
        # 1. 严格豁免公共基础设施与 DNS IP (1.1.1.1, 8.8.8.8 等)，彻底杜绝影响 VPS 正常上网与 DNS 解析
        if src_ip in PUBLIC_INFRASTRUCTURE_IPS:
            return

        cfg = load_config()
        whitelist = cfg.get("whitelist", [])
        active_ports_map = get_active_system_ports()
        trap_meta = is_trap_port(dst_port, cfg)

        # 2. UDP 协议保护：仅处理显式配置的蜜罐探针端口，彻底忽略一切 UDP 偶发/回包/代理转发流量
        if proto == "UDP" and not trap_meta:
            return

        # 1. 优先检查用户手动配置的显式白名单与本地防自锁（绝对免杀：支持单IP与CIDR网段）
        if ip_in_whitelist(src_ip, whitelist):
            proc = active_ports_map.get(dst_port, KNOWN_SYSTEM_SERVICES.get(dst_port, ""))
            desc = f"信任白名单连接: {proc} (端口 {dst_port})" if proc else f"信任白名单连接 (端口 {dst_port})"
            _EXECUTOR.submit(log_port_access_entry, src_ip, dst_port, port_name=desc, action="WHITELIST")
            return

        # 0. 优先检测并直接秒杀 Nmap 高级隐蔽/畸形扫描 (NULL, FIN, XMAS, SYN-FIN, SYN-RST)
        if stealth_type:
            stealth_names = {
                "NULL_SCAN": "Nmap空标志位扫描 (NULL Scan)",
                "FIN_SCAN": "Nmap FIN隐蔽扫描 (FIN Scan)",
                "XMAS_SCAN": "Nmap圣诞树异常扫描 (XMAS Scan)",
                "SYN_FIN_SCAN": "TCP SYN-FIN畸形逃逸扫描",
                "SYN_RST_SCAN": "TCP SYN-RST异常扫描"
            }
            desc = stealth_names.get(stealth_type, f"TCP畸形逃逸扫描 ({stealth_type})")
            port_info = {
                "name": f"{desc} (探测端口 {dst_port})",
                "category": "scan",
                "level": "极高危",
                "is_business": False
            }
            print(f"[STEALTH] 捕获高级逃逸扫描: IP {src_ip} -> {desc}")
            _THREAT_ENGINE.add_score(src_ip, 100)
            _EXECUTOR.submit(ban_ip, src_ip, dst_port, port_info)
            return
        
        def _async_write(act, d):
            log_port_access_entry(src_ip, dst_port, port_name=d, action=act)

        # 1.5 严格屏蔽已被封禁的黑名单 IP 嗅探流量：防止已拉黑恶意 IP 的残余网络包被误判记录为正常业务
        blacklisted_set = get_blacklisted_ips_set()
        if src_ip in blacklisted_set:
            return

        # 2. Web 控制台端口保护
        web_port = int(cfg.get("web_port", 9099) or 9099)
        if dst_port == web_port:
            action = "BUSINESS"
            desc = "PortGuard Web控制台"
            _EXECUTOR.submit(_async_write, action, desc)
            return

        biz_ports_map = {}
        for bp in cfg.get("business_ports", DEFAULT_CONFIG.get("business_ports", [])):
            if isinstance(bp, int):
                biz_ports_map[bp] = {"port": bp, "name": f"业务端口 ({bp})", "block_idc": False, "block_scanner": True}
            elif isinstance(bp, dict) and "port" in bp:
                try:
                    p = int(bp["port"])
                    biz_ports_map[p] = bp
                except Exception:
                    pass

        if dst_port in biz_ports_map:
            biz_info = biz_ports_map[dst_port]
            biz_name = biz_info.get("name", f"业务端口 ({dst_port})") if isinstance(biz_info, dict) else f"业务端口 ({dst_port})"
            block_idc = bool(biz_info.get("block_idc", False)) if isinstance(biz_info, dict) else False
            block_scanner = bool(biz_info.get("block_scanner", True)) if isinstance(biz_info, dict) else True

            # 1. 优先检测是否为网络空间测绘引擎 (Censys, Shodan, Onyphe 等)
            if block_scanner and is_survey_scanner_ip(src_ip):
                action = "INTERCEPTED"
                desc = f"测绘扫描拦截: 探测业务端口 {dst_port} ({biz_name})"
                port_info = {
                    "name": desc,
                    "category": "survey",
                    "level": "高危",
                    "is_business": False
                }
                _EXECUTOR.submit(ban_ip, src_ip, dst_port, port_info, reason=desc)
                return

            # 2. 检查是否为云厂商/IDC机房探针 (仅在该业务端口开启了 block_idc 时生效，公共 CDN 如 Cloudflare 节点除外)
            if block_idc and is_idc_hosting_ip(src_ip) and not is_infrastructure_or_cdn_ip(src_ip):
                action = "INTERCEPTED"
                desc = f"扫描拦截: 云厂商机房源探测业务端口 {dst_port} ({biz_name})"
                port_info = {
                    "name": desc,
                    "category": "idc_probe",
                    "level": "中危",
                    "is_business": False
                }
                _EXECUTOR.submit(ban_ip, src_ip, dst_port, port_info, reason=desc)
                return

            action = "BUSINESS"
            desc = f"业务访问: {biz_name} (端口 {dst_port})"
            _EXECUTOR.submit(_async_write, action, desc)
            return

        # 3. 检查是否命中显式配置的防御诱捕蜜罐规则 (P3 优先级，蜜罐探针端口一律秒级诱捕拦截)
        if trap_meta and trap_meta.get("enabled", True):
            action = "INTERCEPTED"
            trap_name = trap_meta.get("name") or trap_meta.get("description") or f"TCP/{dst_port}"
            desc = f"探测蜜罐端口 {dst_port} ({trap_name})" if not str(trap_name).startswith("探测蜜罐端口") else str(trap_name)
            port_info = {
                "name": desc,
                "category": trap_meta.get("category", "honeypot"),
                "level": trap_meta.get("level", "高危"),
                "is_business": False
            }
            _EXECUTOR.submit(ban_ip, src_ip, dst_port, port_info, reason=desc)
            return

        # 4. 系统内核实际处于 LISTEN 监听状态的活跃服务端口放行（如 1Panel 控制台、非标 SSH 端口、Docker 容器等，绝不误判为恶意扫描）
        is_zero_trust_all = bool(cfg.get("trap_all_ports", False) and cfg.get("trap_business_ports", False))
        if dst_port in active_ports_map and not is_zero_trust_all:
            svc_name = active_ports_map.get(dst_port, KNOWN_SYSTEM_SERVICES.get(dst_port, f"系统服务 ({dst_port})"))
            if is_survey_scanner_ip(src_ip):
                action = "INTERCEPTED"
                desc = f"测绘扫描拦截: 探测系统监听端口 {dst_port} ({svc_name})"
                port_info = {
                    "name": desc,
                    "category": "survey",
                    "level": "高危",
                    "is_business": False
                }
                _EXECUTOR.submit(ban_ip, src_ip, dst_port, port_info, reason=desc)
                return

            action = "BUSINESS"
            desc = f"业务访问: {svc_name} (端口 {dst_port})"
            _EXECUTOR.submit(_async_write, action, desc)
            return

        # 5. 空间测绘扫描引擎拦截 (对所有未开放端口执行防测绘嗅探保护)
        if is_survey_scanner_ip(src_ip):
            action = "INTERCEPTED"
            desc = f"测绘扫描拦截: 探测未开放端口 {dst_port}"
            port_info = {
                "name": desc,
                "category": "survey",
                "level": "高危",
                "is_business": False
            }
            _EXECUTOR.submit(ban_ip, src_ip, dst_port, port_info, reason=desc)
            return

        # 6. 恶意访问行为 ②：多端口扫描与探针攻击检测 (Nmap/Masscan 等扫描器识别)
        if check_port_scan_attack(src_ip, dst_port, cfg):
            action = "INTERCEPTED"
            threshold = int(cfg.get("port_scan_threshold", 3) or 3)
            desc = f"未开放端口扫描探测 (目标端口 {dst_port})" if threshold <= 1 else f"多端口扫描探测 (目标端口 {dst_port})"
            port_info = {
                "name": desc,
                "category": "scan",
                "level": "高危",
                "is_business": False
            }
            _EXECUTOR.submit(ban_ip, src_ip, dst_port, port_info)
            return

        # 6. 其他全端口全量防御（仅在显式勾选全端口防御时生效，默认关闭）
        if bool(cfg.get("trap_all_ports", False)) or bool(cfg.get("trap_all_unopened_ports", False)):
            action = "INTERCEPTED"
            desc = f"全端口防御拦截 (未开放端口 {dst_port})"
            port_info = {
                "name": desc,
                "category": "scan",
                "level": "高危",
                "is_business": False
            }
            _EXECUTOR.submit(ban_ip, src_ip, dst_port, port_info)
            return

        # 7. 常规单次未开放端口偶发探测（未在业务端口列表中显式配置的端口一律作为外部探测，绝不误判为正常业务）
        action = "PROBE"
        desc = f"未开放端口探测 (端口 {dst_port})"
        _EXECUTOR.submit(_async_write, action, desc)

class SiteLogCollector:
    """自动扫描并实时采集 OpenResty / Nginx 业务站点的 access.log 访问日志"""
    def __init__(self):
        self.running = False
        self._file_offsets = {}
        self._seen_lines = set()

    def start(self):
        if self.running:
            return
        self.running = True
        threading.Thread(target=self._collector_loop, daemon=True).start()
        print("[SiteCollector] HTTPS 业务网站访问日志采集引擎已激活...")

    def stop(self):
        self.running = False

    def _discover_log_files(self):
        """自动发现系统中的 OpenResty / Nginx 站点访问日志文件"""
        files = []
        seen_paths = set()
        
        # 1. 1Panel OpenResty 站点目录 (覆盖各版本路径层级)
        site_globs = [
            "/opt/1panel/www/sites/*/log/access.log",
            "/opt/1panel/apps/openresty/openresty/www/sites/*/log/access.log",
            "/www/wwwlogs/*.log",
            "/var/log/nginx/domains/*.log"
        ]
        for pattern in site_globs:
            for p in glob.glob(pattern):
                if os.path.exists(p) and p not in seen_paths:
                    seen_paths.add(p)
                    parts = p.split(os.sep)
                    try:
                        if "sites" in parts:
                            site_idx = parts.index("sites")
                            domain = parts[site_idx + 1]
                        elif "wwwlogs" in parts:
                            domain = os.path.basename(p).replace(".log", "").replace(".access", "")
                        else:
                            domain = os.path.basename(os.path.dirname(os.path.dirname(p)))
                    except Exception:
                        domain = "1Panel站点"
                    files.append((p, domain))

        # 2. 1Panel 全局访问日志 (默认兜底站点 / IP 直连)
        for global_p in ["/opt/1panel/apps/openresty/openresty/log/access.log", "/opt/1panel/log/access.log"]:
            if os.path.exists(global_p) and global_p not in seen_paths:
                seen_paths.add(global_p)
                files.append((global_p, "__DIRECT_IP__"))

        # 3. 标准系统 Nginx 路径
        for p in glob.glob("/var/log/nginx/*access*.log"):
            if os.path.exists(p) and p not in seen_paths:
                seen_paths.add(p)
                bname = os.path.basename(p).replace(".access.log", "").replace("access.log", "").replace(".log", "")
                domain = bname if bname and bname != "nginx" else "__DIRECT_IP__"
                files.append((p, domain))

        for p in glob.glob("/www/server/nginx/logs/*access*.log"):
            if os.path.exists(p) and p not in seen_paths:
                seen_paths.add(p)
                files.append((p, "BT-Nginx"))

        return files

    def _collector_loop(self):
        log_regex = re.compile(
            r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+"(?P<request>[^"]*)"\s+(?P<status>\d+)\s+\S+(?:\s+"(?P<ref>[^"]*)"\s+"(?P<ua>[^"]*)")?(?:\s+"(?P<xff>[^"]*)")?'
        )
        
        while self.running:
            try:
                log_targets = self._discover_log_files()
                new_records = []
                
                for filepath, default_domain in log_targets:
                    try:
                        if not os.path.exists(filepath):
                            continue
                        size = os.path.getsize(filepath)
                        
                        # 首次发现此文件：从末尾向前读取约 32KB（约 150 条最新记录）
                        if filepath not in self._file_offsets:
                            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                                if size > 32768:
                                    f.seek(size - 32768)
                                    f.readline()
                                lines = f.readlines()
                                self._file_offsets[filepath] = f.tell()
                        else:
                            last_pos = self._file_offsets[filepath]
                            if size < last_pos:
                                last_pos = 0
                            if size == last_pos:
                                continue
                            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                                f.seek(last_pos)
                                lines = f.readlines()
                                self._file_offsets[filepath] = f.tell()

                        for line in lines:
                            line = line.strip()
                            if not line:
                                continue
                            line_hash = (filepath, line)
                            if line_hash in self._seen_lines:
                                continue
                            self._seen_lines.add(line_hash)
                            if len(self._seen_lines) > 8000:
                                self._seen_lines.clear()

                            m = log_regex.match(line)
                            if not m:
                                continue
                            raw_ip = m.group("ip")
                            xff = (m.group("xff") or "").strip()

                            # 仅当直连来源 raw_ip 是回环/私网反代、已知 CDN 节点或显式配置的可信代理时，才解析 XFF
                            # 彻底杜绝直连公网场景下攻击者伪造 X-Forwarded-For 触发任意第三方 IP 封禁
                            client_ip = raw_ip
                            is_trusted_source = False
                            if raw_ip and is_infrastructure_or_cdn_ip(raw_ip):
                                is_trusted_source = True
                            elif raw_ip:
                                try:
                                    raw_obj = ipaddress.ip_address(raw_ip)
                                    if raw_obj.is_loopback or raw_obj.is_private:
                                        is_trusted_source = True
                                except Exception:
                                    pass
                            if not is_trusted_source and raw_ip:
                                try:
                                    trusted_proxies = load_config().get("trusted_proxies", []) or []
                                    if raw_ip in trusted_proxies:
                                        is_trusted_source = True
                                except Exception:
                                    pass

                            if is_trusted_source and xff and xff not in ("-", "null", "None"):
                                candidate_ips = [x.strip() for x in xff.split(",") if x.strip()]
                                for cand in reversed(candidate_ips):
                                    v_cand = validate_ip(cand)
                                    if v_cand and not is_infrastructure_or_cdn_ip(v_cand):
                                        client_ip = v_cand
                                        break
                                        
                            v_client = validate_ip(client_ip)
                            if not v_client or "/" in v_client:
                                continue
                            client_ip = v_client

                            time_str = m.group("time")
                            request = m.group("request") or ""
                            status = int(m.group("status") or 200)
                            ref = (m.group("ref") or "").strip()
                            ua = m.group("ua") or ""

                            # 域名解析：优先站点目录域名，若是全局/直连日志且 Referer 中包含完整 URL 则提取 Host
                            req_domain = default_domain
                            if (req_domain in ("__DIRECT_IP__", "纯IP直连", "全局反代", "Nginx主站", "")) and ref and (ref.startswith("http://") or ref.startswith("https://")):
                                try:
                                    extracted = ref.split("/")[2].split(":")[0]
                                    if extracted and not extracted.replace(".", "").isdigit():
                                        req_domain = extracted
                                except Exception:
                                    pass

                            if req_domain in ("__DIRECT_IP__", "纯IP直连", "全局反代", "Nginx主站", ""):
                                srv_ip = get_local_public_ip()
                                req_domain = srv_ip if srv_ip else "IP直连"

                            req_parts = request.split()
                            if len(req_parts) >= 2:
                                method = req_parts[0]
                                path = req_parts[1]
                            elif len(req_parts) == 1:
                                method = req_parts[0]
                                path = "/"
                            else:
                                method = "GET"
                                path = "/"

                            try:
                                raw_t = time_str.split()[0]
                                t_struct = time.strptime(raw_t, "%d/%b/%Y:%H:%M:%S")
                                ftime = time.strftime("%Y-%m-%d %H:%M:%S", t_struct)
                                ts = int(time.mktime(t_struct))
                            except Exception:
                                ftime = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
                                ts = int(time.time())

                            geo = _GEO_CACHE.get(client_ip) or resolve_ip_geo_local(client_ip) or {}
                            country = geo.get("country") or "公网节点"
                            region = geo.get("region", "")
                            city = geo.get("city", "")
                            isp = geo.get("isp", "")
                            new_records.append((client_ip, req_domain, method, path, status, ua, country, region, city, isp, ftime, ts))
                            try:
                                if not is_infrastructure_or_cdn_ip(client_ip):
                                    check_http_request_traps(client_ip, req_domain, method, path, status, ua)
                            except Exception:
                                pass
                    except Exception:
                        pass

                if len(self._file_offsets) > 256:
                    active_paths = {fp for fp, _ in log_targets}
                    self._file_offsets = {fp: off for fp, off in self._file_offsets.items() if fp in active_paths}

                if new_records:
                    try:
                        with closing(get_db()) as conn:
                            c = conn.cursor()
                            c.executemany("""
                            INSERT INTO access_logs (ip, domain, method, path, status_code, user_agent, country, region, city, isp, access_time, timestamp)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """, new_records)
                            conn.commit()
                    except Exception:
                        pass

            except Exception:
                pass
            time.sleep(2)

def config_watcher_loop():
    """实时监听 config.json 文件变更，动态热重载蜜罐监听套接字并自动执行白名单内核自愈"""
    last_mtime = 0
    while True:
        try:
            if os.path.exists(CONFIG_PATH):
                mtime = os.path.getmtime(CONFIG_PATH)
                if last_mtime != 0 and mtime > last_mtime:
                    print("[ConfigWatcher] 检测到 config.json 变更，正在动态热重载蜜罐监听与内核白名单自愈...")
                    trap_instance.reload()
                    auto_heal_whitelist_ips()
                last_mtime = mtime
        except Exception:
            pass
        time.sleep(2)

trap_instance = TrapServer()
sniffer_instance = GlobalPortSniffer()
site_collector_instance = SiteLogCollector()

if __name__ == "__main__":
    init_db()
    _ensure_batch_log_worker()
    init_firewall_ipset()
    trap_instance.start()
    sniffer_instance.start()
    site_collector_instance.start()
    _EXECUTOR.submit(cleanup_loop)
    _EXECUTOR.submit(config_watcher_loop)
    while True:
        time.sleep(3600)
