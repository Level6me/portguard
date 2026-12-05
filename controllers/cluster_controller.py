# -*- coding: utf-8 -*-
from contextlib import closing
import json
import threading
import time
import socket
import ipaddress
import urllib.request
import urllib.error
from urllib.parse import parse_qs, urlparse
from sentry_daemon import (
    get_db, load_config, save_config, normalize_cluster_node,
    verify_cluster_token, generate_cluster_token, resolve_ip_geo,
    resolve_ip_geo_local, ban_ip_firewall, batch_ban_ip_firewall, unban_ip_core,
    broadcast_cluster_ban, broadcast_cluster_unban, broadcast_cluster_whitelist,
    sync_cluster_mesh_state, get_hidden_ips_set, validate_ip, ip_in_whitelist,
    validate_cluster_target, resolve_and_validate_target, calc_body_hash, _EXECUTOR,
    safe_cluster_urlopen, generate_cluster_response_token, verify_cluster_response_token,
    parse_cluster_host_port, format_http_target_url, format_host_header, verify_cluster_response_strictly,
    auto_heal_whitelist_ips
)
from controllers.base import invalidate_blacklist_cache
from core.db import normalize_whitelist_item, resolve_synced_whitelist_source_node
import re

_CLUSTER_SERVER_SYNC_LOCK = threading.Lock()


def handle_cluster_nodes(req, parsed):
    cfg = load_config()
    cluster_cfg = cfg.get("cluster_sync", {})
    nodes = cluster_cfg.get("cluster_nodes", [])
    norm_nodes = []
    for raw in nodes:
        n = normalize_cluster_node(raw)
        if n and n.get("ip"):
            if not n.get("country") or n.get("country") in ("分析中...", ""):
                geo = resolve_ip_geo(n["ip"])
                n["country"] = f"{geo.get('country', '')} {geo.get('city', '')}".strip() or "公网节点"
            norm_nodes.append(n)
    secret = cluster_cfg.get("cluster_secret", "").strip()
    # 脱敏处理：不向前端明文暴露密钥，仅返回掩码及配置状态
    masked_secret = ("*" * len(secret)) if secret else ""
    req._send_json({
        "enabled": bool(cluster_cfg.get("enabled", False)),
        "port": int(cluster_cfg.get("port", 9098) or 9098),
        "cluster_secret": masked_secret,
        "cluster_secret_configured": bool(secret),
        "nodes": norm_nodes
    })
    return


def handle_cluster_sync_unban(req, parsed, req_data):
    token = req.headers.get("X-Cluster-Token", "").strip()
    cfg = load_config()
    cluster_cfg = cfg.get("cluster_sync", {})
    if not cluster_cfg.get("enabled", False):
        req._send_json({"success": False, "msg": "本节点集群协同功能未开启"}, status=403)
        return
    secret = cluster_cfg.get("cluster_secret", "").strip()

    ip = req_data.get("ip", "").strip()
    raw_body = getattr(req, "raw_body", None) or (json.dumps(req_data, ensure_ascii=False).encode('utf-8') if req_data else b"")
    if not verify_cluster_token(f"unban_{ip}", token, secret, body=raw_body):
        req._send_json({"success": False, "msg": "集群鉴权签名无效"}, status=403)
        return

    valid_ip = validate_ip(ip)
    if not valid_ip:
        req._send_json({"success": False, "msg": "IP格式不合法"}, status=400)
        return
    source_node = req_data.get("source_node", "协同节点").strip()
    unban_ip_core(valid_ip, status_event="UNBANNED", source_node=f"集群解封({source_node})")
    invalidate_blacklist_cache()
    req._send_json({"success": True, "msg": f"已协同解封: {valid_ip}"})
    return



def handle_cluster_sync_state_exchange(req, parsed, req_data):
    token = req.headers.get("X-Cluster-Token", "").strip()
    cfg = load_config()
    cluster_cfg = cfg.get("cluster_sync", {})
    if not cluster_cfg.get("enabled", False):
        req._send_json({"success": False, "msg": "本节点集群协同功能未开启"}, status=403)
        return
    secret = cluster_cfg.get("cluster_secret", "").strip()
    raw_body = getattr(req, "raw_body", None) or (json.dumps(req_data, ensure_ascii=False).encode('utf-8') if req_data else b"")
    if not verify_cluster_token("sync_state_exchange", token, secret, body=raw_body):
        req._send_json({"success": False, "msg": "集群鉴权签名无效"}, status=403)
        return

    if not _CLUSTER_SERVER_SYNC_LOCK.acquire(blocking=False):
        req._send_json({
            "success": True,
            "msg": "集群状态对齐正在进行中，已自动合并防并发",
            "added_bans": 0,
            "added_whites": 0,
            "remote_blacklist": [],
            "remote_unbanned": [],
            "remote_whitelist": []
        })
        return

    try:
        source_node = req_data.get("source_node", "远程节点").strip()
        remote_bans = req_data.get("blacklist", [])
        remote_unbanned = req_data.get("unbanned_list", [])
        remote_whites = req_data.get("whitelist", [])

        with closing(get_db()) as conn:
            c = conn.cursor()
            c.execute("CREATE TABLE IF NOT EXISTS unbanned_ips (ip TEXT PRIMARY KEY, unban_time TEXT, timestamp INTEGER, source_node TEXT)")
            c.execute("SELECT ip, reason, country, level, ban_time, timestamp, ban_expire, source_node FROM blacklist")
            local_rows = c.fetchall()
            local_bans_map = {r[0]: {"ip": r[0], "reason": r[1], "country": r[2], "level": r[3], "ban_time": r[4], "timestamp": r[5], "ban_expire": r[6], "source_node": r[7]} for r in local_rows}
            c.execute("SELECT ip, unban_time, timestamp, source_node FROM unbanned_ips")
            local_unbanned_rows = c.fetchall()
            local_unbanned_map = {r[0]: int(r[2] or 0) for r in local_unbanned_rows if r[0]}

        # 1. 优先对齐远端发来的解封墓碑（拒绝伪造未来时间戳）
        now_guard_ts = int(time.time())
        unbanned_any = False
        for ru in remote_unbanned:
            ru_ip = validate_ip(ru.get("ip", ""))
            ru_ts = int(ru.get("timestamp", 0) or 0)
            if ru_ip and ru_ts <= now_guard_ts + 120:
                if ru_ip in local_bans_map:
                    local_ban_ts = int(local_bans_map[ru_ip].get("timestamp", 0) or 0)
                    if ru_ts >= local_ban_ts:
                        unban_ip_core(ru_ip, status_event="UNBANNED", source_node=f"集群同步({source_node})")
                        unbanned_any = True
                local_unbanned_map[ru_ip] = ru_ts

        # 2. 吸纳对方有而本地没有的黑名单 (比对解封墓碑，批量下发)
        added_bans = 0
        now_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
        now_ts = int(time.time())
        new_ban_ips = []
        new_db_rows = []

        for rb in remote_bans:
            rb_ip = validate_ip(rb.get("ip", ""))
            if not rb_ip or ip_in_whitelist(rb_ip):
                continue
            rb_ts = int(rb.get("timestamp", 0) or 0)
            local_unban_ts = local_unbanned_map.get(rb_ip)
            if local_unban_ts is not None and local_unban_ts >= rb_ts:
                continue

            if rb_ip not in local_bans_map:
                new_ban_ips.append(rb_ip)
                src = rb.get("source_node", source_node)
                geo_country = rb.get("country")
                if not geo_country or geo_country in ("集群联防", "未知地域", "公网节点", ""):
                    geo = resolve_ip_geo_local(rb_ip) or {}
                    geo_country = geo.get("country") or "公网探测"

                new_db_rows.append((
                    rb_ip, rb.get("reason", f"[{source_node}对齐] 威胁同步"), geo_country,
                    rb.get("level", "极高危"), rb.get("ban_time", now_str),
                    rb.get("timestamp", rb_ts or now_ts), rb.get("ban_expire"), f"集群 ({src})"
                ))
                if len(new_ban_ips) <= 20 and geo_country == "公网探测":
                    _EXECUTOR.submit(resolve_ip_geo, rb_ip)
                added_bans += 1

        if new_ban_ips:
            if not cfg.get("defense_paused", False):
                batch_ban_ip_firewall(new_ban_ips, cfg=cfg)
            with closing(get_db()) as conn:
                c = conn.cursor()
                c.executemany("""
                INSERT OR REPLACE INTO blacklist (ip, reason, country, level, ban_time, timestamp, ban_expire, source_node)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, new_db_rows)
                c.executemany("DELETE FROM unbanned_ips WHERE ip = ?", [(ip,) for ip in new_ban_ips])
                conn.commit()

        if added_bans > 0 or unbanned_any:
            invalidate_blacklist_cache()

        # 3. 合并白名单
        local_node = cfg.get("node_name", "本机") or "本机"
        whitelist = cfg.get("whitelist", [])
        w_map = {}
        for w in whitelist:
            nw = normalize_whitelist_item(w, default_node=local_node)
            if nw.get("ip"):
                w_map[nw["ip"]] = nw
        added_whites = 0
        for rw in remote_whites:
            rw_ip = validate_ip(rw.get("ip") if isinstance(rw, dict) else rw)
            if not rw_ip:
                continue
            unban_ip_core(rw_ip, status_event="WHITELIST")
            rw_rem = rw.get("remark", "集群对齐白名单") if isinstance(rw, dict) else "集群对齐白名单"
            rw_src = resolve_synced_whitelist_source_node(rw, source_node)
            if rw_ip not in w_map:
                w_map[rw_ip] = {"ip": rw_ip, "remark": rw_rem, "source_node": rw_src}
                added_whites += 1
        if added_whites > 0:
            cfg["whitelist"] = list(w_map.values())
            save_config(cfg)
            auto_heal_whitelist_ips(cfg["whitelist"])

        # 返回本地独有的黑名单、最近 48h 解封墓碑与白名单给发起端
        remote_ban_ips = {rb.get("ip") for rb in remote_bans if rb.get("ip")}
        missing_for_remote_bans = [b for ip_k, b in local_bans_map.items() if ip_k not in remote_ban_ips and ip_k not in local_unbanned_map]

        remote_white_ips = {(w.get("ip") if isinstance(w, dict) else w) for w in remote_whites if (w.get("ip") if isinstance(w, dict) else w)}
        missing_for_remote_whites = [w for ip_k, w in w_map.items() if ip_k not in remote_white_ips]

        cutoff_unban_ts = now_ts - (48 * 3600)
        local_unbanned_resp = [
            {"ip": r[0], "unban_time": r[1], "timestamp": r[2], "source_node": r[3]}
            for r in local_unbanned_rows if r[0] and (int(r[2] or 0) >= cutoff_unban_ts)
        ]

        req._send_json({
            "success": True,
            "added_bans": added_bans,
            "added_whites": added_whites,
            "remote_blacklist": missing_for_remote_bans,
            "remote_unbanned": local_unbanned_resp,
            "remote_whitelist": missing_for_remote_whites
        })
        return
    finally:
        _CLUSTER_SERVER_SYNC_LOCK.release()


def handle_cluster_sync_all_mesh(req, parsed, req_data=None):
    res = sync_cluster_mesh_state()
    req._send_json(res)
    return

def handle_cluster_sync_ban(req, parsed, req_data):
    token = req.headers.get("X-Cluster-Token", "").strip()
    cfg = load_config()
    cluster_cfg = cfg.get("cluster_sync", {})
    if not cluster_cfg.get("enabled", False):
        req._send_json({"success": False, "msg": "本节点集群协同功能未开启"}, status=403)
        return
    secret = cluster_cfg.get("cluster_secret", "").strip()

    ip = req_data.get("ip", "").strip()
    reason = req_data.get("reason", "集群威胁同步").strip()
    level = req_data.get("level", "极高危").strip()
    source_node = req_data.get("source_node", "远程探针").strip()

    raw_body = getattr(req, "raw_body", None) or (json.dumps(req_data, ensure_ascii=False).encode('utf-8') if req_data else b"")
    if not verify_cluster_token(ip, token, secret, body=raw_body):
        req._send_json({"success": False, "msg": "集群鉴权签名无效"}, status=403)
        return

    valid_ip = validate_ip(ip)
    if not valid_ip:
        req._send_json({"success": False, "msg": "IP格式不合法"}, status=400)
        return
    ip = valid_ip

    if ip_in_whitelist(ip):
        req._send_json({"success": True, "msg": "本地白名单已忽略"})
        return

    now_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
    now_ts = int(time.time())
    auto_clean_days = int(cfg.get("auto_clean_days", 30) or 30)
    expire_secs = auto_clean_days * 86400 if auto_clean_days > 0 else None
    ban_expire = now_ts + expire_secs if expire_secs else None

    if not cfg.get("defense_paused", False):
        ban_ip_firewall(ip, expire_seconds=expire_secs, cfg=cfg)

    geo_country = req_data.get("country") or ""
    geo_region = req_data.get("region") or ""
    geo_city = req_data.get("city") or ""
    geo_isp = req_data.get("isp") or ""

    if not geo_country or geo_country in ("集群联防", "公网节点", "未知地域", ""):
        geo = resolve_ip_geo_local(ip) or {}
        geo_country = geo.get("country") or "公网探测"
        geo_region = geo.get("region") or ""
        geo_city = geo.get("city") or ""
        geo_isp = geo.get("isp") or ""

    synced_port = int(req_data.get("port") or 443)
    synced_proto = str(req_data.get("proto") or "TCP").upper()
    synced_category = req_data.get("category") or "mesh"

    with closing(get_db()) as conn:
        c = conn.cursor()
        c.execute("DELETE FROM unbanned_ips WHERE ip = ?", (ip,))
        c.execute("""
        INSERT OR REPLACE INTO blacklist (ip, reason, country, level, ban_time, timestamp, ban_expire, source_node)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (ip, f"[{source_node}联防] {reason}", geo_country, level, now_str, now_ts, ban_expire, f"集群 ({source_node})"))
        c.execute("""
        INSERT INTO events (ip, port, proto, port_name, category, level, country, region, city, isp, attack_time, timestamp, status)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'BANNED')
        """, (ip, synced_port, synced_proto, f"[{source_node}联防] {reason}", synced_category, level, geo_country, geo_region, geo_city, geo_isp, now_str, now_ts))
        conn.commit()

    import core.firewall as _fw_mod
    with _fw_mod._BLACKLIST_IPS_LOCK:
        _fw_mod._BLACKLIST_IPS_CACHE = _fw_mod._BLACKLIST_IPS_CACHE | {ip}
    invalidate_blacklist_cache()

    if "/" not in ip:
        _EXECUTOR.submit(resolve_ip_geo, ip)
    req._send_json({"success": True, "msg": f"已完成集群同步封禁: {ip}"})
    return



def handle_cluster_sync_whitelist(req, parsed, req_data):
    token = req.headers.get("X-Cluster-Token", "").strip()
    cfg = load_config()
    cluster_cfg = cfg.get("cluster_sync", {})
    if not cluster_cfg.get("enabled", False):
        req._send_json({"success": False, "msg": "本节点集群协同功能未开启"}, status=403)
        return
    secret = cluster_cfg.get("cluster_secret", "").strip()

    action = req_data.get("action", "add").strip()
    data = req_data.get("data")
    remark = req_data.get("remark", "集群协同白名单").strip()
    source_node = req_data.get("source_node", "远程节点").strip()

    sign_target = f"whitelist_{action}"
    raw_body = getattr(req, "raw_body", None) or (json.dumps(req_data, ensure_ascii=False).encode('utf-8') if req_data else b"")
    if not verify_cluster_token(sign_target, token, secret, body=raw_body):
        req._send_json({"success": False, "msg": "集群鉴权签名无效"}, status=403)
        return

    whitelist = cfg.get("whitelist", [])

    if action == "add":
        ip = str(data or "").strip()
        valid_ip = validate_ip(ip)
        if not valid_ip:
            req._send_json({"success": False, "msg": "IP 格式不合法"}, status=400)
            return
        ip = valid_ip
        unban_ip_core(ip, status_event="WHITELIST")
        if not any(w.get("ip") == ip if isinstance(w, dict) else w == ip for w in whitelist):
            node_remark = f"[{source_node}联防] {remark}" if not str(remark).startswith(f"[{source_node}") else remark
            whitelist.append({"ip": ip, "remark": node_remark, "source_node": f"集群 ({source_node})"})
            cfg["whitelist"] = whitelist
            save_config(cfg)
        auto_heal_whitelist_ips(cfg.get("whitelist", []))
        req._send_json({"success": True, "msg": f"已成功同步添加白名单: {ip}"})
        return

    elif action == "delete":
        ip = str(data or "").strip()
        from core.firewall import is_infrastructure_or_cdn_ip, get_default_gateway, get_active_ssh_client_ips
        if is_infrastructure_or_cdn_ip(ip) or ip == get_default_gateway() or ip in get_active_ssh_client_ips():
            req._send_json({"success": False, "msg": f"拒绝同步删除本地关键防自锁白名单: {ip}"}, status=403)
            return
        whitelist = [w for w in whitelist if (w.get("ip") if isinstance(w, dict) else w) != ip]
        cfg["whitelist"] = whitelist
        save_config(cfg)
        auto_heal_whitelist_ips(whitelist)
        req._send_json({"success": True, "msg": f"已成功同步移除白名单: {ip}"})
        return

    elif action in ("batch_add", "sync_all"):
        items = data if isinstance(data, list) else []
        updated_cnt = 0
        local_node = cfg.get("node_name", "本机") or "本机"
        current_map = {}
        for w in whitelist:
            nw = normalize_whitelist_item(w, default_node=local_node)
            if nw.get("ip"):
                current_map[nw["ip"]] = nw

        for it in items:
            if isinstance(it, dict):
                it_ip = str(it.get("ip", "")).strip()
                it_rem = str(it.get("remark", remark)).strip()
            else:
                it_ip = str(it).strip()
                it_rem = remark
            v_ip = validate_ip(it_ip)
            if not v_ip:
                continue
            unban_ip_core(v_ip, status_event="WHITELIST")
            node_rem = f"[{source_node}联防] {it_rem}" if not it_rem.startswith(f"[{source_node}") else it_rem
            if v_ip not in current_map:
                it_src = resolve_synced_whitelist_source_node(it, source_node)
                current_map[v_ip] = {"ip": v_ip, "remark": node_rem, "source_node": it_src}
                updated_cnt += 1

        cfg["whitelist"] = list(current_map.values())
        save_config(cfg)
        auto_heal_whitelist_ips(cfg["whitelist"])
        req._send_json({"success": True, "msg": f"已批量同步 {updated_cnt} 条协同白名单", "count": updated_cnt})
        return

    req._send_json({"success": False, "msg": "未知的白名单同步操作"}, status=400)
    return



def handle_cluster_sync_all_whitelist(req, parsed, req_data):
    cfg = load_config()
    cluster_cfg = cfg.get("cluster_sync", {})
    if not cluster_cfg.get("enabled", False):
        req._send_json({"success": False, "msg": "集群联防协同功能未开启"}, status=400)
        return
    nodes = cluster_cfg.get("cluster_nodes", [])
    if not nodes:
        req._send_json({"success": False, "msg": "当前未配置任何集群协同节点"}, status=400)
        return
    whitelist = cfg.get("whitelist", [])
    broadcast_cluster_whitelist("sync_all", whitelist, "全网协同全量同步")
    req._send_json({"success": True, "msg": f"已向 {len(nodes)} 个集群节点广播全量白名单 (共 {len(whitelist)} 条规则)"})
    return



def handle_cluster_ping(req, parsed, req_data=None):
    token = req.headers.get("X-Cluster-Token", "").strip()
    cfg = load_config()
    cluster_cfg = cfg.get("cluster_sync", {})
    secret = cluster_cfg.get("cluster_secret", "").strip()
    raw_body = getattr(req, "raw_body", None) or (json.dumps(req_data, ensure_ascii=False).encode('utf-8') if req_data else b"")
    if not secret or not verify_cluster_token("ping", token, secret, body=raw_body):
        req._send_json({"success": False, "msg": "集群鉴权密钥无效或未配置"}, status=403)
        return
    req._send_json({
        "success": True,
        "node_name": cfg.get("node_name", "远程节点"),
        "version": "2.0.0"
    })
    return



def handle_cluster_test_node(req, parsed, req_data):
    node_url = req_data.get("node_url", "").strip().rstrip("/")
    secret = req_data.get("secret", "").strip()
    if not node_url:
        req._send_json({"success": False, "msg": "节点地址不能为空"}, status=400)
        return
    if not secret:
        req._send_json({"success": False, "msg": "通信密钥不能为空"}, status=400)
        return

    # SSRF 及 DNS Rebinding 安全防御校验，全面支持 IPv4/IPv6/域名与协议解析
    try:
        scheme = "https" if node_url.startswith("https://") else "http"
        host_part, port_val = parse_cluster_host_port(node_url, default_port=(443 if scheme == "https" else 80))
        if not host_part:
            req._send_json({"success": False, "msg": "节点地址格式错误"}, status=400)
            return

        ok, target_ip, err_msg = resolve_and_validate_target(host_part, port_val)
        if not ok:
            req._send_json({"success": False, "msg": err_msg}, status=403)
            return
    except Exception as ex:
        req._send_json({"success": False, "msg": f"节点地址解析异常: {ex}"}, status=400)
        return

    ping_payload = b"{}"
    token = generate_cluster_token("ping", secret, body=ping_payload)
    t0 = time.time()
    try:
        target = format_http_target_url(target_ip, port_val, "/api/cluster/ping")
        if scheme == "https":
            target = target.replace("http://", "https://", 1)
        http_req = urllib.request.Request(target, data=ping_payload, headers={
            "Content-Type": "application/json",
            "X-Cluster-Token": token,
            "User-Agent": "PortGuardMesh/2.0",
            "Host": format_host_header(host_part, port_val)
        })
        with safe_cluster_urlopen(http_req, timeout=3.0) as resp:
            is_valid, resp_bytes, err_v = verify_cluster_response_strictly(resp, secret, token)
            if not is_valid:
                req._send_json({"success": False, "msg": f"响应验签失败: {err_v}"}, status=403)
                return
            res_data = json.loads(resp_bytes.decode('utf-8'))
            latency = int((time.time() - t0) * 1000)
            if res_data.get("success"):
                req._send_json({
                    "success": True,
                    "node_name": res_data.get("node_name", "远程节点"),
                    "latency_ms": latency,
                    "msg": f"连接成功！节点响应正常 (延迟 {latency}ms)"
                })
            else:
                req._send_json({
                    "success": False,
                    "msg": res_data.get("msg", "鉴权失败")
                })
    except urllib.error.HTTPError as e:
        req._send_json({"success": False, "msg": f"HTTP {e.code}: 鉴权失败或密钥不一致"})
    except Exception as e:
        req._send_json({"success": False, "msg": f"连接超时或无法访问 ({e})"})
    return



def handle_cluster_nodes_add(req, parsed, req_data):
    raw_input = str(req_data.get("ip", "")).strip()
    try:
        default_p = int(req_data.get("port", 9099) or 9099)
    except (ValueError, TypeError):
        default_p = 9099

    ip_raw, port = parse_cluster_host_port(raw_input, default_port=default_p)
    if "port" in req_data and req_data.get("port") is not None:
        try:
            port = int(req_data["port"])
        except (ValueError, TypeError):
            pass
    remark = str(req_data.get("remark", "")).strip()

    if not ip_raw:
        req._send_json({"success": False, "msg": "节点 IP 或域名不能为空"}, status=400)
        return

    if not (1 <= port <= 65535):
        req._send_json({"success": False, "msg": "节点端口必须在 1 到 65535 之间"}, status=400)
        return

    # SSRF 安全防御校验：禁止回环、云元数据、内网保留等危险地址
    ok, clean_host, err_msg = validate_cluster_target(ip_raw)
    if not ok:
        req._send_json({"success": False, "msg": err_msg}, status=400)
        return
    ip_raw = clean_host

    cfg = load_config()
    cluster_cfg = cfg.get("cluster_sync", {})
    if "cluster_nodes" not in cluster_cfg or not isinstance(cluster_cfg["cluster_nodes"], list):
        cluster_cfg["cluster_nodes"] = []

    geo = resolve_ip_geo(ip_raw)
    country_str = f"{geo.get('country', '')} {geo.get('city', '')}".strip() or "公网节点"

    # 初始连通性快速探测与响应签名双向校验
    secret = cluster_cfg.get("cluster_secret", "").strip()
    status = "unknown"
    latency_ms = 0
    if secret:
        ok_res, target_ip, _ = resolve_and_validate_target(ip_raw, port)
        if ok_res:
            ping_payload = b"{}"
            token = generate_cluster_token("ping", secret, body=ping_payload)
            try:
                target = format_http_target_url(target_ip, port, "/api/cluster/ping")
                http_req = urllib.request.Request(target, data=ping_payload, headers={
                    "Content-Type": "application/json",
                    "X-Cluster-Token": token,
                    "User-Agent": "PortGuardMesh/2.0",
                    "Host": format_host_header(ip_raw, port)
                })
                t0 = time.time()
                with safe_cluster_urlopen(http_req, timeout=2.5) as resp:
                    is_valid, resp_bytes, _ = verify_cluster_response_strictly(resp, secret, token)
                    if is_valid:
                        res_data = json.loads(resp_bytes.decode('utf-8'))
                        if res_data.get("success"):
                            status = "online"
                            latency_ms = int((time.time() - t0) * 1000)
                            if not remark and res_data.get("node_name"):
                                remark = res_data.get("node_name")
                        else:
                            status = "offline"
                    else:
                        status = "offline"
            except Exception:
                status = "offline"
        else:
            status = "offline"

    node_obj = {
        "ip": ip_raw,
        "port": port,
        "remark": remark or f"协同节点 ({ip_raw})",
        "country": country_str,
        "status": status,
        "latency_ms": latency_ms,
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S")
    }

    # 查重更新或追加
    updated = False
    new_list = []
    for ex in cluster_cfg["cluster_nodes"]:
        norm_ex = normalize_cluster_node(ex)
        if norm_ex and norm_ex["ip"] == ip_raw and norm_ex["port"] == port:
            new_list.append(node_obj)
            updated = True
        elif norm_ex:
            new_list.append(norm_ex)
    if not updated:
        new_list.append(node_obj)

    cluster_cfg["cluster_nodes"] = new_list
    cfg["cluster_sync"] = cluster_cfg
    save_config(cfg)
    try:
        from core.poster_notify import notify_cluster as poster_notify_cluster
        poster_notify_cluster("协同节点变更", f"{ip_raw}:{port} · {remark or '新增/更新'}")
    except Exception:
        pass
    req._send_json({
        "success": True, 
        "msg": f"协同节点 {ip_raw}:{port} 已成功添加！" if not updated else f"协同节点 {ip_raw}:{port} 配置已更新！",
        "node": node_obj,
        "nodes": new_list
    })
    return



def handle_cluster_nodes_delete(req, parsed, req_data):
    raw_ip = str(req_data.get("ip", "")).strip()
    try:
        default_p = int(req_data.get("port", 9099) or 9099)
    except (ValueError, TypeError):
        default_p = 9099
    ip_raw, parsed_port = parse_cluster_host_port(raw_ip, default_port=default_p)
    port = int(req_data.get("port", parsed_port) or parsed_port)
    cfg = load_config()
    cluster_cfg = cfg.get("cluster_sync", {})
    existing = cluster_cfg.get("cluster_nodes", [])
    new_list = []
    for ex in existing:
        norm_ex = normalize_cluster_node(ex)
        if norm_ex and norm_ex["ip"] == ip_raw and (port == 0 or norm_ex["port"] == port):
            continue
        elif norm_ex:
            new_list.append(norm_ex)
    cluster_cfg["cluster_nodes"] = new_list
    cfg["cluster_sync"] = cluster_cfg
    save_config(cfg)
    try:
        from core.poster_notify import notify_cluster as poster_notify_cluster
        poster_notify_cluster("协同节点移除", ip_raw)
    except Exception:
        pass
    req._send_json({"success": True, "msg": f"协同节点 {ip_raw} 已成功移除", "nodes": new_list})
    return



def handle_cluster_nodes_update_remark(req, parsed, req_data):
    raw_ip = str(req_data.get("ip", "")).strip()
    try:
        default_p = int(req_data.get("port", 9098) or 9098)
    except (ValueError, TypeError):
        default_p = 9098
    ip_raw, parsed_port = parse_cluster_host_port(raw_ip, default_port=default_p)
    port = int(req_data.get("port", parsed_port) or parsed_port)
    new_remark = str(req_data.get("remark", "")).strip()
    if not new_remark:
        req._send_json({"success": False, "msg": "节点备注名称不能为空"}, 400)
        return

    cfg = load_config()
    cluster_cfg = cfg.get("cluster_sync", {})
    existing = cluster_cfg.get("cluster_nodes", [])
    updated = False
    for ex in existing:
        if isinstance(ex, dict) and ex.get("ip") == ip_raw and int(ex.get("port", 9098)) == port:
            ex["remark"] = new_remark
            updated = True
    if updated:
        cluster_cfg["cluster_nodes"] = existing
        cfg["cluster_sync"] = cluster_cfg
        save_config(cfg)
        req._send_json({"success": True, "msg": f"节点 {ip_raw}:{port} 备注已更新为: {new_remark}", "nodes": existing})
    else:
        req._send_json({"success": False, "msg": "未找到匹配的协同节点"}, 404)
    return



def handle_cluster_nodes_test_all(req, parsed, req_data):
    cfg = load_config()
    cluster_cfg = cfg.get("cluster_sync", {})
    secret = cluster_cfg.get("cluster_secret", "").strip()
    existing = cluster_cfg.get("cluster_nodes", [])

    updated_nodes = []
    for ex in existing:
        node = normalize_cluster_node(ex)
        if not node or not node.get("ip"):
            continue
        ip_addr = node["ip"]
        port_num = node.get("port", 9099)

        if not secret:
            node["status"] = "offline"
            node["latency_ms"] = 0
            updated_nodes.append(node)
            continue

        ok_res, target_ip, _ = resolve_and_validate_target(ip_addr, port_num)
        if not ok_res:
            node["status"] = "offline"
            node["latency_ms"] = 0
            updated_nodes.append(node)
            continue

        ping_payload = b"{}"
        token = generate_cluster_token("ping", secret, body=ping_payload)
        try:
            target = format_http_target_url(target_ip, port_num, "/api/cluster/ping")
            http_req = urllib.request.Request(target, data=ping_payload, headers={
                "Content-Type": "application/json",
                "X-Cluster-Token": token,
                "User-Agent": "PortGuardMesh/2.0",
                "Host": format_host_header(ip_addr, port_num)
            })
            t0 = time.time()
            with safe_cluster_urlopen(http_req, timeout=2.5) as resp:
                is_valid, resp_bytes, _ = verify_cluster_response_strictly(resp, secret, token)
                if is_valid:
                    res_data = json.loads(resp_bytes.decode('utf-8'))
                    if res_data.get("success"):
                        node["status"] = "online"
                        node["latency_ms"] = int((time.time() - t0) * 1000)
                    else:
                        node["status"] = "offline"
                else:
                    node["status"] = "offline"
        except Exception:
            node["status"] = "offline"

        if not node.get("country") or node.get("country") in ("分析中...", ""):
            geo = resolve_ip_geo(ip_addr)
            node["country"] = f"{geo.get('country', '')} {geo.get('city', '')}".strip() or "公网节点"

        updated_nodes.append(node)

    cluster_cfg["cluster_nodes"] = updated_nodes
    cfg["cluster_sync"] = cluster_cfg
    save_config(cfg)
    req._send_json({"success": True, "nodes": updated_nodes})
    return



def handle_cluster_nodes_test_single(req, parsed, req_data):
    raw_input = str(req_data.get("ip", "")).strip()
    try:
        default_port = int(req_data.get("port", 9099) or 9099)
    except (ValueError, TypeError):
        default_port = 9099

    ip_raw, port = parse_cluster_host_port(raw_input, default_port=default_port)
    if "port" in req_data and req_data.get("port") is not None:
        try:
            port = int(req_data["port"])
        except (ValueError, TypeError):
            pass

    if not (1 <= port <= 65535):
        req._send_json({"success": False, "msg": "非法的端口范围 (1-65535)"}, status=400)
        return

    # SSRF 安全防御校验：禁止回环、云元数据、内网保留等危险地址
    ok, clean_host, err_msg = validate_cluster_target(ip_raw)
    if not ok:
        req._send_json({"success": False, "msg": err_msg}, status=400)
        return
    ip_raw = clean_host

    cfg = load_config()
    cluster_cfg = cfg.get("cluster_sync", {})
    secret = cluster_cfg.get("cluster_secret", "").strip()

    status = "offline"
    latency_ms = 0
    node_name = "远程节点"

    if secret:
        ok_res, target_ip, _ = resolve_and_validate_target(ip_raw, port)
        if ok_res:
            ping_payload = b"{}"
            token = generate_cluster_token("ping", secret, body=ping_payload)
            try:
                target = format_http_target_url(target_ip, port, "/api/cluster/ping")
                http_req = urllib.request.Request(target, data=ping_payload, headers={
                    "Content-Type": "application/json",
                    "X-Cluster-Token": token,
                    "User-Agent": "PortGuardMesh/2.0",
                    "Host": format_host_header(ip_raw, port)
                })
                t0 = time.time()
                with safe_cluster_urlopen(http_req, timeout=3.0) as resp:
                    is_valid, resp_bytes, _ = verify_cluster_response_strictly(resp, secret, token)
                    if is_valid:
                        res_data = json.loads(resp_bytes.decode('utf-8'))
                        if res_data.get("success"):
                            status = "online"
                            latency_ms = int((time.time() - t0) * 1000)
                            node_name = res_data.get("node_name", "远程节点")
            except Exception:
                pass

    # 更新到配置
    for ex in cluster_cfg.get("cluster_nodes", []):
        if isinstance(ex, dict) and ex.get("ip") == ip_raw and int(ex.get("port", 9099)) == port:
            ex["status"] = status
            ex["latency_ms"] = latency_ms
    cfg["cluster_sync"] = cluster_cfg
    save_config(cfg)

    req._send_json({
        "success": (status == "online"),
        "status": status,
        "latency_ms": latency_ms,
        "node_name": node_name
    })
    return


