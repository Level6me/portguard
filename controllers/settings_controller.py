# -*- coding: utf-8 -*-
import hmac
import json
import threading
import time
from core.db import hash_admin_password, verify_admin_password, sanitize_config_for_export
from sentry_daemon import (
    load_config, save_config, get_config_snapshots, rollback_config_snapshot,
    check_c2_compromise_connections, trap_instance, sniffer_instance,
    site_collector_instance, init_firewall_ipset, flush_firewall_blocks,
    validate_cluster_target, normalize_cluster_node, auto_heal_whitelist_ips
)
from core.notify import send_test_feishu_message, is_feishu_ws_connected, reload_feishu_ws

def _safe_int(val, default_val, min_val=0, max_val=36500):
    try:
        v = int(val)
    except (ValueError, TypeError):
        v = default_val
    return max(min_val, min(max_val, v))

_LOGIN_FAIL_LOCK = threading.Lock()
_LOGIN_FAIL_TRACKER = {}  # ip -> {"fails": int, "first_ts": float, "lock_until": float}
_MAX_LOGIN_TRACK_IPS = 4096

def handle_settings_get(req, parsed):
    cfg = load_config()
    cluster_sync = cfg.get("cluster_sync", {
        "enabled": False,
        "cluster_secret": "",
        "cluster_nodes": []
    })
    if isinstance(cluster_sync, dict):
        cluster_sync = cluster_sync.copy()
        raw_secret = cluster_sync.get("cluster_secret", "").strip()
        cluster_sync["cluster_secret"] = ("*" * len(raw_secret)) if raw_secret else ""
        cluster_sync["cluster_secret_configured"] = bool(raw_secret)

    feishu_bot = cfg.get("feishu_bot", {
        "enabled": False,
        "bot_type": "app",
        "app_id": "",
        "app_secret": "",
        "receive_id": "",
        "receive_id_type": "chat_id",
        "use_ws": True,
        "webhook_url": "",
        "secret": "",
        "notify_new_listen_port": True,
        "notify_ban_ip": False
    })
    if isinstance(feishu_bot, dict):
        feishu_bot = feishu_bot.copy()
        raw_app_secret = feishu_bot.get("app_secret", "").strip()
        raw_secret = feishu_bot.get("secret", "").strip()
        feishu_bot["app_secret"] = ("*" * len(raw_app_secret)) if raw_app_secret else ""
        feishu_bot["secret"] = ("*" * len(raw_secret)) if raw_secret else ""
        feishu_bot["app_secret_configured"] = bool(raw_app_secret)
        feishu_bot["secret_configured"] = bool(raw_secret)
        feishu_bot["ws_connected"] = is_feishu_ws_connected()
        if "admin_open_ids" not in feishu_bot or not isinstance(feishu_bot["admin_open_ids"], list):
            feishu_bot["admin_open_ids"] = []

    poster_push = cfg.get("poster_push")
    if isinstance(poster_push, dict):
        poster_push = dict(poster_push)
        raw_key = str(poster_push.get("push_key") or "").strip()
        poster_push["push_key"] = ("*" * len(raw_key)) if raw_key else ""
        poster_push["push_key_configured"] = bool(raw_key)
    else:
        poster_push = {}

    req._send_json({
        "trap_threshold": int(cfg.get("trap_threshold", 2) or 2),
        "trap_window_seconds": int(cfg.get("trap_window_seconds", 30) or 30),
        "auto_clean_days": int(cfg.get("auto_clean_days", 30) if cfg.get("auto_clean_days") is not None else 30),
        "defense_mode": cfg.get("defense_mode", "standard"),
        "enable_port_scan_defense": bool(cfg.get("enable_port_scan_defense", True)),
        "port_scan_threshold": max(1, int(cfg.get("port_scan_threshold", 1) or 1)),
        "port_scan_window_seconds": int(cfg.get("port_scan_window_seconds", 15) or 15),
        "trap_all_ports": bool(cfg.get("trap_all_ports", False)),
        "trap_all_unopened_ports": bool(cfg.get("trap_all_unopened_ports", False)),
        "trap_business_ports": bool(cfg.get("trap_business_ports", False)),
        "ban_action_iptables": bool(cfg.get("ban_action_iptables", True)),
        "ban_action_blackhole": bool(cfg.get("ban_action_blackhole", True)),
        "enable_tarpit_delay": bool(cfg.get("enable_tarpit_delay", False)),
        "dynamic_honeypot_ports": bool(cfg.get("dynamic_honeypot_ports", True)),
        "auto_manage_listen_ports": bool(cfg.get("auto_manage_listen_ports", True)),
        "feishu_bot": feishu_bot,
        "poster_push": poster_push,
        "defense_paused": bool(cfg.get("defense_paused", False)),
        "node_name": str(cfg.get("node_name", "本机节点") or "本机节点"),
        "cluster_sync": cluster_sync,
        "web_port": int(cfg.get("web_port", 9099) or 9099),
        "auth_enabled": bool(cfg.get("auth_enabled", False)),
        "has_password": bool(str(cfg.get("admin_password", "")).strip())
    })
    return


def handle_config_snapshots(req, parsed):
    snaps = get_config_snapshots()
    req._send_json(snaps)
    return


def handle_config_backup(req, parsed):
    # 导出配置文件备份（默认脱敏所有明文密码、集群密钥与机器人 Secret，防凭证泄露）
    safe_cfg = sanitize_config_for_export(load_config())
    cfg_str = json.dumps(safe_cfg, indent=2, ensure_ascii=False).encode('utf-8')
    req.send_response(200)
    req.send_header('Content-Type', 'application/json; charset=utf-8')
    req.send_header('Content-Length', str(len(cfg_str)))
    req.send_header('Content-Disposition', f'attachment; filename="portguard_config_backup_{int(time.time())}.json"')
    req.end_headers()
    req.wfile.write(cfg_str)
    return


def handle_compromise_check(req, parsed):
    # C2 反向连线失陷检测
    alerts = check_c2_compromise_connections()
    if alerts:
        try:
            from core.poster_notify import notify_c2 as poster_notify_c2
            poster_notify_c2(alerts)
        except Exception:
            pass
    req._send_json({
        "status": "safe" if not alerts else "warning",
        "compromised_alerts": alerts,
        "check_time": time.strftime("%Y-%m-%d %H:%M:%S")
    })
    return


def handle_defense_toggle(req, parsed, req_data):
    cfg = load_config()
    action = req_data.get("action", "")
    if action == "pause":
        cfg["defense_paused"] = True
    elif action == "resume":
        cfg["defense_paused"] = False
    else:
        cfg["defense_paused"] = not bool(cfg.get("defense_paused", False))

    is_paused = cfg["defense_paused"]
    save_config(cfg)

    if is_paused:
        flush_firewall_blocks()
        msg = "PortGuard 防御拦截已暂停（系统进入观察模式，已排空防火墙与黑洞路由，Web控制台正常运行）。"
    else:
        init_firewall_ipset()
        msg = "PortGuard 防御拦截已恢复（安全防护与实时阻断已重新生效）。"

    try:
        from core.poster_notify import notify_ops as poster_notify_ops
        poster_notify_ops("防御状态变更", "已暂停防御拦截" if is_paused else "已恢复防御拦截")
    except Exception:
        pass

    req._send_json({"success": True, "paused": is_paused, "msg": msg})
    return



def handle_settings_post(req, parsed, req_data):
    cfg = load_config()
    poster_warning = ""
    if "node_name" in req_data:
        cfg["node_name"] = str(req_data["node_name"]).strip() or "本机节点"
    if "trap_threshold" in req_data:
        cfg["trap_threshold"] = _safe_int(req_data["trap_threshold"], 2, 1, 1000)
    if "trap_window_seconds" in req_data:
        cfg["trap_window_seconds"] = _safe_int(req_data["trap_window_seconds"], 30, 1, 86400)
    if "auto_clean_days" in req_data:
        cfg["auto_clean_days"] = _safe_int(req_data["auto_clean_days"], 30, 0, 3650)
    if "enable_port_scan_defense" in req_data:
        cfg["enable_port_scan_defense"] = bool(req_data["enable_port_scan_defense"])
    if "port_scan_threshold" in req_data:
        cfg["port_scan_threshold"] = _safe_int(req_data["port_scan_threshold"], 1, 1, 1000)
    if "port_scan_window_seconds" in req_data:
        cfg["port_scan_window_seconds"] = _safe_int(req_data["port_scan_window_seconds"], 15, 1, 86400)
    if "ban_action_iptables" in req_data:
        cfg["ban_action_iptables"] = bool(req_data["ban_action_iptables"])
    if "ban_action_blackhole" in req_data:
        cfg["ban_action_blackhole"] = bool(req_data["ban_action_blackhole"])
    if "enable_tarpit_delay" in req_data:
        cfg["enable_tarpit_delay"] = bool(req_data["enable_tarpit_delay"])
    if "dynamic_honeypot_ports" in req_data:
        cfg["dynamic_honeypot_ports"] = bool(req_data["dynamic_honeypot_ports"])
    if "trap_business_ports" in req_data:
        cfg["trap_business_ports"] = bool(req_data["trap_business_ports"])
    if "trap_all_unopened_ports" in req_data:
        cfg["trap_all_unopened_ports"] = bool(req_data["trap_all_unopened_ports"])
    if "trap_all_ports" in req_data:
        cfg["trap_all_ports"] = bool(req_data["trap_all_ports"])
    if "defense_paused" in req_data:
        cfg["defense_paused"] = bool(req_data["defense_paused"])
    if "auth_enabled" in req_data:
        cfg["auth_enabled"] = bool(req_data["auth_enabled"])
    if "admin_password" in req_data:
        new_pwd = str(req_data["admin_password"]).strip()
        if new_pwd and not all(ch == '*' for ch in new_pwd):
            cfg["admin_password"] = hash_admin_password(new_pwd)
    if "cluster_sync" in req_data and isinstance(req_data["cluster_sync"], dict):
        cs = req_data["cluster_sync"]
        old_cs = cfg.get("cluster_sync", {})
        old_secret = old_cs.get("cluster_secret", "").strip() if isinstance(old_cs, dict) else ""
        incoming_secret = str(cs.get("cluster_secret", "")).strip()
        # 若前端提交的是脱敏掩码（全为*）或未输入新密钥，则自动保留原真实密钥
        if not incoming_secret or all(ch == '*' for ch in incoming_secret):
            cs["cluster_secret"] = old_secret
        else:
            cs["cluster_secret"] = incoming_secret

        if "cluster_nodes" in cs and isinstance(cs["cluster_nodes"], list):
            safe_nodes = []
            for n_raw in cs["cluster_nodes"]:
                norm = normalize_cluster_node(n_raw)
                if norm and norm.get("ip"):
                    ok, _, _ = validate_cluster_target(norm["ip"])
                    if ok:
                        safe_nodes.append(norm)
            cs["cluster_nodes"] = safe_nodes
        cfg["cluster_sync"] = cs
    if "auto_manage_listen_ports" in req_data:
        cfg["auto_manage_listen_ports"] = bool(req_data["auto_manage_listen_ports"])
    if "feishu_bot" in req_data and isinstance(req_data["feishu_bot"], dict):
        incoming_fb = req_data["feishu_bot"]
        old_fb = cfg.get("feishu_bot", {})
        if not isinstance(old_fb, dict):
            old_fb = {}

        old_app_secret = old_fb.get("app_secret", "").strip()
        incoming_app_secret = str(incoming_fb.get("app_secret", "")).strip()

        old_secret = old_fb.get("secret", "").strip()
        incoming_secret = str(incoming_fb.get("secret", "")).strip()

        admin_open_ids = incoming_fb.get("admin_open_ids", old_fb.get("admin_open_ids", []))
        if isinstance(admin_open_ids, str):
            admin_open_ids = [x.strip() for x in admin_open_ids.split(",") if x.strip()]
        elif not isinstance(admin_open_ids, list):
            admin_open_ids = []
        else:
            admin_open_ids = [str(x).strip() for x in admin_open_ids if str(x).strip()]

        fb_dict = {
            "enabled": bool(incoming_fb.get("enabled", False)),
            "bot_type": str(incoming_fb.get("bot_type", "app")).strip(),
            "app_id": str(incoming_fb.get("app_id", "")).strip(),
            "receive_id": str(incoming_fb.get("receive_id", "")).strip(),
            "receive_id_type": str(incoming_fb.get("receive_id_type", "chat_id")).strip(),
            "use_ws": bool(incoming_fb.get("use_ws", True)),
            "webhook_url": str(incoming_fb.get("webhook_url", "")).strip(),
            "admin_open_ids": admin_open_ids,
            "auto_bind_first_chat": bool(incoming_fb.get("auto_bind_first_chat", old_fb.get("auto_bind_first_chat", True))),
            "notify_new_listen_port": bool(incoming_fb.get("notify_new_listen_port", True)),
            "notify_ban_ip": bool(incoming_fb.get("notify_ban_ip", False))
        }

        if not incoming_app_secret or all(ch == '*' for ch in incoming_app_secret):
            fb_dict["app_secret"] = old_app_secret
        else:
            fb_dict["app_secret"] = incoming_app_secret

        if not incoming_secret or all(ch == '*' for ch in incoming_secret):
            fb_dict["secret"] = old_secret
        else:
            fb_dict["secret"] = incoming_secret

        cfg["feishu_bot"] = fb_dict
        reload_feishu_ws(cfg)

    old_pp_before_save = None
    new_pp_after_save = None
    if "poster_push" in req_data and isinstance(req_data["poster_push"], dict):
        incoming_pp = req_data["poster_push"]
        old_pp = cfg.get("poster_push", {})
        if not isinstance(old_pp, dict):
            old_pp = {}
        old_pp_before_save = json.loads(json.dumps(old_pp))
        pp_dict = dict(old_pp)
        for key in ("base_url", "push_key", "channel", "subchannel", "source", "allow_private_endpoint",
                    "live_card_enabled", "live_card_interval_seconds", "report_hour",
                    "wave_threshold", "wave_window_seconds", "notify_ban", "notify_unban",
                    "notify_new_port", "notify_c2", "notify_ops", "notify_cluster",
                    "notify_report", "notify_wave"):
            if key in incoming_pp:
                pp_dict[key] = incoming_pp[key]
        if "tasks" in incoming_pp and isinstance(incoming_pp["tasks"], list):
            try:
                from core.poster_notify import normalize_tasks
                pp_dict["tasks"] = normalize_tasks(incoming_pp["tasks"])
            except Exception:
                pp_dict["tasks"] = []
        # Push Key 为空或脱敏掩码时保留旧值（与 feishu_bot / cluster_sync 保持一致）
        incoming_key = str(pp_dict.get("push_key") or "").strip()
        if not incoming_key or all(ch == "*" for ch in incoming_key):
            pp_dict["push_key"] = str(old_pp.get("push_key") or "").strip()
        pp_dict["enabled"] = bool(incoming_pp.get("enabled", False))
        if pp_dict["enabled"]:
            try:
                from core.poster_notify import validate_endpoint
                ok, err = validate_endpoint(pp_dict.get("base_url"), pp_dict.get("allow_private_endpoint"))
                if not ok:
                    pp_dict["enabled"] = False
                    poster_warning = "（Poster 未启用：" + err + "）"
                elif not str(pp_dict.get("push_key") or "").strip():
                    pp_dict["enabled"] = False
                    poster_warning = "（Poster 未启用：未配置 Poster Push Key）"
            except Exception:
                pp_dict["enabled"] = False
        for key in ("live_card_interval_seconds", "report_hour", "wave_threshold", "wave_window_seconds"):
            pp_dict[key] = _safe_int(pp_dict.get(key), 60 if key == "live_card_interval_seconds" else 9,
                                     1 if key != "report_hour" else 0, 86400)
        cfg["poster_push"] = pp_dict
        new_pp_after_save = pp_dict

    save_config(cfg)
    if old_pp_before_save is not None and new_pp_after_save is not None:
        try:
            from core.poster_notify import retract_removed_live_cards
            retract_removed_live_cards(old_pp_before_save, new_pp_after_save)
        except Exception:
            pass
    try:
        from core.poster_notify import notify_ops as poster_notify_ops
        poster_notify_ops("防御策略变更", "全局设置已通过控制台保存并即时生效")
    except Exception:
        pass
    resp = {"success": True, "msg": "系统防御设置已成功保存并立即生效！" + poster_warning}
    if "poster_push" in cfg and isinstance(cfg["poster_push"], dict):
        resp["poster_enabled"] = bool(cfg["poster_push"].get("enabled", False))
    if poster_warning:
        resp["poster_warning"] = poster_warning
    req._send_json(resp)
    return


def handle_feishu_test(req, parsed, req_data):
    cfg = load_config()
    old_fb = cfg.get("feishu_bot", {})
    if not isinstance(old_fb, dict):
        old_fb = {}

    app_id = str(req_data.get("app_id", "")).strip() or old_fb.get("app_id", "").strip()
    app_secret = str(req_data.get("app_secret", "")).strip()
    if not app_secret or all(ch == '*' for ch in app_secret):
        app_secret = old_fb.get("app_secret", "").strip()

    receive_id = str(req_data.get("receive_id", "")).strip() or old_fb.get("receive_id", "").strip()
    webhook_url = str(req_data.get("webhook_url", "")).strip() or old_fb.get("webhook_url", "").strip()
    secret = str(req_data.get("secret", "")).strip()
    if not secret or all(ch == '*' for ch in secret):
        secret = old_fb.get("secret", "").strip()

    if not app_id and not webhook_url:
        req._send_json({"success": False, "msg": "请提供飞书应用的 App ID 与 App Secret，或提供 Webhook URL"}, status=400)
        return

    ok, msg = send_test_feishu_message(
        app_id=app_id,
        app_secret=app_secret,
        receive_id=receive_id,
        webhook_url=webhook_url,
        secret=secret,
        cfg=cfg
    )
    req._send_json({"success": ok, "msg": msg})
    return


def handle_config_rollback(req, parsed, req_data):
    # 快照一键回滚接口（同步刷新内存缓存、蜜罐套接字、内核白名单集合与飞书长连接）
    snap_filename = req_data.get("filename", "").strip()
    if not snap_filename:
        req._send_json({"success": False, "msg": "缺少快照文件名"}, status=400)
        return
    ok, msg = rollback_config_snapshot(snap_filename)
    if ok:
        try:
            restored_cfg = load_config()
            trap_instance.reload()
            auto_heal_whitelist_ips(restored_cfg.get("whitelist", []))
            reload_feishu_ws(restored_cfg)
        except Exception:
            pass
        try:
            from core.poster_notify import notify_ops as poster_notify_ops
            poster_notify_ops("配置快照回滚", snap_filename)
        except Exception:
            pass
    req._send_json({"success": ok, "msg": msg})
    return


def handle_auth_status(req, parsed):
    cfg = load_config()
    auth_enabled = bool(cfg.get("auth_enabled", False))
    admin_pwd = str(cfg.get("admin_password", "")).strip()
    logged_in = True
    if auth_enabled and admin_pwd:
        if hasattr(req, "_is_request_authenticated"):
            logged_in = req._is_request_authenticated()
        else:
            logged_in = False
    req._send_json({
        "auth_enabled": auth_enabled,
        "has_password": bool(admin_pwd),
        "logged_in": logged_in
    })


def handle_auth_login(req, parsed, req_data):
    cfg = load_config()
    auth_enabled = bool(cfg.get("auth_enabled", False))
    admin_pwd = str(cfg.get("admin_password", "")).strip()
    if not auth_enabled or not admin_pwd:
        req._send_json({"success": True, "auth_enabled": False, "msg": "系统当前未开启密码认证，已自动放行"})
        return

    client_ip = req._get_real_client_ip() if hasattr(req, "_get_real_client_ip") else getattr(req, "client_address", ("127.0.0.1", 0))[0]
    now = time.time()
    with _LOGIN_FAIL_LOCK:
        if len(_LOGIN_FAIL_TRACKER) >= _MAX_LOGIN_TRACK_IPS:
            stale = [k for k, v in _LOGIN_FAIL_TRACKER.items() if now - v.get("first_ts", 0) > 600 and v.get("lock_until", 0) < now]
            for k in stale:
                _LOGIN_FAIL_TRACKER.pop(k, None)
        entry = _LOGIN_FAIL_TRACKER.get(client_ip)
        if entry and entry.get("lock_until", 0) > now:
            remain = int(entry["lock_until"] - now)
            req._send_json({"success": False, "msg": f"登录失败次数过多，请在 {remain} 秒后重试"}, status=429)
            return

    password = str(req_data.get("password", "")).strip()
    if verify_admin_password(password, admin_pwd):
        with _LOGIN_FAIL_LOCK:
            _LOGIN_FAIL_TRACKER.pop(client_ip, None)
        # 若仍为历史明文密码，登录成功后自动平滑升级为 PBKDF2 加盐哈希
        if not admin_pwd.startswith("pbkdf2_sha256$"):
            cfg["admin_password"] = hash_admin_password(password)
            save_config(cfg)
        token = ""
        if hasattr(req, "_create_auth_session"):
            token = req._create_auth_session()
        is_https = str(req.headers.get("X-Forwarded-Proto", "")).lower() == "https"
        secure_attr = "; Secure" if is_https else ""
        cookie_header = f"portguard_session={token}; Path=/; Max-Age=604800; HttpOnly; SameSite=Lax{secure_attr}"
        req.send_response(200)
        req.send_header('Content-Type', 'application/json; charset=utf-8')
        req.send_header('Set-Cookie', cookie_header)
        req.end_headers()
        req.wfile.write(json.dumps({"success": True, "token": token, "msg": "认证成功，正在进入控制台..."}).encode('utf-8'))
    else:
        with _LOGIN_FAIL_LOCK:
            entry = _LOGIN_FAIL_TRACKER.get(client_ip)
            if not entry or (now - entry.get("first_ts", 0) > 300):
                entry = {"fails": 1, "first_ts": now, "lock_until": 0.0}
            else:
                entry["fails"] = entry.get("fails", 0) + 1
            if entry["fails"] >= 5:
                entry["lock_until"] = now + 300
                try:
                    from core.poster_notify import notify_ops as poster_notify_ops
                    poster_notify_ops("控制台登录失败锁定", f"来源 {client_ip} 连续 5 次密码错误，已锁定 5 分钟")
                except Exception:
                    pass
            _LOGIN_FAIL_TRACKER[client_ip] = entry
        req._send_json({"success": False, "msg": "认证失败：管理密码错误"}, status=403)


def handle_auth_logout(req, parsed, req_data):
    if hasattr(req, "_destroy_auth_session"):
        req._destroy_auth_session()
    is_https = str(req.headers.get("X-Forwarded-Proto", "")).lower() == "https"
    secure_attr = "; Secure" if is_https else ""
    cookie_header = f"portguard_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax{secure_attr}"
    req.send_response(200)
    req.send_header('Content-Type', 'application/json; charset=utf-8')
    req.send_header('Set-Cookie', cookie_header)
    req.end_headers()
    req.wfile.write(json.dumps({"success": True, "msg": "已安全退出管理登录"}).encode('utf-8'))


def _poster_cfg_from_form(req_data):
    """把控制台表单值叠加到已保存配置上，掩码 Push Key 自动保留原值。"""
    cfg = load_config()
    current = cfg.get("poster_push") if isinstance(cfg.get("poster_push"), dict) else {}
    merged = dict(current)
    incoming = req_data.get("poster_push") if isinstance(req_data.get("poster_push"), dict) else req_data
    for key in ("enabled", "base_url", "push_key", "channel", "subchannel", "source", "allow_private_endpoint"):
        if key not in incoming:
            continue
        val = incoming.get(key)
        if key in ("allow_private_endpoint", "enabled"):
            merged[key] = bool(val)
        elif key == "push_key":
            text = str(val or "").strip()
            if text and not all(ch == "*" for ch in text):
                merged[key] = text
        else:
            merged[key] = str(val or "").strip()
    return {"poster_push": merged}


def handle_poster_test(req, parsed, req_data):
    """Poster 推送通道测试：允许用表单当前值试发，但绝不保存密钥。"""
    try:
        from core.poster_notify import test_connection
        req._send_json(test_connection(_poster_cfg_from_form(req_data)))
    except Exception as exc:
        req._send_json({"success": False, "msg": "Poster 测试异常: %s" % str(exc)[:200]})
    return


def handle_poster_task_test(req, parsed, req_data):
    """按指定推送任务生成并推送当前真实数据，不写入配置、不泄漏密钥。"""
    try:
        from core.poster_notify import normalize_tasks, push_now_task
        cfg = _poster_cfg_from_form(req_data)
        task = req_data.get("task") if isinstance(req_data.get("task"), dict) else {}
        normalized = normalize_tasks([task])
        if not normalized:
            req._send_json({"success": False, "msg": "推送任务缺少有效的推送策略"})
            return
        req._send_json(push_now_task(cfg, normalized[0]))
    except Exception as exc:
        req._send_json({"success": False, "msg": "立即推送异常: %s" % str(exc)[:200]})
    return


def handle_poster_card_delete(req, parsed, req_data):
    """手动撤回 Poster 上对应的实时数据卡片。"""
    try:
        from core.poster_notify import normalize_tasks, delete_live_card_task
        cfg = _poster_cfg_from_form(req_data)
        task = req_data.get("task") if isinstance(req_data.get("task"), dict) else {}
        normalized = normalize_tasks([task])
        if not normalized:
            req._send_json({"success": False, "msg": "无效的实时卡任务"})
            return
        req._send_json(delete_live_card_task(cfg, normalized[0]))
    except Exception as exc:
        req._send_json({"success": False, "msg": "撤回实时卡异常: %s" % str(exc)[:200]})
    return



