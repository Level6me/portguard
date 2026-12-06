# -*- coding: utf-8 -*-
"""Poster 推送桥接层单元测试（纯离线，不产生任何网络请求）。"""
import os
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

from core import poster_notify as pn
from core.db import sanitize_config_for_export


class FakeClient(object):
    def __init__(self):
        self.pushed = []
        self.cards = []

    def push(self, payload):
        self.pushed.append(payload)
        return {"ok": True}

    def upsert_live_card(self, key, payload):
        self.cards.append((key, payload))
        return {"ok": True}


class PosterConfigTests(unittest.TestCase):

    def test_defaults_are_disabled(self):
        pc = pn.get_poster_config({})
        self.assertFalse(pc["enabled"])
        self.assertEqual(pc["channel"], "portguard")
        self.assertFalse(pc["allow_private_endpoint"])
        self.assertTrue(pc["notify_ban"])

    def test_export_redacts_push_key(self):
        cfg = {"poster_push": {"push_key": "pst_secret_123", "base_url": "https://x"}}
        safe = sanitize_config_for_export(cfg)
        self.assertEqual(safe["poster_push"]["push_key"], "***REDACTED***")
        self.assertEqual(safe["poster_push"]["base_url"], "https://x")

    def test_endpoint_validation(self):
        ok, _ = pn.validate_endpoint("http://127.0.0.1:8095", False)
        self.assertFalse(ok)
        ok, _ = pn.validate_endpoint("http://127.0.0.1:8095", True)
        self.assertTrue(ok)
        ok, _ = pn.validate_endpoint("http://169.254.169.254/latest/meta-data", True)
        self.assertFalse(ok)
        ok, _ = pn.validate_endpoint("ftp://example.com", False)
        self.assertFalse(ok)
        ok, _ = pn.validate_endpoint("", False)
        self.assertFalse(ok)


class PosterPayloadTests(unittest.TestCase):

    def test_build_payload_blocks(self):
        payload = pn.build_payload(
            "ban", "测试封禁", "详情", level="high",
            metrics=[{"key": "ip", "label": "攻击 IP", "value": "1.2.3.4"}],
            timeline=[{"title": "时间", "text": "12:00"}],
            markdown="### 标题",
        )
        self.assertEqual(payload["level"], "timeSensitive")
        self.assertEqual(payload["tone"], "warning")
        self.assertEqual(payload["tags"][0], "PortGuard")
        types = [b["type"] for b in payload["blocks"]]
        self.assertEqual(types, ["metrics", "timeline", "markdown"])
        self.assertNotIn("push_key", str(payload))

    def test_build_payload_includes_subchannel(self):
        payload = pn.build_payload(
            "ops", "子频道测试", pc={"channel": "portguard", "subchannel": "alerts"}
        )
        self.assertEqual(payload["channel"], "portguard")
        self.assertEqual(payload["subchannel"], "alerts")
        self.assertNotIn("channel_name", payload)

        # 中文子频道自动映射为稳定的 ASCII slug，并携带 channel_name 供 Poster 显示中文名
        zh_payload = pn.build_payload(
            "ops", "中文子频道测试", pc={"channel": "ops", "subchannel": "阿里云"}
        )
        self.assertEqual(zh_payload["channel"], "ops")
        self.assertRegex(zh_payload["subchannel"], r"^sub-[0-9a-f]{8}$")
        self.assertEqual(zh_payload["channel_name"], "阿里云")
        # 相同中文名称生成确定性一致的 slug，不同中文名称互不冲突
        zh_payload_2 = pn.build_payload(
            "ops", "中文子频道测试2", pc={"channel": "ops", "subchannel": "阿里云"}
        )
        zh_payload_3 = pn.build_payload(
            "ops", "中文子频道测试3", pc={"channel": "ops", "subchannel": "腾讯云"}
        )
        self.assertEqual(zh_payload["subchannel"], zh_payload_2["subchannel"])
        self.assertNotEqual(zh_payload["subchannel"], zh_payload_3["subchannel"])

        # 中英混排子频道（如 阿里云-ops vs 腾讯云-ops）亦互不冲突
        mix_a = pn.build_payload("ops", "混排A", pc={"channel": "ops", "subchannel": "阿里云-ops"})
        mix_b = pn.build_payload("ops", "混排B", pc={"channel": "ops", "subchannel": "腾讯云-ops"})
        self.assertTrue(mix_a["subchannel"].startswith("ops-"))
        self.assertNotEqual(mix_a["subchannel"], mix_b["subchannel"])
        self.assertEqual(mix_a["channel_name"], "阿里云-ops")

        # 斜杠写法 ops/阿里云 同样自动拆分并映射
        slash_p = pn.build_payload("ops", "斜杠写法", pc={"channel": "ops/阿里云"})
        self.assertEqual(slash_p["channel"], "ops")
        self.assertEqual(slash_p["subchannel"], zh_payload["subchannel"])
        self.assertEqual(slash_p["channel_name"], "阿里云")

    def test_build_payload_rich_blocks(self):
        payload = pn.build_payload(
            "wave", "攻击潮", "摘要", subtitle="60 秒窗口",
            summary="已触发阈值", footer="PortGuard · 测试",
            metrics={"ips": {"label": "攻击 IP", "value": "7", "tone": "danger"}},
            progress={"label": "阈值进度", "status": "7 / 8", "percent": 87},
            timeline=[{"title": "封禁", "text": "203.0.113.7", "tone": "danger"}],
            markdown="| 指标 | 数值 |",
            actions=[{"type": "copy", "label": "复制 IP", "value": "203.0.113.7"}],
        )
        self.assertEqual(payload["subtitle"], "60 秒窗口")
        self.assertEqual(payload["footer"], "PortGuard · 测试")
        self.assertEqual([b["type"] for b in payload["blocks"]],
                         ["metrics", "progress", "timeline", "markdown"])
        self.assertEqual(payload["blocks"][1]["percent"], 87)
        self.assertEqual(payload["actions"][0]["type"], "copy")

    def test_ban_notification_uses_rich_layout(self):
        captured = {}
        def _capture(event, title, body, **kwargs):
            captured.update(kwargs)
            captured["title"] = title
            captured["body"] = body
            return True
        with patch.object(pn, "notify", side_effect=_capture), \
             patch.object(pn, "_record_ban"):
            pn.notify_ban("203.0.113.7", reason="密码爆破", level="极高危", port=22)
        self.assertIn("203.0.113.7", captured["title"])
        # 使用富内容块（metrics + inline html）呈现，body 留空且不再拼接重复 Markdown 表格或假时间线
        self.assertEqual(captured["body"], "")
        self.assertNotIn("markdown", captured)
        self.assertNotIn("timeline", captured)
        self.assertIn("密码爆破", captured["html_blocks"])
        self.assertIn("极高危", captured["html_blocks"])
        self.assertTrue(captured["subtitle"])
        self.assertTrue(captured["summary"])
        self.assertEqual(captured["actions"][0]["value"], "203.0.113.7")

    def test_notify_disabled(self):
        with patch.object(pn, "get_poster_config", return_value={"enabled": False, "notify_ban": True}):
            self.assertFalse(pn.notify("ban", "title"))

    def test_notify_skips_switched_off_event(self):
        pc = {"enabled": True, "notify_ban": False, "channel": "portguard"}
        with patch.object(pn, "get_poster_config", return_value=pc):
            self.assertFalse(pn.notify("ban", "title"))

    def test_send_sync_does_not_leak_key(self):
        pc = {"base_url": "https://poster.example.com", "push_key": "pst_top_secret",
              "source": "portguard", "channel": "portguard"}
        fake = FakeClient()
        with patch.object(pn, "validate_endpoint", return_value=(True, "")), \
             patch.object(pn, "_build_client", return_value=fake):
            ok, msg = pn._send_sync({"title": "x"}, pc)
        self.assertTrue(ok)
        self.assertEqual(len(fake.pushed), 1)
        self.assertNotIn("pst_top_secret", msg)
        self.assertNotIn("pst_top_secret", str(fake.pushed[0]))

    def test_test_connection_reports_error(self):
        pc = {"base_url": "https://poster.example.com", "push_key": "pst_top_secret"}
        with patch.object(pn, "validate_endpoint", return_value=(True, "")), \
             patch.object(pn, "_send_sync", return_value=(False, "HTTP 500")):
            result = pn.test_connection({"poster_push": pc})
        self.assertFalse(result["success"])
        self.assertNotIn("pst_top_secret", result["msg"])


class _TempDBMixin(object):
    """给日报相关测试提供独立的临时 SQLite 文件库。"""

    def setUp(self):
        fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        conn = sqlite3.connect(self.db_path)
        conn.executescript("""
        CREATE TABLE events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT, port INTEGER,
            port_name TEXT, category TEXT, level TEXT, country TEXT,
            attack_time TEXT, timestamp INTEGER, status TEXT DEFAULT 'BANNED'
        );
        CREATE TABLE blacklist (ip TEXT PRIMARY KEY, reason TEXT, timestamp INTEGER, ban_expire INTEGER);
        CREATE INDEX idx_t ON events(timestamp);
        """)
        conn.commit()
        conn.close()

        def _get_db():
            c = sqlite3.connect(self.db_path)
            c.row_factory = sqlite3.Row
            return c

        self._db_patcher = patch.object(pn, "get_db", side_effect=_get_db)
        self._db_patcher.start()
        pn._LAST_REPORT_DATE = ""

    def tearDown(self):
        self._db_patcher.stop()
        try:
            os.unlink(self.db_path)
        except OSError:
            pass


class PosterDailyReportTests(_TempDBMixin, unittest.TestCase):

    def test_natural_day_start(self):
        start = pn._natural_day_start()
        local = time.localtime(start)
        self.assertEqual(local.tm_hour, 0)
        self.assertEqual(local.tm_min, 0)
        self.assertEqual(local.tm_sec, 0)
        self.assertLess(time.time() - start, 86400)

    def test_should_send_respects_switch_and_date(self):
        pc = {"enabled": True, "notify_report": True, "report_hour": 0}
        today = time.strftime("%Y-%m-%d")
        self.assertTrue(pn.should_send_daily_report(pc, today=today, sent_date="", hour=0))
        self.assertFalse(pn.should_send_daily_report(pc, today=today, sent_date=today, hour=0))
        off = dict(pc, enabled=False)
        self.assertFalse(pn.should_send_daily_report(off, today=today, sent_date="", hour=0))
        off = dict(pc, notify_report=False)
        self.assertFalse(pn.should_send_daily_report(off, today=today, sent_date="", hour=0))

    def test_report_date_persists_across_restart(self):
        today = time.strftime("%Y-%m-%d")
        self.assertEqual(pn.get_report_sent_date(), "")
        self.assertTrue(pn.mark_report_sent(today))
        # 模拟进程重启：内存标记清空后仍从 SQLite 读取到已发送
        pn._LAST_REPORT_DATE = ""
        self.assertEqual(pn.get_report_sent_date(), today)
        self.assertFalse(pn.should_send_daily_report(
            {"enabled": True, "notify_report": True},
            today=today, hour=0))

    def test_collect_stats_uses_natural_day_and_details(self):
        day_start = pn._natural_day_start()
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "INSERT INTO events (ip, port, port_name, category, level, attack_time, timestamp) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("203.0.113.7", 22, "SSH", "端口扫描", "高危", "09:15:00", day_start + 10))
        # 自然日之前的事件不应计入
        conn.execute(
            "INSERT INTO events (ip, port, category, level, attack_time, timestamp) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            ("198.51.100.9", 80, "端口扫描", "高危", "23:50:00", day_start - 600))
        conn.execute("INSERT INTO blacklist (ip, reason) VALUES (?, ?)",
                     ("203.0.113.7", "SYN 扫描命中诱饵端口"))
        conn.commit()
        conn.close()
        stats = pn.collect_stats(include_details=True)
        self.assertEqual(stats["today_events"], 1)
        self.assertEqual(stats["today_ips"], 1)
        self.assertEqual(len(stats["ban_details"]), 1)
        self.assertEqual(stats["ban_details"][0]["reason"], "SYN 扫描命中诱饵端口")
        self.assertNotIn("198.51.100.9", str(stats["ban_details"]))

    def test_daily_report_contains_details_without_key(self):
        day_start = pn._natural_day_start()
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "INSERT INTO events (ip, port, port_name, category, level, attack_time, timestamp) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("203.0.113.7", 22, "SSH", "端口扫描", "高危", "09:15:00", day_start + 10))
        conn.execute("INSERT INTO blacklist (ip, reason) VALUES (?, ?)",
                     ("203.0.113.7", "SYN 扫描"))
        conn.commit()
        conn.close()
        pc = {"enabled": True, "notify_report": True, "channel": "portguard",
              "base_url": "https://poster.example.com", "push_key": "pst_secret_xyz",
              "source": "portguard", "report_hour": 0}
        captured = {}

        def _capture(payload, cfg):
            captured["payload"] = payload
            return True

        with patch.object(pn, "get_poster_config", return_value=pc), \
             patch.object(pn, "_dispatch_async", side_effect=_capture):
            pn.send_daily_report()
        payload = captured["payload"]
        text = str(payload)
        self.assertEqual(payload["body"], "")
        self.assertIn("203.0.113.7", text)
        self.assertIn("本地自然日", text)
        block_types = [b["type"] for b in payload["blocks"]]
        self.assertEqual(block_types, ["metrics", "progress", "html", "timeline"])
        self.assertEqual(payload["blocks"][2]["mode"], "inline")
        self.assertEqual(payload["actions"][0]["type"], "copy")
        self.assertNotIn("pst_secret_xyz", text)


class PosterTaskTests(unittest.TestCase):

    def _pc(self, tasks, enabled=True):
        return {"enabled": enabled, "base_url": "https://poster.example.com",
                "push_key": "pst_key", "channel": "portguard", "tasks": tasks}

    def test_tasks_dispatch_to_every_matching_task(self):
        tasks = [
            {"id": "t1", "name": "封禁告警A", "type": "realtime", "events": ["ban"], "enabled": True, "channel": "a"},
            {"id": "t2", "name": "封禁告警B", "type": "realtime", "events": ["ban", "c2"], "enabled": True, "channel": "b"},
            {"id": "t3", "name": "日报任务", "type": "scheduled", "events": ["report"], "enabled": True},
        ]
        channels = []
        def _capture(payload, pc):
            channels.append(payload.get("channel"))
            return True
        with patch.object(pn, "get_poster_config", return_value=self._pc(tasks)), \
             patch.object(pn, "_dispatch_async", side_effect=_capture):
            result = pn.notify("ban", "测试封禁")
        self.assertTrue(result)
        self.assertEqual(channels, ["a", "b"])

    def test_disabled_task_is_skipped(self):
        tasks = [{"id": "t1", "name": "停用", "type": "realtime", "events": ["ban"], "enabled": False}]
        with patch.object(pn, "get_poster_config", return_value=self._pc(tasks)), \
             patch.object(pn, "_dispatch_async", return_value=True) as disp:
            self.assertFalse(pn.notify("ban", "测试封禁"))
        self.assertFalse(disp.called)

    def test_normalize_tasks_filters_and_sanitizes(self):
        tasks = pn.normalize_tasks([
            {"id": "bad id!", "name": "x", "type": "realtime", "events": ["ban", "unknown"]},
            {"id": "s1", "name": "s", "type": "scheduled", "events": ["ban", "report"]},
        ])
        self.assertEqual(len(tasks), 2)
        self.assertEqual(tasks[0]["id"], "badid")
        self.assertEqual(tasks[0]["events"], ["ban"])
        self.assertEqual(tasks[1]["events"], ["report"])

    def test_normalize_tasks_sanitizes_channel_and_subchannel(self):
        tasks = pn.normalize_tasks([
            {
                "id": "c1", "name": "子频道", "type": "realtime", "events": ["ban"],
                "channel": "Ops Team", "subchannel": "Fatal/Errors",
            },
            {
                "id": "c2", "name": "中文子频道", "type": "live_card", "events": ["live_overview"],
                "channel": "ops", "subchannel": "实时监控",
            },
        ])
        self.assertEqual(tasks[0]["channel"], "ops-team")
        self.assertEqual(tasks[0]["subchannel"], "fatal-errors")
        self.assertEqual(tasks[1]["channel"], "ops")
        self.assertEqual(tasks[1]["subchannel"], "实时监控")
        merged = pn._task_pc({"channel": "ops", "subchannel": "portguard"}, tasks[1])
        self.assertEqual(merged["subchannel"], "实时监控")
        self.assertEqual(pn._target_channel(merged), "ops.实时监控")

    def test_task_pc_overrides_default_subchannel(self):
        pc = {"channel": "portguard", "subchannel": "default"}
        merged = pn._task_pc(pc, {"channel": "ops", "subchannel": "fatal"})
        self.assertEqual(merged["channel"], "ops")
        self.assertEqual(merged["subchannel"], "fatal")

    def test_legacy_switches_migrate_to_tasks(self):
        tasks = pn.normalize_tasks(None, {"notify_ban": True, "notify_report": True,
                                          "wave_threshold": 4, "report_hour": 7})
        self.assertEqual(len(tasks), 2)
        self.assertIn("ban", tasks[0]["events"])
        self.assertEqual(tasks[0]["threshold"], 4)
        self.assertEqual(tasks[1]["events"], ["report"])
        self.assertEqual(tasks[1]["hour"], 7)

    def test_daily_report_task_uses_channel_override(self):
        task = {"id": "r1", "name": "日报", "type": "scheduled", "events": ["report"],
                "enabled": True, "channel": "reports"}
        captured = {}
        def _capture(payload, pc):
            captured["payload"] = payload
            return True
        pc = self._pc([task])
        with patch.object(pn, "get_poster_config", return_value=pc), \
             patch.object(pn, "_dispatch_async", side_effect=_capture):
            self.assertTrue(pn.send_daily_report(pc, task))
        self.assertEqual(captured["payload"]["channel"], "reports")

    def test_push_now_task_generates_real_ban_payload(self):
        task = {"id": "t1", "name": "高危封禁", "type": "realtime", "events": ["ban"],
                "enabled": True, "channel": "ops", "subchannel": "fatal"}
        pc = self._pc([task])
        fake = FakeClient()
        event_row = {"ip": "203.0.113.7", "port": 22, "port_name": "SSH",
                     "category": "暴力破解", "level": "极高危", "country": "中国",
                     "attack_time": "2026-12-05 14:00:00", "reason": "密码爆破"}
        with patch.object(pn, "get_poster_config", return_value=pc), \
             patch.object(pn, "_query_one", return_value=event_row), \
             patch.object(pn, "validate_endpoint", return_value=(True, "")), \
             patch.object(pn, "_build_client", return_value=fake):
            result = pn.push_now_task({"poster_push": pc}, task)
        self.assertTrue(result["success"])
        payload = fake.pushed[0]
        self.assertEqual(payload["channel"], "ops")
        self.assertEqual(payload["subchannel"], "fatal")
        self.assertIn("203.0.113.7", payload["title"])
        self.assertEqual(payload["body"], "")
        self.assertEqual([b["type"] for b in payload["blocks"]], ["metrics", "html"])
        self.assertIn("密码爆破", payload["blocks"][1]["html"])
        self.assertNotIn("测试", str(payload))
        self.assertIn("ops.fatal", result["msg"])
        self.assertNotIn("pst_key", str(payload))

    def test_push_now_task_reports_no_current_data(self):
        task = {"id": "t2", "name": "封禁告警", "type": "realtime", "events": ["ban"], "enabled": True}
        pc = self._pc([task])
        with patch.object(pn, "get_poster_config", return_value=pc), \
             patch.object(pn, "_query_one", return_value=None):
            result = pn.push_now_task({"poster_push": pc}, task)
        self.assertFalse(result["success"])
        self.assertIn("暂无封禁事件", result["msg"])

    def test_push_now_task_report_uses_real_report_payload(self):
        task = {"id": "r1", "name": "日报", "type": "scheduled", "events": ["report"], "enabled": True}
        pc = self._pc([task])
        sentinel = {"title": "📊 PortGuard 安全日报", "channel": "portguard"}
        captured = {}
        def _capture(payload, cfg):
            captured["payload"] = payload
            return True, "已推送"
        with patch.object(pn, "get_poster_config", return_value=pc), \
             patch.object(pn, "_build_report_payload", return_value=sentinel), \
             patch.object(pn, "_send_sync", side_effect=_capture):
            result = pn.push_now_task({"poster_push": pc}, task)
        self.assertTrue(result["success"])
        self.assertIs(captured["payload"], sentinel)
        self.assertNotIn("测试", result["msg"])

    def test_push_now_task_live_card_uses_sync_upsert(self):
        task = {"id": "c1", "name": "实时卡", "type": "scheduled", "events": ["live_card"], "enabled": True}
        pc = self._pc([task])
        with patch.object(pn, "get_poster_config", return_value=pc), \
             patch.object(pn, "_push_live_card_sync", return_value=(True, "实时卡已刷新")):
            result = pn.push_now_task({"poster_push": pc}, task)
        self.assertTrue(result["success"])
        self.assertIn("已推送到 portguard", result["msg"])
        self.assertNotIn("测试", result["msg"])

    def test_disabled_or_empty_tasks_never_fall_back_to_legacy_defaults(self):
        cfg_disabled = {
            "poster_push": {
                "enabled": True,
                "base_url": "https://poster.example.com",
                "push_key": "pst_key",
                "channel": "portguard",
                "notify_ban": True,
                "notify_ops": True,
                "tasks": [
                    {"id": "t1", "name": "停用封禁", "type": "realtime", "events": ["ban"], "enabled": False}
                ],
            }
        }
        cfg_empty = {
            "poster_push": {
                "enabled": True,
                "base_url": "https://poster.example.com",
                "push_key": "pst_key",
                "notify_ban": True,
                "notify_wave": True,
                "tasks": [],
            }
        }
        with patch.object(pn, "_dispatch_async", return_value=True) as disp:
            self.assertFalse(pn.notify("ban", "测试封禁", cfg=cfg_disabled))
            self.assertFalse(pn.notify("ops", "未订阅运维", cfg=cfg_disabled))
            self.assertFalse(pn.notify("ban", "空任务封禁", cfg=cfg_empty))
        self.assertFalse(disp.called)

    def test_update_live_card_releases_semaphore_over_many_runs(self):
        cfg = {
            "poster_push": {
                "enabled": True,
                "base_url": "https://poster.example.com",
                "push_key": "pst_key",
                "channel": "portguard",
                "tasks": [{"id": "lc1", "type": "scheduled", "events": ["live_card"], "enabled": True}],
            }
        }
        fake = FakeClient()
        threads = []
        real_thread = pn.threading.Thread

        def _track_thread(*args, **kwargs):
            t = real_thread(*args, **kwargs)
            threads.append(t)
            return t

        with patch.object(pn, "validate_endpoint", return_value=(True, "")), \
             patch.object(pn, "_build_client", return_value=fake), \
             patch.object(pn.threading, "Thread", side_effect=_track_thread):
            for _ in range(pn._MAX_CONCURRENT + 4):
                ok = pn.update_live_card(cfg, cfg["poster_push"]["tasks"][0])
                self.assertTrue(ok)
                threads[-1].join(timeout=2)
        self.assertEqual(len(fake.cards), pn._MAX_CONCURRENT + 4)

    def test_live_card_tick_respects_per_task_interval_with_real_config(self):
        cfg = {
            "poster_push": {
                "enabled": True,
                "base_url": "https://poster.example.com",
                "push_key": "pst_key",
                "channel": "portguard",
                "tasks": [
                    {"id": "fast", "type": "scheduled", "events": ["live_card"], "enabled": True, "interval": 60, "channel": "ch-fast"},
                    {"id": "slow", "type": "scheduled", "events": ["live_card"], "enabled": True, "interval": 300, "channel": "ch-slow"},
                ],
            }
        }
        pn._LIVE_CARD_LAST_RUN.clear()
        sent = []
        fake = FakeClient()

        def _fake_upsert(key, payload):
            sent.append((key, payload.get("channel")))
            return {"ok": True}

        fake.upsert_live_card = _fake_upsert
        threads = []
        real_thread = pn.threading.Thread

        def _track(*args, **kwargs):
            t = real_thread(*args, **kwargs)
            threads.append(t)
            return t

        with patch("core.db.load_config", return_value=cfg), \
             patch.object(pn, "validate_endpoint", return_value=(True, "")), \
             patch.object(pn, "_build_client", return_value=fake), \
             patch.object(pn.threading, "Thread", side_effect=_track):
            pn._run_live_card_tick(now_mono=1000.0)
            for t in threads:
                t.join(timeout=2)
            threads.clear()
            self.assertEqual(len(sent), 2)

            # 60s 后仅 fast 任务到期，slow 任务不触发
            pn._run_live_card_tick(now_mono=1060.0)
            for t in threads:
                t.join(timeout=2)
            threads.clear()
            self.assertEqual(len(sent), 3)
            self.assertEqual(sent[-1], ("portguard-security-overview:fast", "ch-fast"))

            # 300s 后两个任务都再次到期
            pn._run_live_card_tick(now_mono=1300.0)
            for t in threads:
                t.join(timeout=2)
            self.assertEqual(len(sent), 5)

    def test_daily_report_tick_marks_sent_only_after_delivery_and_supports_hour_zero(self):
        # hour=0 不应被误解析成 9
        pc_zero = {"enabled": True, "notify_report": True, "report_hour": 0}
        today = time.strftime("%Y-%m-%d")
        self.assertTrue(pn.should_send_daily_report(pc_zero, today=today, sent_date=""))

        cfg = {
            "poster_push": {
                "enabled": True,
                "base_url": "https://poster.example.com",
                "push_key": "pst_key",
                "channel": "portguard",
                "tasks": [
                    {"id": "rep0", "type": "scheduled", "events": ["report"], "enabled": True, "hour": 0, "channel": "daily"}
                ],
            }
        }
        marked = []
        with patch("core.db.load_config", return_value=cfg), \
             patch.object(pn, "get_report_sent_date", return_value=""), \
             patch.object(pn, "mark_report_sent", side_effect=lambda d, k=None: marked.append((d, k)) or True), \
             patch.object(pn, "_send_sync", return_value=(False, "HTTP 500")):
            self.assertEqual(pn._run_daily_report_tick(today=today), 0)
            self.assertEqual(marked, [])

        with patch("core.db.load_config", return_value=cfg), \
             patch.object(pn, "get_report_sent_date", return_value=""), \
             patch.object(pn, "mark_report_sent", side_effect=lambda d, k=None: marked.append((d, k)) or True), \
             patch.object(pn, "_send_sync", return_value=(True, "ok")) as send_mock:
            self.assertEqual(pn._run_daily_report_tick(today=today), 1)
            self.assertEqual(marked, [(today, "daily_report_date:rep0")])
            self.assertEqual(send_mock.call_args[0][0]["channel"], "daily")

    def test_notify_new_port_and_ops_trap_ports_and_c2_cooldown(self):
        cfg = {
            "trap_ports": [
                {"port": 22, "enabled": True},
                {"port": 23, "enabled": True},
                {"port": 8888, "enabled": False},
            ],
            "poster_push": {
                "enabled": True,
                "base_url": "https://poster.example.com",
                "push_key": "pst_key",
                "channel": "portguard",
                "tasks": [
                    {"id": "rt1", "type": "realtime", "events": ["new_port", "c2"], "enabled": True}
                ],
            },
        }
        captured = []
        with patch.object(pn, "_dispatch_async", side_effect=lambda p, pc: captured.append(p) or True):
            self.assertTrue(pn.notify_new_port(8080, "HTTP", process="nginx", pid=42, cfg=cfg))
            self.assertEqual(captured[-1]["body"], "")
            self.assertIn("nginx", captured[-1]["blocks"][1]["html"])
            self.assertTrue(pn.notify_new_port(8081, "API", proc_name="gunicorn", pid=99, cfg=cfg))
            self.assertIn("gunicorn", captured[-1]["blocks"][1]["html"])

            pn._C2_LAST_FP = ""
            pn._C2_LAST_TS = 0.0
            alerts = [{"remote_ip": "198.51.100.5", "local_port": 443, "direction": "OUTBOUND", "pid": 100, "process": "curl", "reason": "test"}]
            self.assertTrue(pn.notify_c2(alerts, cfg=cfg))
            self.assertFalse(pn.notify_c2(alerts, cfg=cfg))
            self.assertTrue(pn.notify_c2(alerts, cfg=cfg, force=True))

        with patch.object(pn, "load_config", return_value=cfg):
            payload, err = pn._build_task_payload("ops", cfg["poster_push"], {})
        self.assertEqual(err, "")
        metrics_block = [b for b in payload["blocks"] if b["type"] == "metrics"][0]
        traps_metric = [m for m in metrics_block["items"] if m["key"] == "traps"][0]
        self.assertEqual(traps_metric["value"], "2")

    def test_wave_per_task_threshold_distinct_ips_and_timeline_format(self):
        cfg = {
            "poster_push": {
                "enabled": True,
                "base_url": "https://poster.example.com",
                "push_key": "pst_key",
                "channel": "portguard",
                "tasks": [
                    {"id": "w_low", "type": "realtime", "events": ["wave"], "enabled": True, "channel": "low", "threshold": 2, "window": 60},
                    {"id": "w_high", "type": "realtime", "events": ["wave"], "enabled": True, "channel": "high", "threshold": 4, "window": 60},
                ],
            }
        }
        pn._RECENT_BANS.clear()
        pn._LAST_WAVE_TS_BY_TASK.clear()
        sent = []
        sample_rows = [
            {"ip": "203.0.113.1", "port": 22, "level": "高危", "attack_time": "2026-12-06 09:00:01", "timestamp": 1796518801},
            {"ip": "203.0.113.2", "port": 22, "level": "高危", "attack_time": "2026-12-06 09:00:02", "timestamp": 1796518802},
        ]
        with patch.object(pn, "_query_all", return_value=sample_rows), \
             patch.object(pn, "_dispatch_async", side_effect=lambda p, pc: sent.append(p) or True):
            # 同一 IP 两次不应触发阈值 2
            pn._record_ban("203.0.113.1", cfg=cfg)
            pn._record_ban("203.0.113.1", cfg=cfg)
            self.assertEqual(len(sent), 0)
            # 第二个不同 IP 仅触发 w_low，不触发 w_high
            pn._record_ban("203.0.113.2", cfg=cfg)
            self.assertEqual(len(sent), 1)
            self.assertEqual(sent[0]["channel"], "low")
            tl_block = [b for b in sent[0]["blocks"] if b["type"] == "timeline"][0]
            self.assertEqual(tl_block["items"][0]["time"], "2026-12-06 09:00:01")

    def test_inline_html_style_lengths_within_poster_whitelist(self):
        import re
        samples = [
            pn._html_detail_card([("原因", "暴力破解"), ("分类", "SSH")], tone="danger", badge="极高危", note="已阻断"),
            pn._html_callout_banner("高危警告", "请立即排查异常连接", tone="danger"),
            pn._html_bar_breakdown("来源分布", [("中国", 12), ("美国", 5)], pills=[("极高危", 10, "danger"), ("高危", 7, "warning")]),
        ]
        for fragment in samples:
            styles = re.findall(r'style="([^"]*)"', fragment)
            self.assertTrue(styles)
            for s in styles:
                self.assertLessEqual(len(s), 190, f"inline style exceeds Poster 200-char cap: {s}")

    def test_poster_client_live_card_uses_unique_idempotency_key_per_refresh(self):
        from core.poster_client import PosterClient
        client = PosterClient("https://poster.example.com", "pst_k", source="portguard")
        seen_idem = []

        def _fake_send(method, path, *, data=None, content_type="", idempotency_key=""):
            seen_idem.append((method, idempotency_key))
            return {"ok": True}

        with patch.object(client, "_send_raw", side_effect=_fake_send):
            client.upsert_live_card("pg:1", {"title": "A"})
            client.upsert_live_card("pg:1", {"title": "A"})
            client.patch_live_card("pg:1", title="B")
            client.push({"title": "M", "card_key": "fixed-msg"})
            client.push({"title": "M", "card_key": "fixed-msg"})

        self.assertEqual(seen_idem[0][0], "PUT")
        self.assertNotEqual(seen_idem[0][1], seen_idem[1][1])
        self.assertNotEqual(seen_idem[1][1], seen_idem[2][1])
        # 普通 POST 推送仍保留确定性幂等键
        self.assertEqual(seen_idem[3][1], seen_idem[4][1])
        self.assertEqual(seen_idem[3][1], "portguard:fixed-msg")

    def test_live_card_two_templates_state_transitions_and_hidden_ips(self):
        # 1. normalize_tasks 正确支持 live_card 精简 2 类模板，并将旧版 live_card/live_traffic/live_cluster 自动归并去重
        tasks = pn.normalize_tasks([
            {
                "id": "lc_all",
                "name": "实时看板",
                "type": "live_card",
                "events": ["live_overview", "live_wave", "live_traffic", "live_cluster", "ban"],
                "interval": 120,
                "stale_after": 360,
                "auto_unpin_after": 900,
                "notify_on_alert": True,
            },
            {"id": "lc_alias", "type": "live_card", "events": ["live_card", "live_traffic"]},
        ])
        self.assertEqual(tasks[0]["type"], "live_card")
        self.assertEqual(tasks[0]["events"], ["live_overview", "live_wave"])
        self.assertEqual(tasks[0]["stale_after"], 360)
        self.assertEqual(tasks[0]["auto_unpin_after"], 900)
        self.assertEqual(tasks[1]["events"], ["live_overview"])

        # 2. 临时 SQLite 包含 hidden_ips / access_logs / port_access_logs 验证口径一致与流量卡
        fd, db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            now_ts = int(time.time())
            conn = sqlite3.connect(db_path)
            conn.executescript("""
            CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT, port INTEGER, port_name TEXT,
                category TEXT, level TEXT, country TEXT, attack_time TEXT, timestamp INTEGER, status TEXT DEFAULT 'BANNED');
            CREATE TABLE blacklist (ip TEXT PRIMARY KEY, reason TEXT, timestamp INTEGER, ban_expire INTEGER);
            CREATE TABLE hidden_ips (ip TEXT PRIMARY KEY);
            CREATE TABLE access_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT, path TEXT, status_code INTEGER, timestamp INTEGER);
            CREATE TABLE port_access_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT, port INTEGER, port_name TEXT, action TEXT, timestamp INTEGER);
            """)
            conn.execute("INSERT INTO events (ip, port, port_name, category, level, country, attack_time, timestamp) VALUES (?,?,?,?,?,?,?,?)",
                         ("203.0.113.10", 22, "SSH", "ssh", "极高危", "美国", "10:00:00", now_ts - 60))
            # 18 小时前（跨自然日但在近 24H 内，应计入多维分析 24H）
            conn.execute("INSERT INTO events (ip, port, port_name, category, level, country, attack_time, timestamp) VALUES (?,?,?,?,?,?,?,?)",
                         ("203.0.113.11", 3389, "RDP", "rdp", "高危", "日本", "16:00:00", now_ts - 18 * 3600))
            # 30 小时前（超出 24H，不应计入）
            conn.execute("INSERT INTO events (ip, port, port_name, category, level, country, attack_time, timestamp) VALUES (?,?,?,?,?,?,?,?)",
                         ("203.0.113.12", 445, "SMB", "smb", "极高危", "德国", "04:00:00", now_ts - 30 * 3600))
            conn.execute("INSERT INTO events (ip, port, port_name, category, level, country, attack_time, timestamp) VALUES (?,?,?,?,?,?,?,?)",
                         ("198.51.100.99", 80, "HTTP", "web", "高危", "中国", "10:00:01", now_ts - 30))
            conn.execute("INSERT INTO hidden_ips (ip) VALUES ('198.51.100.99')")
            conn.execute("INSERT INTO blacklist (ip, reason) VALUES ('203.0.113.10', 'SSH')")
            conn.execute("INSERT INTO blacklist (ip, reason) VALUES ('198.51.100.99', 'HIDDEN')")
            conn.execute("INSERT INTO access_logs (ip, path, status_code, timestamp) VALUES ('203.0.113.10', '/.env', 200, ?)", (now_ts - 60,))
            conn.execute("INSERT INTO access_logs (ip, path, status_code, timestamp) VALUES ('198.51.100.99', '/.git', 404, ?)", (now_ts - 30,))
            conn.execute("INSERT INTO port_access_logs (ip, port, port_name, action, timestamp) VALUES ('203.0.113.10', 3389, 'RDP', 'INTERCEPTED', ?)", (now_ts - 60,))
            conn.execute("INSERT INTO port_access_logs (ip, port, port_name, action, timestamp) VALUES ('203.0.113.11', 22, 'SSH', 'PROBE', ?)", (now_ts - 18 * 3600,))
            conn.commit()
            conn.close()

            def _get_db():
                c = sqlite3.connect(db_path)
                c.row_factory = sqlite3.Row
                return c

            pc = {"enabled": True, "base_url": "https://poster.example.com", "push_key": "pst_k", "channel": "portguard"}
            cfg_ok = {
                "node_name": "韩服节点",
                "defense_paused": False,
                "trap_ports": [{"port": 22, "enabled": True}],
                "cluster_sync": {"enabled": True, "cluster_nodes": [
                    {"ip": "203.0.113.50", "port": 9098, "remark": "节点A", "status": "在线"},
                ]},
            }
            pn._LIVE_CARD_LAST_STATE.clear()
            with patch.object(pn, "get_db", side_effect=_get_db), \
                 patch.object(pn, "load_config", return_value=cfg_ok):
                # 24H 安全态势总览卡：融合端口探测、拦截、Web 异常与集群在线概览，排除 30h 前与 hidden_ips
                ov1, ov_key = pn._build_live_card_payload(pc, tasks[0], strategy="live_overview")
                self.assertEqual(ov_key, "portguard-live-overview:lc_all")
                self.assertEqual(ov1["card_state"], "live")
                self.assertEqual(ov1["stale_after"], 360)
                self.assertFalse(ov1["notify"])
                ov_metrics = {m["key"]: m["value"] for m in ov1["blocks"][0]["items"]}
                self.assertEqual(ov_metrics["probes"], "3")
                self.assertEqual(ov_metrics["events"], "2")
                self.assertEqual(ov_metrics["bans"], "1")
                self.assertEqual(ov_metrics["web"], "1 / 1")
                self.assertIn("24H", ov1["subtitle"])
                self.assertIn("协同 1/1", ov1["subtitle"])
                self.assertIn("/.env", str(ov1["blocks"]))
                self.assertNotIn("/.git", str(ov1["blocks"]))

                # 切换到暂停态：首次异常跃迁 notify=True，连续第二次保持静默 notify=False
                cfg_paused = dict(cfg_ok, defense_paused=True)
                with patch.object(pn, "load_config", return_value=cfg_paused):
                    ov2, _ = pn._build_live_card_payload(pc, tasks[0], strategy="live_overview")
                    ov3, _ = pn._build_live_card_payload(pc, tasks[0], strategy="live_overview")
                self.assertEqual(ov2["card_state"], "warning")
                self.assertTrue(ov2["notify"])
                self.assertFalse(ov3["notify"])

                # 恢复正常后再出现集群节点离线：状态跃迁到 warning 并触发提醒
                pn._LIVE_CARD_LAST_STATE[ov_key] = "live"
                cfg_offline = dict(cfg_ok, cluster_sync={"enabled": True, "cluster_nodes": [
                    {"ip": "203.0.113.50", "port": 9098, "remark": "节点A", "status": "在线"},
                    {"ip": "203.0.113.51", "port": 9098, "remark": "节点B", "status": "离线超时"},
                ]})
                with patch.object(pn, "load_config", return_value=cfg_offline):
                    ov4, _ = pn._build_live_card_payload(pc, tasks[0], strategy="live_overview")
                self.assertEqual(ov4["card_state"], "warning")
                self.assertTrue(ov4["notify"])
                self.assertIn("协同 1/2", ov4["subtitle"])

                # 旧版策略名 live_traffic / live_cluster 兼容路由到 24H 安全态势总览卡
                ov_compat, compat_key = pn._build_live_card_payload(pc, tasks[0], strategy="live_traffic")
                self.assertEqual(compat_key, "portguard-live-overview:lc_all")
                self.assertEqual(ov_compat["title"], ov1["title"])
        finally:
            try:
                os.unlink(db_path)
            except OSError:
                pass

    def test_live_wave_lifecycle_and_auto_retract(self):
        cfg = {
            "poster_push": {
                "enabled": True,
                "base_url": "https://poster.example.com",
                "push_key": "pst_k",
                "channel": "portguard",
                "tasks": [{
                    "id": "lw1", "name": "攻击潮追踪", "type": "live_card",
                    "events": ["live_wave"], "enabled": True,
                    "threshold": 2, "window": 60, "auto_unpin_after": 300, "notify_on_alert": True,
                }],
            }
        }
        pn._RECENT_BANS.clear()
        pn._WAVE_CARD_STATE.clear()
        upserts = []
        patches = []
        deletes = []

        class _MockCardClient(object):
            def upsert_live_card(self, key, payload):
                upserts.append((key, payload))
                return {"ok": True}
            def patch_live_card(self, key, **kwargs):
                patches.append((key, kwargs))
                return {"ok": True}
            def delete_card(self, key):
                deletes.append(key)
                return {"ok": True}

        threads = []
        real_thread = pn.threading.Thread

        def _track(*args, **kwargs):
            t = real_thread(*args, **kwargs)
            threads.append(t)
            return t

        with patch.object(pn, "validate_endpoint", return_value=(True, "")), \
             patch.object(pn, "_build_client", return_value=_MockCardClient()), \
             patch.object(pn, "_query_all", return_value=[]), \
             patch.object(pn.threading, "Thread", side_effect=_track):
            # 1. 第 1 个 IP 未达阈值
            pn._record_ban("203.0.113.1", cfg=cfg, port=22, level="高危")
            self.assertEqual(len(upserts), 0)
            # 2. 第 2 个 IP 达到阈值 -> 激活攻击潮追踪卡（notify=True）
            pn._record_ban("203.0.113.2", cfg=cfg, port=22, level="极高危")
            for t in threads:
                t.join(timeout=2)
            threads.clear()
            self.assertEqual(len(upserts), 1)
            self.assertEqual(upserts[0][0], "portguard-live-wave:lw1")
            self.assertTrue(upserts[0][1]["notify"])
            self.assertEqual(upserts[0][1]["card_state"], "live")

            # 3. 持续期间再来新 IP（模拟超过 3s 节流间隔） -> patch_live_card 增量追加
            pn._WAVE_CARD_STATE["lw1"]["last_patch_ts"] -= 10.0
            pn._record_ban("203.0.113.3", cfg=cfg, port=3389, level="高危")
            for t in threads:
                t.join(timeout=2)
            threads.clear()
            self.assertEqual(len(patches), 1)
            self.assertEqual(patches[0][1]["timeline_append"]["title"], "203.0.113.3")
            self.assertFalse(patches[0][1]["notify"])

            # 4. 窗口恢复平静后 -> 自动流转 completed + auto_unpin_after=300
            pn._settle_wave_card_if_quiet(cfg["poster_push"], cfg["poster_push"]["tasks"][0],
                                          now_ts=time.time() + 120)
            for t in threads:
                t.join(timeout=2)
            threads.clear()
            self.assertEqual(len(patches), 2)
            self.assertEqual(patches[1][1]["card_state"], "completed")
            self.assertEqual(patches[1][1]["auto_unpin_after"], 300)

            # 5. 停用或删除实时卡任务时 -> 自动调用 delete_card 撤回置顶卡
            old_pp = cfg["poster_push"]
            new_pp = dict(old_pp, tasks=[])
            cnt = pn.retract_removed_live_cards(old_pp, new_pp)
            for t in threads:
                t.join(timeout=2)
            self.assertEqual(cnt, 1)
            self.assertEqual(deletes, ["portguard-live-wave:lw1"])

    def test_delete_and_patch_fallback_to_normalized_card_key(self):
        from core.poster_client import PosterClient, PosterPushError
        client = PosterClient("https://poster.example.com", "pst_key", max_retries=0)
        calls = []

        def _fake_request(method, path, payload=None):
            calls.append((method, path))
            if "%3A" in path:
                raise PosterPushError("HTTP 404: card not found", status=404, retryable=False)
            return {"ok": True}

        with patch.object(client, "_request", side_effect=_fake_request):
            res_p = client.patch_live_card("portguard-live-wave:task_1", card_state="completed")
            res_d = client.delete_card("portguard-live-traffic:task_1")

        self.assertTrue(res_p["ok"])
        self.assertTrue(res_d["ok"])
        self.assertEqual(calls, [
            ("PATCH", "/api/v1/cards/portguard-live-wave%3Atask_1"),
            ("PATCH", "/api/v1/cards/portguard-live-wave-task_1"),
            ("DELETE", "/api/v1/cards/portguard-live-traffic%3Atask_1"),
            ("DELETE", "/api/v1/cards/portguard-live-traffic-task_1"),
        ])


if __name__ == "__main__":
    unittest.main()
