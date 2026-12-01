"""Shared HK-only optional entry and bounded per-node speed job UI.

This module never reads node credentials, opens network sockets, or logs results.
Only the existing authenticated panel supplies the helper runner.
"""
from __future__ import annotations

import copy
import base64
import hashlib
import html
import re
import secrets
import threading
import time
import urllib.parse

_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}')
_RESULT_KEYS = {'status', 'actual_bytes', 'duration_seconds', 'mbps', 'ttfb_seconds',
                'expected_exit_ip', 'before_exit_ip', 'after_exit_ip', 'verified', 'errors', 'scope'}


def hy2_section(name: str, hy2_uri: str, hy2_clash_url: str, server_id: str) -> str:
    if server_id != 'hk' or not hy2_uri:
        return ''
    if not _NAME.fullmatch(name) or not isinstance(hy2_uri, str) or not hy2_uri.startswith('hysteria2://') or len(hy2_uri) > 4096:
        raise ValueError('invalid optional entry')
    escaped = html.escape(name, quote=True)
    uri = html.escape(hy2_uri, quote=True)
    config = html.escape(hy2_clash_url, quote=True)
    quoted = urllib.parse.quote(name, safe='')
    return f'''<div class="uri-panel"><h3>Hysteria2 · QUIC 可选入口</h3>
<p class="hint">使用 UDP/443；仍绑定当前节点的同一个固定出口，不会自动切换 IP。旧稳定入口继续保留。需支持 Hysteria2 的客户端。</p>
<img class="qr" src="/hy2-qr/{quoted}.png?server_id=hk" alt="{escaped} Hysteria2 二维码">
<div class="uri-field"><input type="text" value="{uri}" readonly aria-label="Hysteria2 URL"><div class="uri-actions"><a class="btn primary" href="{uri}">打开 Hysteria2 入口</a></div></div>
<h3>Hysteria2 可选订阅（Mihomo / Clash Verge）</h3><p class="hint">这是独立订阅；原订阅不变，避免旧 Clash 无法识别新协议。入口为手动选择，不自动回退。</p>
<div class="uri-field"><input type="text" value="{config}" readonly aria-label="Hysteria2 Clash 配置 URL"><div class="uri-actions"><a class="btn primary" href="{config}">检查 Hysteria2 配置地址</a></div></div>
<p><a class="btn small ghost" href="/speed/{quoted}?server_id=hk">测试此节点出口速度</a></p></div>'''


def speed_content(name: str, server_id: str, csrf: str) -> str:
    if server_id != 'hk' or not _NAME.fullmatch(name):
        raise ValueError('invalid speed test scope')
    safe_name = html.escape(name, quote=True)
    safe_csrf = html.escape(csrf, quote=True)
    return rf'''<a class="back" href="/">← 返回节点列表</a><section class="card pad">
<h2>{safe_name} · 固定出口测速</h2>
<p class="hint">服务器 → 当前节点的固定上游 → Cloudflare，最多下载 5 MB，正常总预算 35 秒，异常进程超时兜底 55 秒。先后核验实际出口，不切换节点、不回退直连。</p>
<p class="hint">这是服务器侧出口速度，不代表你手机或电脑到香港的完整线路速度，也不是公网 Hysteria2 握手测试。结果不会更改节点或固定 IP。</p>
<form id="speed-form" method="post" action="/speed/start"><input type="hidden" name="csrf" value="{safe_csrf}"><input type="hidden" name="server_id" value="hk"><input type="hidden" name="name" value="{safe_name}"><button class="btn primary" type="submit">开始测速（最多 5 MB）</button></form>
<p id="speed-state" role="status" aria-live="polite">尚未开始</p><pre id="speed-result" class="mono" style="white-space:pre-wrap;overflow-wrap:anywhere"></pre></section>
<script>(()=>{{const form=document.getElementById('speed-form'),state=document.getElementById('speed-state'),out=document.getElementById('speed-result'),button=form.querySelector('button');let running=false;
const read=async r=>{{if(!r.ok){{let d;try{{d=await r.json()}}catch(e){{throw Error('请求失败，请刷新页面后重试')}}throw Error(d.error||'请求失败')}}return r.json()}};
form.addEventListener('submit',async e=>{{e.preventDefault();if(running)return;running=true;button.disabled=true;out.textContent='';state.textContent='正在排队并核验出口…';try{{const job=await read(await fetch('/speed/start',{{method:'POST',body:new URLSearchParams(new FormData(form)),credentials:'same-origin'}}));const limit=Date.now()+85000;let done=false;while(Date.now()<limit){{await new Promise(r=>setTimeout(r,800));const row=await read(await fetch('/speed/status/'+encodeURIComponent(job.id),{{credentials:'same-origin',cache:'no-store'}}));if(row.state==='running'){{state.textContent='测试中：核验出口并限时下载，请勿重复发起';continue}}const r=row.result||{{}};state.textContent=r.verified&&r.status==='completed'?'测试完成，出口一致':'测试未通过；没有自动换节点或回退';const speed=Number.isFinite(r.mbps)?r.mbps.toFixed(2)+' Mbps（'+(r.mbps/8).toFixed(2)+' MB/s）':'未获得有效速度';out.textContent=['节点：'+row.node_name,'状态：'+(r.status||'failed'),'下载速度：'+speed,'实际接收：'+(r.actual_bytes||0)+' 字节','下载用时：'+(r.duration_seconds||0)+' 秒','预期出口：'+(r.expected_exit_ip||'未配置'),'测试前出口：'+(r.before_exit_ip||'未获得'),'测试后出口：'+(r.after_exit_ip||'未获得'),'错误：'+(Array.isArray(r.errors)?r.errors.join(', '):'未知'),'范围：服务器侧固定出口，不代表当前设备全程速度'].join('\n');done=true;break}}if(!done)throw Error('页面等待超时，请稍后重试；后台任务有独立时间上限')}}catch(err){{state.textContent=err.message||'测速请求失败'}}finally{{running=false;button.disabled=false}}}})}})();</script>'''


def speed_csp() -> str:
    """Allow only this fixed, non-interpolated polling script and same-origin fetch."""
    body = speed_content('CSP-CHECK', 'hk', 'unused')
    script = body.split('<script>', 1)[1].split('</script>', 1)[0]
    digest = base64.b64encode(hashlib.sha256(script.encode('utf-8')).digest()).decode('ascii')
    return "script-src 'sha256-" + digest + "'; connect-src 'self'; "


class SpeedJobs:
    def __init__(self, *, ttl: float = 600, max_jobs: int = 50):
        self._lock = threading.Lock()
        self._jobs = {}
        self._running = set()
        self._ttl = ttl
        self._max = max_jobs

    def _public(self, row):
        return copy.deepcopy({key: value for key, value in row.items() if key not in {'owner', 'created'}})

    def start(self, owner: str, server_id: str, name: str, runner) -> dict:
        if not owner or server_id != 'hk' or not _NAME.fullmatch(name):
            raise ValueError('无效测速请求')
        with self._lock:
            now = time.monotonic()
            self._jobs = {key: row for key, row in self._jobs.items()
                          if row['state'] == 'running' or now - row['created'] < self._ttl}
            if server_id in self._running:
                raise ValueError('香港服务器已有测速任务，请稍后再试')
            if len(self._jobs) >= self._max:
                finished = [key for key, row in self._jobs.items() if row['state'] != 'running']
                if not finished:
                    raise ValueError('测速任务繁忙，请稍后再试')
                del self._jobs[min(finished, key=lambda key: self._jobs[key]['created'])]
            ident = secrets.token_hex(16)
            row = {'id': ident, 'owner': owner, 'created': now, 'state': 'running',
                   'server_id': server_id, 'node_name': name}
            self._jobs[ident] = row
            self._running.add(server_id)
            initial = self._public(row)
        def execute():
            try:
                raw = runner()
                if not isinstance(raw, dict) or raw.get('status') not in {'completed', 'failed', 'partial', 'busy', 'isolated'}:
                    raise ValueError('invalid speed result')
                result = {key: value for key, value in raw.items() if key in _RESULT_KEYS}
                state = 'completed' if result.get('status') == 'completed' and result.get('verified') is True else 'failed'
            except Exception:
                result = {'status': 'failed', 'verified': False, 'errors': ['SPEED_TEST_FAILED']}
                state = 'failed'
            with self._lock:
                row.update(state=state, result=result)
                self._running.discard(server_id)
        try:
            threading.Thread(target=execute, name='hk-node-speed', daemon=True).start()
        except Exception:
            with self._lock:
                self._running.discard(server_id)
                self._jobs.pop(ident, None)
            raise ValueError('无法启动测速任务') from None
        return initial

    def get(self, owner: str, ident: str) -> dict:
        if not re.fullmatch(r'[0-9a-f]{32}', ident):
            raise ValueError('测速任务不存在或已过期')
        with self._lock:
            row = self._jobs.get(ident)
            if not row or row['owner'] != owner or (row['state'] != 'running' and time.monotonic() - row['created'] >= self._ttl):
                raise ValueError('测速任务不存在或已过期')
            return self._public(row)
