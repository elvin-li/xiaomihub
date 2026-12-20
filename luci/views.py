"""Embedded XiaomiHub LuCI identity console HTML/CSS/JS views (pre-compressed)."""
from __future__ import annotations

import gzip
import json

IDENTITY_HTML = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Xiaomi Hub 管理 · 身份与蓝牙配置</title>
<style>
:root { color-scheme: light dark; --bg:#f3f5f9; --card:#fff; --sb:#f8fafd; --text:#18202c; --muted:#556070; --line:#c9d1dc; --edge:#7a8595; --accent:#1457c8; --accent-soft:#ebf2ff; --ink:#fff; --ok:#16692f; --ok-bg:#e7f6ec; --err:#b3261e; --err-bg:#fdecea; --warn:#6f3a00; --warn-bg:#fff3dc; --soft:#eef1f6; --track:#6f7a8b; --focus:#b54708; --sh-card:0 1px 3px rgba(15,23,42,.05); --sh-bar:0 2px 8px rgba(15,23,42,.05); }
@media (prefers-color-scheme: dark) {
  :root { --bg:#0e1319; --card:#161c25; --sb:#121821; --text:#e8edf4; --muted:#9ba8ba; --line:#364152; --edge:#66758a; --accent:#7db0ff; --accent-soft:#1a2c47; --ink:#0a1626; --ok:#6fd696; --ok-bg:#12281b; --err:#ff9a8f; --err-bg:#321816; --warn:#f5cd84; --warn-bg:#2a2110; --soft:#1d2530; --track:#7d8a9d; --focus:#ffb454; --sh-card:0 1px 3px rgba(0,0,0,.28); --sh-bar:0 2px 8px rgba(0,0,0,.3); }
}
*{box-sizing:border-box}
html{scrollbar-gutter:stable;accent-color:var(--accent)}
body{font:15px/1.5 -apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei",sans-serif;margin:0;background:var(--bg);color:var(--text);-webkit-text-size-adjust:100%}
.shell{display:grid;grid-template-columns:260px minmax(0,1fr);min-block-size:100dvh}
.sidebar{position:sticky;top:0;block-size:100dvh;overflow-y:auto;overscroll-behavior:contain;display:flex;flex-direction:column;gap:18px;padding:18px 14px;background:var(--sb);border-inline-end:1px solid var(--line)}
.brand{display:flex;align-items:center;gap:10px;font-size:1.05rem;font-weight:700;margin:0;padding:2px 4px}
.brand small{display:block;font-size:12px;font-weight:400;color:var(--muted)}
svg{width:20px;height:20px;flex:none;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
.brand svg{width:34px;height:34px;padding:7px;border-radius:10px;background:var(--accent);color:var(--ink)}
.side-nav{display:flex;flex-direction:column;gap:4px;flex:1 1 auto}
.nav-item{position:relative;display:flex;align-items:center;gap:10px;padding:9px 12px;border-radius:8px;font-size:14px;font-weight:500;color:var(--muted);text-decoration:none;white-space:nowrap}
.nav-item::before{content:"";width:7px;height:7px;border-radius:50%;background:currentColor;opacity:.45;flex:none}
.nav-item:hover{background:var(--soft);color:var(--text)}
.nav-item[aria-current="page"]{background:var(--accent-soft);color:var(--accent);font-weight:650}
.nav-item[aria-current="page"]::before{opacity:1}
.nav-item[aria-current="page"]::after{content:"";position:absolute;inset-inline-start:0;inset-block:7px;border-inline-start:3px solid var(--accent);border-radius:3px}
.side-foot{display:grid;gap:8px;padding:12px;border-radius:10px;border:1px solid var(--line);background:var(--soft)}
.side-foot b{font-size:12px;color:var(--text)}
.side-meta{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11.5px;color:var(--muted);line-height:1.45;margin:0;white-space:pre-line;overflow-wrap:anywhere}
.main-col{min-width:0;display:flex;flex-direction:column}
.topbar{position:sticky;top:0;z-index:20;background:var(--card);border-bottom:1px solid var(--line);box-shadow:var(--sh-bar)}
.topbar-in{display:flex;align-items:safe center;justify-content:space-between;gap:12px;flex-wrap:wrap;max-inline-size:1280px;inline-size:100%;margin-inline:auto;padding:12px 24px}
.topbar-head{min-width:0;display:grid;gap:2px}
.topbar-title{font-size:1.05rem;font-weight:700;margin:0}
.topbar-sub{font-size:12.5px;color:var(--muted);margin:0}
.top-acts{display:flex;align-items:safe center;gap:8px;flex-wrap:wrap;margin-inline-start:auto}
.top-acts .badge,.top-acts button.sm{display:inline-flex;align-items:center;justify-content:center;block-size:30px;min-block-size:30px;min-height:30px;margin:0;padding:0 12px;font-size:12px;font-weight:600;line-height:1;white-space:nowrap;box-sizing:border-box;text-box:trim-both cap alphabetic}
.workspace{flex:1 1 auto;padding:20px 24px 36px;max-width:1280px;width:100%;margin:0 auto;display:block}
[data-pane]{margin:0;padding:0;border:0;background:transparent}
.pane-body{display:grid;gap:16px}
.pane-cols{display:grid;gap:16px;align-items:start}
.cols-2-even{grid-template-columns:repeat(2,minmax(0,1fr))}
.cols-id{grid-template-columns:minmax(0,1.65fr) minmax(290px,1fr)}
.cols-ble{grid-template-columns:minmax(0,1.35fr) minmax(300px,1fr)}
.cols-off{grid-template-columns:minmax(320px,1fr) minmax(0,1.35fr)}
.stack{display:grid;gap:16px;min-width:0}
.card{padding:18px;border-radius:12px;border:1px solid var(--line);background:var(--card);box-shadow:var(--sh-card);min-width:0;contain:layout style}
section.card{display:grid;gap:12px;align-content:start}
section.card>.hint,section.card>.warn,section.card>.card-head{margin:0}
.card-head{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:6px}
.card-head h2,.card-head h1{margin:0}
.auth-bar{padding:14px 16px;border-radius:12px;border:2px solid var(--accent);background:var(--card);box-shadow:var(--sh-card);margin-bottom:16px}
[hidden]{display:none!important}
.auth-pill{cursor:pointer}
.auth-pill:hover{border-color:var(--accent)}
h1,h2{font-size:1rem;font-weight:650;margin:0 0 4px;display:flex;align-items:center;gap:8px}
h1 svg,h2 svg{color:var(--accent)}
p,label,legend{color:var(--text)}
code{font-size:.9em;padding:1px 5px;border-radius:4px;background:var(--soft);overflow-wrap:anywhere}
.hint{color:var(--muted);font-size:13px;margin:0 0 10px}
p.warn{font-size:13px;margin:0 0 10px;padding:9px 12px;border-radius:8px;color:var(--warn);border:1px solid var(--warn);border-inline-start:3px solid var(--warn);background:var(--warn-bg)}
.danger-box{display:grid;gap:10px;padding:12px;border-radius:8px;border:1px solid var(--err);background:var(--err-bg)}
.danger-box p{margin:0;font-size:12.5px;color:var(--err)}
.badge{display:inline-flex;align-items:center;margin:0;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:600;border:1px solid var(--line);background:var(--soft);color:var(--text);white-space:nowrap}
.badge.ok{color:var(--ok);background:var(--ok-bg);border-color:var(--ok)}
.badge.warn{color:var(--warn);background:var(--warn-bg);border-color:var(--warn)}
.badge.err{color:var(--err);background:var(--err-bg);border-color:var(--err)}
.tiles{display:grid;gap:14px;grid-template-columns:repeat(4,minmax(0,1fr))}
.tile{padding:12px 14px;border-radius:10px;border:1px solid var(--line);background:var(--soft);display:grid;gap:6px;align-content:start;contain:layout style}
.tile b{font-size:12px;color:var(--muted);font-weight:600}
.tile .badge{justify-self:start}
.guide summary,.adv summary{cursor:pointer;font-weight:600;font-size:14px;list-style:none;display:flex;align-items:center;justify-content:space-between;gap:8px}
.guide summary::after,.adv summary::after{content:"+";font-weight:700;color:var(--accent)}
.guide[open] summary::after,.adv[open] summary::after{content:"-"}
.guide-grid{margin-top:12px}
.path-card{padding:12px 14px;border-radius:10px;border:1px solid var(--line);background:var(--soft);font-size:13px;display:grid;gap:8px;align-content:start}
.path-card h3{margin:0;font-size:14px;color:var(--accent)}
.path-card ol{margin:0;padding-left:18px;display:grid;gap:5px}
.quick-grid{display:grid;gap:14px;grid-template-columns:repeat(3,minmax(0,1fr))}
.quick-card{display:grid;gap:8px;align-content:space-between}
.quick-card h3{margin:0;font-size:14.5px;font-weight:650}
.quick-card p{margin:0;font-size:13px;color:var(--muted)}
.btn-link{justify-self:end;display:inline-flex;align-items:center;gap:4px;font-size:12.5px;font-weight:600;color:var(--accent);text-decoration:none;padding:4px 10px;border-radius:999px;border:1px solid var(--line);background:var(--soft)}
.btn-link:hover{border-color:var(--accent);background:var(--accent-soft)}
.adv{border:1px solid var(--line);border-radius:10px;padding:10px 12px;background:var(--soft)}
.adv fieldset{border:0;padding:10px 0 0;background:transparent}
form{display:grid;gap:14px;margin:0}
fieldset{display:grid;gap:12px;margin:0;padding:14px;min-width:0;border-radius:10px;border:1px solid var(--line);background:var(--soft)}
legend{font-size:13px;font-weight:650;padding:0 6px}
.field{display:grid;gap:4px;align-content:start;min-width:0;font-size:13px}
.field-hint{color:var(--muted);font-size:12px}
label{font-size:13px;font-weight:500}
input[type=text],input[type=password],input[type=number],select,textarea{font:inherit;font-size:max(1rem,1em);width:100%;min-height:40px;padding:7px 10px;border:1px solid var(--edge);border-radius:8px;background:var(--card);color:var(--text)}
.pw-wrap{position:relative;display:flex;align-items:center}
.pw-wrap input{padding-right:42px}
.pw-btn{position:absolute;right:4px;min-height:32px;min-width:34px;padding:2px 6px;border:0;background:transparent;color:var(--muted);font-size:14px}
textarea,.mono-input{resize:vertical;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px}
.mono-input{min-height:72px}
input::placeholder,textarea::placeholder{color:var(--muted);opacity:1}
input:hover,select:hover,textarea:hover{border-color:var(--text)}
:is(input,select,textarea,button,a,summary,[role="button"]):focus-visible{outline:3px solid var(--focus);outline-offset:2px}
input:user-invalid{border-color:var(--err)}
input[type=checkbox]{width:18px;height:18px;margin:0;accent-color:var(--accent);cursor:pointer;flex:none}
input[switch]{appearance:none;-webkit-appearance:none;width:42px;height:24px;border-radius:12px;background:var(--track);position:relative;transition:background .15s;flex:none}
input[switch]::before{content:"";position:absolute;top:3px;left:3px;width:18px;height:18px;border-radius:50%;background:#fff;transition:transform .15s}
input[switch]:checked{background:var(--accent)}
input[switch]:checked::before{transform:translateX(18px);background:var(--ink)}
.row,.switch-row{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.switch-card{padding:10px 12px;border-radius:10px;border:1px solid var(--line);background:var(--soft);justify-content:space-between}
.switch-row label,.check{font-size:13.5px;font-weight:500;cursor:pointer;display:flex;gap:10px;align-items:center}
.grid-2{display:grid;gap:12px;grid-template-columns:repeat(2,minmax(0,1fr))}
.grid-3{display:grid;gap:12px;grid-template-columns:repeat(3,minmax(0,1fr))}
.full{grid-column:1 / -1}
.grow{flex:1 1 14rem}
.end{align-self:end}
.act-bar{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;padding:12px 16px;border-radius:12px;border:1px solid var(--line);background:var(--card);box-shadow:var(--sh-card)}
.act-btns{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-left:auto}
button{font:inherit;font-size:max(1rem,1em);font-weight:500;padding:7px 14px;min-height:38px;border-radius:8px;border:1px solid var(--edge);background:var(--card);color:var(--text);cursor:pointer}
button.sm{font-size:12px;min-height:30px;padding:4px 11px;border-radius:999px}
button:hover{border-color:var(--text)}
button.primary{background:var(--accent);color:var(--ink);border-color:var(--accent)}
button.primary:hover{filter:brightness(1.08)}
button.danger{color:var(--err);border-color:var(--err);background:var(--card)}
button:disabled{opacity:.55;cursor:wait}
.status{margin:0;padding:8px 12px;border-radius:8px;border-left:4px solid var(--accent);background:var(--soft);color:var(--text);font-size:12.5px;overflow-wrap:anywhere}
.status:empty,.msg:empty,p.ok:empty,p.err:empty{padding:0;border:0}
.msg,p.ok,p.err{margin:0;padding:8px 12px;border-radius:8px;font-size:13.5px;overflow-wrap:anywhere}
p.ok{color:var(--ok);background:var(--ok-bg)}
p.err{color:var(--err);background:var(--err-bg)}
p.ok::before{content:"\\2713\\00a0"}
p.err::before{content:"\\26A0\\00a0"}
.qr-wrap{display:flex;align-items:center;justify-content:center;padding:10px;border-radius:10px;border:1px dashed var(--edge);background:var(--soft)}
.toast{position:fixed;right:16px;bottom:16px;z-index:40;max-width:24rem;padding:10px 14px;border-radius:10px;border:1px solid var(--line);background:var(--card);color:var(--text);font-size:13px;box-shadow:0 6px 20px rgba(0,0,0,.18)}
.toast.ok{border-color:var(--ok);color:var(--ok);background:var(--ok-bg)}
.toast.err{border-color:var(--err);color:var(--err);background:var(--err-bg)}
footer.hint{text-align:center;margin:20px 0 0;font-size:12px}
@media (max-width:1100px){.tiles{grid-template-columns:repeat(2,minmax(0,1fr))}.cols-id,.cols-ble,.cols-off,.cols-2-even,.quick-grid{grid-template-columns:1fr}}
@media (max-width:960px){.shell{grid-template-columns:minmax(0,1fr)}.sidebar{position:static;block-size:auto;min-width:0;max-width:100%;overflow:visible;border-inline-end:0;border-bottom:1px solid var(--line);padding:12px 14px;gap:10px}.side-nav{flex-direction:row;max-width:100%;overflow-x:auto;overscroll-behavior-x:contain;scroll-snap-type:inline proximity;padding-bottom:2px}.nav-item{flex:none;scroll-snap-align:start;border-radius:999px;padding:6px 12px}.nav-item[aria-current="page"]::after{inset-inline:12px;inset-block:auto 0;border-inline-start:0;border-block-end:3px solid var(--accent)}.side-foot{grid-template-columns:1fr auto;align-items:center}.topbar-in{padding:10px 14px}.workspace{padding:14px 14px 28px}}
@media (max-width:560px){.tiles,.grid-2,.grid-3{grid-template-columns:1fr}.side-foot{grid-template-columns:1fr}.top-acts{margin-inline-start:0}.act-btns>button,.row>button{flex:1 1 auto}}
@media (pointer:coarse){button,input[type=text],input[type=password],input[type=number]{min-height:44px}button.sm,.top-acts .badge,.top-acts button.sm{block-size:34px;min-block-size:34px;min-height:34px}.pw-btn{min-height:38px}}
@media (prefers-reduced-motion:reduce){input[switch],input[switch]::before{transition:none}}
</style>
</head>
<body>
<div class="shell">
<aside class="sidebar">
<p class="brand"><svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="2.5"/><path d="M12 3v6.5M12 14.5V21M3.5 8l6.3 3.6M14.2 12.4l6.3 3.6M20.5 8l-6.3 3.6M9.8 12.4L3.5 16"/></svg><span>Xiaomi Hub 管理<small>身份 · Mesh · 蓝牙网关 · HA</small></span></p>
<nav class="side-nav" aria-label="页面分区">
<a class="nav-item" href="#health-strip" data-tab="overview" aria-current="page">总览与向导</a>
<a class="nav-item" href="#sec-identity" data-tab="identity">身份与容灾</a>
<a class="nav-item" href="#sec-ble" data-tab="ble">蓝牙与 Mesh 网关</a>
<a class="nav-item" href="#sec-link" data-tab="bridge">本地联动桥接</a>
<a class="nav-item" href="#sec-offline" data-tab="offline">离线模式与密钥</a>
</nav>
<div class="side-foot">
<b>当前运行节点</b>
<p class="side-meta">状态加载中…</p>
<button type="button" id="geek-btn" class="sm">打开极客版 (:18086)</button>
</div>
</aside>

<div class="main-col">
<header class="topbar">
<div class="topbar-in">
<div class="topbar-head">
<p class="topbar-title">总览与向导</p>
<p class="topbar-sub">全局中枢角色、通道状态与双路径快速接入指南</p>
</div>
<div class="top-acts">
<span id="hdr-role" class="badge warn">加载中</span>
<span id="hdr-auth" class="badge auth-pill" role="button" tabindex="0">未解锁</span>
<button type="button" id="logout-btn" class="sm" hidden>退出会话</button>
<button type="button" id="diag-copy" class="sm">复制诊断摘要</button>
</div>
</div>
</header>

<main class="workspace">
<section class="auth-bar" id="auth-box" hidden aria-labelledby="auth-heading">
<h2 id="auth-heading">管理密码解锁</h2>
<p class="hint">保存配置需先用管理密码解锁当前标签页（首次启动自动生成并写入 <code>identity/current/luci_password</code>，权限 <code>0600</code>；或通过环境变量 <code>LUCI_PASSWORD</code> 指定）。</p>
<form id="auth-form" method="POST" aria-labelledby="auth-heading">
<div class="row">
<div class="field grow"><label for="auth-pwd">管理密码</label><div class="pw-wrap"><input id="auth-pwd" name="admin_password" type="password" autocomplete="current-password" required><button type="button" class="pw-btn" id="pw-auth" data-pw="auth-pwd" aria-label="显示密码" aria-pressed="false">👁</button></div></div>
<button class="primary end" type="submit" id="auth-btn">解锁</button>
</div>
<p id="auth-msg" class="msg" role="status" aria-live="polite"></p>
</form>
</section>

<div data-pane="overview">
<div class="pane-body">
<section class="card" id="health-strip" aria-labelledby="health-heading">
<div class="card-head"><h2 id="health-heading">运行总览</h2><span class="hint" style="margin:0">实时汇总中枢角色、密钥与通道</span></div>
<div class="tiles">
<div class="tile"><b>中枢角色与主网关</b><span id="tile-role" class="badge warn">加载中</span><span class="field-hint" id="tile-role-sub"></span></div>
<div class="tile"><b>身份与云状态</b><span id="tile-id" class="badge warn">加载中</span><span class="field-hint" id="tile-id-sub"></span></div>
<div class="tile"><b>BLE / Mesh 设备与扫描源</b><span id="tile-ble" class="badge warn">加载中</span><span class="field-hint" id="tile-ble-sub"></span></div>
<div class="tile"><b>Home Assistant 联动</b><span id="tile-ha" class="badge warn">加载中</span><span class="field-hint" id="tile-ha-sub"></span></div>
</div>
</section>

<details class="card guide" id="guide-box" open>
<summary>快速部署向导（Path A 扫码/纯离线主中枢 vs Path B 闲置小米路由器主备容灾）</summary>
<div class="grid-2 guide-grid">
<div class="path-card">
<h3>Path A：扫码 / 纯离线主中枢</h3>
<ol><li>无硬件主中枢时在 <a href="#sec-offline" data-tab="offline">离线模式</a> 开启纯离线与独立升主。</li><li>扫码一次性拉取密钥（用后即焚）或导入 JSON/BindKey。</li><li>在 <a href="#sec-ha" data-tab="bridge">HA MQTT</a> 或 <a href="#sec-link" data-tab="bridge">UniHome Link</a> 本地直连。</li></ol>
<a class="btn-link" href="#sec-offline" data-tab="offline">前往离线与密钥 →</a>
</div>
<div class="path-card">
<h3>Path B：闲置小米路由器主备容灾</h3>
<ol><li>家有现网主中枢时在 <a href="#sec-identity" data-tab="identity">填写身份</a> 导入备用路由 DID/密钥。</li><li>蓝牙网关保持 <code>auto</code> 模式，主中枢在线时作从扫描源。</li><li>主中枢离线时自动升主接管，回归后自动交还。</li></ol>
<a class="btn-link" href="#sec-identity" data-tab="identity">前往身份与容灾 →</a>
</div>
</div>
</details>

<div class="quick-grid">
<section class="card quick-card"><div><h3>蓝牙网关与 BLE Mesh 2.0</h3><p>配置本机蓝牙、ESP32 代理池与 0x1828 Mesh GATT 代理通道。</p></div><a class="btn-link" href="#sec-ble" data-tab="ble">蓝牙设置 →</a></section>
<section class="card quick-card"><div><h3>UniHome Link &amp; HA MQTT</h3><p>同时管理 Link (:18089 / Unix Socket) 与 Home Assistant 自动发现。</p></div><a class="btn-link" href="#sec-link" data-tab="bridge">桥接设置 →</a></section>
<section class="card quick-card"><div><h3>离线密钥库 &amp; 本地固件</h3><p>米家扫码一次性取密、JSON/BindKey 批量导入与极客版免码。</p></div><a class="btn-link" href="#sec-offline" data-tab="offline">密钥与固件 →</a></section>
</div>
</div>
</div>

<div data-pane="identity" hidden="until-found">
<form id="f" action="/api/save" method="POST" aria-labelledby="identity-heading">
<div class="pane-body">
<p class="warn">请填写独立备用路由器的身份，切勿填写正在服役的主路由 DID / 密钥。</p>
<div class="pane-cols cols-id">
<div class="stack">
<section class="card" id="sec-identity" aria-labelledby="identity-heading">
<h1 id="identity-heading">填写身份</h1>
<p class="hint">写入 <code>identity/current</code> 供 <code>request_dinfo</code> 读取，密钥绝不在网页回显。</p>
<div class="grid-2">
<div class="field"><label for="id-did">DID</label><input id="id-did" name="did" type="text" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" placeholder="备用路由 DID"></div>
<div class="field"><label for="id-mac">WAN MAC</label><input id="id-mac" name="mac" type="text" autocorrect="off" autocapitalize="none" spellcheck="false" placeholder="aa:bb:cc:dd:ee:ff"></div>
<div class="field"><label for="id-model">型号</label><input id="id-model" name="model" type="text" value="xiaomi.router.rd08" autocorrect="off" autocapitalize="none" spellcheck="false"></div>
<div class="field"><label for="id-vendor">厂商</label><input id="id-vendor" name="vendor" type="text" value="xiaomi" autocorrect="off" autocapitalize="none" spellcheck="false"></div>
<div class="field"><label for="id-source-host">来源主机</label><input id="id-source-host" name="source_host" type="text" autocorrect="off" autocapitalize="none" spellcheck="false" placeholder="备用路由 IP"></div>
<div class="field end" style="padding-bottom:8px"><label class="check" for="id-bound"><input id="id-bound" name="bound" type="checkbox"> 已绑定米家</label></div>
</div>
</section>

<section class="card">
<fieldset><legend>密钥与口令</legend>
<div class="grid-3">
<div class="field"><label for="id-miot-key">miot_key（出厂密钥）</label><div class="pw-wrap"><input id="id-miot-key" name="miot_key" type="password" autocomplete="new-password" aria-describedby="id-miot-key-hint"><button type="button" class="pw-btn" id="pw-key" data-pw="id-miot-key" aria-label="显示密码" aria-pressed="false">👁</button></div><span id="id-miot-key-hint" class="field-hint">留空保持原值。</span></div>
<div class="field"><label for="id-token">token</label><div class="pw-wrap"><input id="id-token" name="token" type="password" autocomplete="new-password" aria-describedby="id-token-hint"><button type="button" class="pw-btn" id="pw-tok" data-pw="id-token" aria-label="显示密码" aria-pressed="false">👁</button></div><span id="id-token-hint" class="field-hint">留空保持原值。</span></div>
<div class="field"><label for="id-luci-pwd">管理密码</label><div class="pw-wrap"><input id="id-luci-pwd" name="luci_password" type="password" autocomplete="new-password" aria-describedby="id-luci-pwd-hint"><button type="button" class="pw-btn" id="pw-luci" data-pw="id-luci-pwd" aria-label="显示密码" aria-pressed="false">👁</button></div><span id="id-luci-pwd-hint" class="field-hint">留空保持原值；首次启动随机生成至 <code>identity/current/luci_password</code>（<code>0600</code>）。</span></div>
</div>
</fieldset>
</section>
</div>

<div class="stack">
<section class="card">
<h2>凭据存储状态</h2>
<p class="hint">密钥与口令仅单向写入本地安全存储。</p>
<p class="status" id="flags"></p>
</section>
<section class="card">
<fieldset id="sec-mesh"><legend>Mesh 角色</legend>
<p class="status" id="mesh-flags"></p>
<div class="danger-box">
<p>仅在备用路由状态异常或需要重新参与主备选举时重置 Mesh 角色。</p>
<div class="row"><button type="button" id="mesh-reset" class="danger">重置 Mesh</button></div>
</div>
</fieldset>
</section>
</div>
</div>

<div class="act-bar">
<span class="hint" style="margin:0">也可点击右上角「未解锁」徽章随时切换管理会话</span>
<div class="act-btns">
<button type="button" id="show-auth">管理解锁</button>
<button type="button" id="reload">重新载入</button>
<button class="primary" type="submit" id="id-save">写入 identity/current</button>
</div>
</div>
<p id="msg" class="msg" role="status" aria-live="polite"></p>
</div>
</form>
</div>

<div data-pane="ble" hidden="until-found">
<form id="ble-form" action="/api/ble-gateway" method="POST" aria-labelledby="ble-heading">
<div class="pane-body">
<div class="pane-cols cols-ble">
<section class="card" id="sec-ble" aria-labelledby="ble-heading">
<div class="card-head">
<h2 id="ble-heading">蓝牙网关与 BLE Mesh 1.0 / 2.0</h2>
<div class="switch-row"><input id="ble-enabled" name="enabled" type="checkbox" switch checked><label for="ble-enabled">启用普通蓝牙广播网关（MiBeacon 传感器补盲，默认开启）</label></div>
</div>
<p class="hint">保存后热生效（<code>data/local/ble-gateway.json</code>）。普通蓝牙默认开启，Mesh 代理默认关闭。</p>
<fieldset><legend>运行角色与分布式蓝牙源（本机蓝牙 + ESP32 代理池）</legend>
<div class="field"><label for="ble-gw-mode">运行模式（中枢从网关 / 平行直连）</label><select id="ble-gw-mode" name="gateway_mode" aria-describedby="ble-gw-mode-hint"><option value="auto">自动协同（检测到小米中枢即作从网关，离线自动切平行直连）</option><option value="central_slave">强制中枢从网关（由主中枢统一调度上报）</option><option value="parallel">强制平行直连（直接服务 HA / UniHome）</option></select><span id="ble-gw-mode-hint" class="field-hint">auto 连上主中枢 :18883 时同步本机与 ESP32 事件；离线交由本地直控。</span></div>
<div class="grid-2">
<div class="switch-row switch-card"><label for="ble-local-en">使用本机 / 盒子自带蓝牙</label><input id="ble-local-en" name="local_ble_enabled" type="checkbox" switch checked></div>
<div class="switch-row switch-card"><label for="esp-enabled">接入 ESPHome ESP32 蓝牙代理池</label><input id="esp-enabled" name="esphome_enabled" type="checkbox" switch checked></div>
</div>
<div class="field"><label for="esp-proxies">ESP32 蓝牙代理列表（每行：host[:port][,noise_psk[,名称]]）</label><textarea id="esp-proxies" name="esphome_proxies_text" rows="3" maxlength="4096" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" aria-describedby="esp-proxies-hint" placeholder="10.0.0.51:6053,base64psk==,客厅探头"></textarea><span id="esp-proxies-hint" class="field-hint">留空 PSK 明文连接，已存 PSK 显示 ***（留 *** 不变）。</span></div>
</fieldset>
<details class="adv" id="ble-adv"><summary>高级射频与轮询参数（RSSI / 心跳 / 离线超时）</summary>
<fieldset><div class="grid-3">
<div class="field"><label for="ble-rssi">最小信号阈值 RSSI (dBm)</label><input id="ble-rssi" name="rssi_min" type="number" inputmode="numeric" min="-120" max="-30" step="1" value="-95" aria-describedby="ble-rssi-hint" required><span id="ble-rssi-hint" class="field-hint">-120 ~ -30，默认 -95</span></div>
<div class="field"><label for="ble-ka">心跳间隔 (秒)</label><input id="ble-ka" name="keepalive_s" type="number" inputmode="numeric" min="30" max="600" step="1" value="60" aria-describedby="ble-ka-hint" required><span id="ble-ka-hint" class="field-hint">30 ~ 600，默认 60</span></div>
<div class="field"><label for="ble-off">离线超时 (秒)</label><input id="ble-off" name="offline_s" type="number" inputmode="numeric" min="300" max="7200" step="1" value="7200" aria-describedby="ble-off-hint" required><span id="ble-off-hint" class="field-hint">300 ~ 7200，默认 7200</span></div>
</div></fieldset>
</details>
<p class="status" id="ble-status" role="status" aria-live="polite"></p>
</section>

<section class="card" id="sec-mesh2">
<div class="card-head">
<h2>BLE Mesh 1.0 / 2.0 代理 (0x1828)</h2>
<input id="mesh-enabled" name="mesh_enabled" type="checkbox" switch>
</div>
<div class="switch-row"><label for="mesh-enabled">启用 BLE Mesh 1.0 / 2.0 代理通道（GATT Proxy 0x1828，默认关闭）</label></div>
<p class="warn">默认关闭。按 <code>k3(NetKey)</code> 校验本家网络并长连代理节点控制子设备。已有硬件小米中枢时建议保持关闭。</p>
<details class="adv" id="mesh-adv"><summary>高级 Mesh 代理与代配网参数（RSSI / 重连 / 过滤 / 0xFE95 入网）</summary>
<fieldset><div class="grid-2">
<div class="field"><label for="mesh-rssi">代理最小信号 RSSI (dBm)</label><input id="mesh-rssi" name="mesh_proxy_rssi_min" type="number" inputmode="numeric" min="-110" max="-30" step="1" value="-85" aria-describedby="mesh-rssi-hint" required><span id="mesh-rssi-hint" class="field-hint">-110 ~ -30，默认 -85</span></div>
<div class="field"><label for="mesh-reconn">重连间隔 (秒)</label><input id="mesh-reconn" name="mesh_reconnect_s" type="number" inputmode="numeric" min="10" max="300" step="1" value="30" aria-describedby="mesh-reconn-hint" required><span id="mesh-reconn-hint" class="field-hint">10 ~ 300，默认 30</span></div>
</div>
<div class="field"><label for="mesh-filter">指定代理节点过滤（可选）</label><input id="mesh-filter" name="mesh_proxy_filter" type="text" maxlength="64" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" aria-describedby="mesh-filter-hint" placeholder="留空自动选择最强 0x1828 代理"><span id="mesh-filter-hint" class="field-hint">名称或标识子串，最多 64 字符。</span></div>
<div class="switch-row"><input id="mesh-prov-enabled" name="mesh_prov_enabled" type="checkbox" switch><label for="mesh-prov-enabled">允许代理新 Mesh 设备入网（0xFE95 GATT 安全配网）</label></div>
</fieldset>
</details>
<p class="status" id="mesh-status" role="status" aria-live="polite"></p>
</section>
</div>

<div class="act-bar">
<span class="hint" style="margin:0">修改后保存即刻同步至蓝牙扫描池与 Mesh 通道</span>
<div class="act-btns">
<button type="button" id="ble-reload">刷新蓝牙状态</button>
<button class="primary" type="submit" id="ble-save">保存蓝牙配置</button>
</div>
</div>
<p id="ble-msg" class="msg" role="status" aria-live="polite"></p>
</div>
</form>
</div>

<div data-pane="bridge" hidden="until-found">
<div class="pane-body">
<div class="pane-cols cols-2-even">
<section class="card" id="sec-link" aria-labelledby="link-heading">
<form id="link-form" action="/api/unihome-link" method="POST" aria-labelledby="link-heading">
<div class="card-head">
<h2 id="link-heading">UniHome Link 本地直连（link-tcp / Unix Socket）</h2>
<input id="link-enabled" name="enabled" type="checkbox" switch>
</div>
<p class="hint">原生二进制长连接（v1），供 UniHome / HA 免 Broker 亚毫秒级同步 BLE / Mesh 2.0 设备。</p>
<div class="switch-row"><label for="link-enabled">启用 UniHome Link 服务（TCP 18089 / Unix Socket）</label></div>
<fieldset><legend>监听与传输参数</legend>
<div class="grid-2">
<div class="field"><label for="link-host">TCP 监听地址</label><input id="link-host" name="host" type="text" maxlength="253" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" aria-describedby="link-host-hint" placeholder="0.0.0.0 或 127.0.0.1"><span id="link-host-hint" class="field-hint">容器推荐 <code>0.0.0.0</code>；宿主机可用 <code>127.0.0.1</code>。</span></div>
<div class="field"><label for="link-port">TCP 端口</label><input id="link-port" name="tcp_port" type="number" inputmode="numeric" min="0" max="65535" step="1" value="18089" aria-describedby="link-port-hint" required><span id="link-port-hint" class="field-hint">默认 18089，填 0 关闭 TCP。</span></div>
<div class="field"><label for="link-sock">Unix Socket 路径（可选）</label><input id="link-sock" name="socket_path" type="text" maxlength="103" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" aria-describedby="link-sock-hint" placeholder="/tmp/xiaomihub/link.sock"><span id="link-sock-hint" class="field-hint">留空关闭 Unix Socket。</span></div>
<div class="field"><label for="link-key">共享密钥（留空保持原值）</label><div class="pw-wrap"><input id="link-key" name="key" type="password" maxlength="256" autocomplete="new-password" aria-describedby="link-key-hint"><button type="button" class="pw-btn" id="pw-link" data-pw="link-key" aria-label="显示密码" aria-pressed="false">👁</button></div><span id="link-key-hint" class="field-hint">HMAC-SHA256 认证密钥，0600 保存。</span></div>
</div>
<div class="switch-row"><input id="link-unix-auth" name="require_auth_on_unix" type="checkbox" switch><label for="link-unix-auth">Unix Socket 同样要求共享密钥认证</label></div>
<div class="switch-row"><input id="link-clear-key" name="clear_key" type="checkbox"><label for="link-clear-key">保存时清除共享密钥（恢复无密钥模式）</label></div>
</fieldset>
<p class="status" id="link-status" role="status" aria-live="polite"></p>
<div class="row" style="justify-content:flex-end"><button type="button" id="link-reload">刷新 Link 状态</button><button class="primary" type="submit" id="link-save">保存 Link 配置</button></div>
<p id="link-msg" class="msg" role="status" aria-live="polite"></p>
</form>
</section>

<section class="card" id="sec-ha" aria-labelledby="ha-heading">
<form id="ha-form" action="/api/ha-bridge" method="POST" aria-labelledby="ha-heading">
<div class="card-head">
<h2 id="ha-heading">Home Assistant 本地直连（MQTT 自动发现）</h2>
<input id="ha-enabled" name="enabled" type="checkbox" switch>
</div>
<p class="hint">将本机蓝牙/开关事件推送到 HA（Auto-Discovery 与 Mesh 2.0 控制），默认关闭。</p>
<div class="switch-row"><label for="ha-enabled">启用 Home Assistant MQTT 自动发现与本地直控桥接</label></div>
<fieldset><legend>MQTT Broker 连接参数</legend>
<div class="grid-2">
<div class="field"><label for="ha-host">Broker 地址</label><input id="ha-host" name="host" type="text" maxlength="253" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" aria-describedby="ha-host-hint" placeholder="192.168.1.10 或 core-mosquitto"><span id="ha-host-hint" class="field-hint">Mosquitto IP 或主机名。</span></div>
<div class="field"><label for="ha-port">端口</label><input id="ha-port" name="port" type="number" inputmode="numeric" min="1" max="65535" step="1" value="1883" aria-describedby="ha-port-hint" required><span id="ha-port-hint" class="field-hint">默认 1883（TLS 8883）。</span></div>
<div class="field"><label for="ha-user">用户名（可选）</label><input id="ha-user" name="username" type="text" maxlength="128" autocomplete="username" autocorrect="off" autocapitalize="none" spellcheck="false"></div>
<div class="field"><label for="ha-pass">密码（留空保持原值）</label><div class="pw-wrap"><input id="ha-pass" name="password" type="password" maxlength="256" autocomplete="new-password" aria-describedby="ha-pass-hint"><button type="button" class="pw-btn" id="pw-ha" data-pw="ha-pass" aria-label="显示密码" aria-pressed="false">👁</button></div><span id="ha-pass-hint" class="field-hint">0600 本地保存，绝不回显。</span></div>
</div>
<div class="switch-row"><input id="ha-tls" name="tls" type="checkbox" switch><label for="ha-tls">启用 TLS 加密连接</label></div>
</fieldset>
<fieldset><legend>自动发现与控制主题前缀</legend>
<div class="grid-2">
<div class="field"><label for="ha-disc">HA Discovery 前缀</label><input id="ha-disc" name="discovery_prefix" type="text" maxlength="64" value="homeassistant" pattern="[A-Za-z0-9_-]{1,64}" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" required></div>
<div class="field"><label for="ha-topic">状态与 Mesh 控制前缀</label><input id="ha-topic" name="topic_prefix" type="text" maxlength="64" value="xiaomihub" pattern="[A-Za-z0-9_-]{1,64}" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" required></div>
</div>
</fieldset>
<p class="status" id="ha-status" role="status" aria-live="polite"></p>
<div class="row" style="justify-content:flex-end"><button type="button" id="ha-reload">刷新 HA 状态</button><button class="primary" type="submit" id="ha-save">保存 HA 桥接配置</button></div>
<p id="ha-msg" class="msg" role="status" aria-live="polite"></p>
</form>
</section>
</div>
</div>
</div>

<div data-pane="offline" hidden="until-found">
<form id="off-form" action="/api/offline-keys" method="POST" aria-labelledby="off-heading">
<div class="pane-body">
<div class="pane-cols cols-off" id="sec-offline">
<div class="stack">
<section class="card" aria-labelledby="off-heading">
<h2 id="off-heading">离线模式与本地密钥</h2>
<p class="hint">支持扫码一次性拉取密钥（用后即焚）、离线导入 JSON / ESPHome YAML 与极客版免码登录。</p>
<div class="stack" style="gap:10px">
<div class="switch-row switch-card"><label for="off-mode">纯本地离线模式（停止 miio_client 与云端上报）</label><input id="off-mode" name="offline_mode" type="checkbox" switch></div>
<div class="switch-row switch-card"><label for="off-promote">离线独立升主（本地自签证书并拉起自动化与极客版）</label><input id="off-promote" name="offline_standalone_primary" type="checkbox" switch></div>
<div class="switch-row switch-card"><label for="off-geek-auto">极客版免输 6 位连接码自动登录</label><input id="off-geek-auto" name="geek_auto_login" type="checkbox" switch></div>
<div class="row" style="justify-content:flex-end"><button type="button" id="off-passcode-btn">获取极客版本地连接码</button></div>
</div>
</section>

<section class="card">
<fieldset><legend>扫码拉取账号密钥（用后即焚）</legend>
<div class="row">
<div class="field grow"><label for="off-region">区域（cn / de / us / sg）</label><input id="off-region" name="region" type="text" maxlength="8" value="cn" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false"></div>
<button type="button" id="off-qr-btn" class="primary end">扫码获取蓝牙/Mesh密钥</button>
</div>
<div id="off-qr-box" class="qr-wrap" hidden><canvas id="off-qr-canvas" width="196" height="196"></canvas></div>
</fieldset>
</section>

<section class="card">
<div class="row" style="justify-content:space-between">
<div class="field" style="gap:2px"><b style="font-size:14px">本地固件包维护 (OTA)</b><span class="field-hint">独立应用本地已放置的离线固件包（验签后自动生效）</span></div>
<button type="button" id="off-ota-btn">应用本地固件包更新</button>
</div>
</section>
</div>

<div class="stack">
<section class="card">
<fieldset><legend>手动 / 离线导入密钥包</legend>
<div class="grid-2">
<div class="field"><label for="off-netkey">Mesh NetKey（32 位 hex）</label><div class="pw-wrap"><input id="off-netkey" name="net_key" type="password" maxlength="32" autocomplete="new-password"><button type="button" class="pw-btn" id="pw-net" data-pw="off-netkey" aria-label="显示密码" aria-pressed="false">👁</button></div></div>
<div class="field"><label for="off-appkey">Mesh AppKey（32 位 hex）</label><div class="pw-wrap"><input id="off-appkey" name="app_key" type="password" maxlength="32" autocomplete="new-password"><button type="button" class="pw-btn" id="pw-app" data-pw="off-appkey" aria-label="显示密码" aria-pressed="false">👁</button></div></div>
<div class="field"><label for="off-iv">IV Index（默认 00000000）</label><input id="off-iv" name="iv_index" type="text" maxlength="10" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false"></div>
<div class="field"><label for="off-uni">本地控制单播地址（1–32767）</label><input id="off-uni" name="uni_address" type="number" inputmode="numeric" min="1" max="32767" step="1" value="1"></div>
<div class="field full"><label for="off-json">批量导入 JSON / ESPHome bindkey（0600 保存，绝不回显）</label><input id="off-json" class="mono-input" name="import_json" type="text" maxlength="524288" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false"></div>
</div>
<label class="check" for="off-clear"><input id="off-clear" name="clear_keys" type="checkbox"> 保存时清空已导入的本地离线密钥包</label>
</fieldset>
<p class="status" id="off-status" role="status" aria-live="polite"></p>
</section>

<div class="act-bar">
<span class="hint" style="margin:0">密钥仅写本地加密存储 (0600)，页面不回显明文</span>
<div class="act-btns">
<button type="button" id="off-reload">刷新离线状态</button>
<button class="primary" type="submit" id="off-save">保存离线设置并应用密钥</button>
</div>
</div>
<p id="off-msg" class="msg" role="status" aria-live="polite"></p>
</div>
</div>
</div>
</form>
</div>

<footer class="hint">&copy; 2026 elvin-li &middot; 源码公开・仅限个人非商用原样自用，未经书面许可严禁任何商业用途与代码修改（详见 LICENSE）</footer>
</main>
</div>
</div>
<div id="toast" class="toast" role="status" aria-live="polite" hidden></div>

<script>
const _dom=Object.create(null);
const $=(n)=>_dom[n]||(_dom[n]=document.querySelector(n));
const on=(s,e,f)=>$(s).addEventListener(e,f);
const XQ_KEY='a2ffa5c9be07488bbb04a3a47d3c5f6a';
const _rt={};
const _snap={st:null,ble:null,ha:null,link:null,off:null,lan:null};
let stok='';
try{stok=sessionStorage.getItem('xh_stok')||'';}catch(_){}

function apiUrl(path) {
  return stok ? '/;stok=' + encodeURIComponent(stok) + path : path;
}

function sched(k,fn,ms){clearTimeout(_rt[k]);_rt[k]=setTimeout(()=>fn().catch(()=>{}),ms);}

// Pure-JS SHA-256 (FIPS 180-4) so login works on plain HTTP LAN origins where crypto.subtle is absent.
function sha256Hex(str) {
  const bytes = new TextEncoder().encode(str);
  const K = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  ];
  const H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const bitLen = bytes.length * 8;
  const padLen = ((bytes.length + 9 + 63) >> 6) << 6;
  const buf = new Uint8Array(padLen);
  buf.set(bytes);
  buf[bytes.length] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
  dv.setUint32(padLen - 4, bitLen >>> 0, false);
  const W = new Uint32Array(64);
  for (let off = 0; off < padLen; off += 64) {
    for (let i = 0; i < 16; i++) W[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = ((W[i-15]>>>7)|(W[i-15]<<25)) ^ ((W[i-15]>>>18)|(W[i-15]<<14)) ^ (W[i-15]>>>3);
      const s1 = ((W[i-2]>>>17)|(W[i-2]<<15)) ^ ((W[i-2]>>>19)|(W[i-2]<<13)) ^ (W[i-2]>>>10);
      W[i] = (W[i-16] + s0 + W[i-7] + s1) >>> 0;
    }
    let [a,b,c,d,e,f,g,h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e>>>6)|(e<<26)) ^ ((e>>>11)|(e<<21)) ^ ((e>>>25)|(e<<7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[i] + W[i]) >>> 0;
      const S0 = ((a>>>2)|(a<<30)) ^ ((a>>>13)|(a<<19)) ^ ((a>>>22)|(a<<10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    H[0]=(H[0]+a)>>>0; H[1]=(H[1]+b)>>>0; H[2]=(H[2]+c)>>>0; H[3]=(H[3]+d)>>>0;
    H[4]=(H[4]+e)>>>0; H[5]=(H[5]+f)>>>0; H[6]=(H[6]+g)>>>0; H[7]=(H[7]+h)>>>0;
  }
  return H.map((v) => v.toString(16).padStart(8, '0')).join('');
}

let _tt=0;
function toast(t,c){const el=$('#toast');el.className='toast'+(c?' '+c:'');el.textContent=t;el.hidden=false;clearTimeout(_tt);_tt=setTimeout(()=>{el.hidden=true;},2600);}
function setMsg(s,t,c){const el=$(s);el.className=c||'';el.textContent=t;}
function setBadge(el,t,k){el.className='badge'+(k?' '+k:'');el.textContent=t;}
function syncAuth(){const p=$('#hdr-auth'),outBtn=$('#logout-btn');setBadge(p,(stok?'会话已解锁':'只读/需解锁')+' · 点此'+(stok?'收起':'解锁'),'auth-pill '+(stok?'ok':'warn'));outBtn.hidden=!stok;}
function promptAuth(r){stok='';try{sessionStorage.removeItem('xh_stok');}catch(_){}syncAuth();$('#auth-box').hidden=false;setMsg('#auth-msg',r||'请先输入管理密码解锁。','err');$('#auth-pwd').focus();}

function renderOverview(){
  const s=_snap.st,b=_snap.ble,h=_snap.ha,l=_snap.link,o=_snap.off,n=_snap.lan;
  if(n||s){
    const pri=(n&&n.gw_role)==='primary';
    const rt=pri?'主中枢 (Primary)':'备中枢 (Secondary)';
    setBadge($('#hdr-role'),rt,pri?'ok':'warn');
    setBadge($('#tile-role'),rt,pri?'ok':'warn');
    $('#tile-role-sub').textContent='Mesh:'+((s&&s.mesh_role)||'alone')+' · 主:'+((n&&(n.live_primary_ip||n.production_host))||'-')+(n&&n.lan_ip?' · 本机:'+n.lan_ip:'');
    if(n&&n.geek_ui_port>0)$('#geek-btn').textContent='打开极客版 (:'+n.geek_ui_port+')';
    const metaEl=document.querySelector('.side-meta');
    if(metaEl)metaEl.textContent='角色: '+(pri?'主中枢':'备中枢')+' · 主: '+((n&&(n.live_primary_ip||n.production_host))||'-')+'\\n本机: '+((n&&n.lan_ip)||'-')+' · 固件: '+((o&&o.pack_version)||'-');
  }
  if(s||o){
    const om=!!(o&&o.offline_mode),hd=!!(s&&s.did);
    setBadge($('#tile-id'),om?'纯离线模式':(hd?(s.bound?'已绑定备用身份':'已存身份(未绑定)'):'未导入身份'),om||hd?'ok':'warn');
    $('#tile-id-sub').textContent='密钥:'+(s&&s.has_key?'有':'无')+' · Mesh密钥:'+(o&&o.has_mesh_keys?'就绪':'无')+' · BLE:'+((o&&o.ble_key_count)||0);
  }
  if(b){
    const st=b.status||{};
    setBadge($('#tile-ble'),b.enabled?(st.running?'蓝牙运行中':'蓝牙启动中'):'蓝牙已关闭',b.enabled?(st.running?'ok':'warn'):'err');
    $('#tile-ble-sub').textContent='授权 '+(st.authed_count||0)+' · Mesh '+(st.mesh_dev_count||0)+' · ESP32 '+(st.esphome_connected||0)+'/'+(st.esphome_configured||0);
  }
  if(h||l){
    const hs=(h&&h.status)||{},ls=(l&&l.status)||{},ho=!!(h&&h.enabled),lo=!!(l&&l.enabled),ok=(ho&&hs.connected)||(lo&&ls.running);
    setBadge($('#tile-ha'),ok?'HA / Link 就绪':((ho||lo)?'连接中/待机':'未启用'),ok?'ok':((ho||lo)?'warn':''));
    $('#tile-ha-sub').textContent='MQTT:'+(ho?(hs.connected?'已连':'重连'):'关')+' · Link:'+(lo?(ls.running?'运行':'待机'):'关');
  }
}

function applyState(s){
  _snap.st=s;
  for(const k of ['did','model','vendor','mac','source_host'])$('[name='+k+']').value=s[k]||'';
  $('[name=bound]').checked=!!s.bound;
  for(const k of ['miot_key','token','luci_password'])$('[name='+k+']').value='';
  $('#flags').textContent='密钥:'+(s.has_key?'已存':'无')+' · token:'+(s.has_token?'已存':'无')+' · 管理密码:'+(s.has_luci_password?'已存':'无')+' · 生产主路由默认拒绝';
  $('#mesh-flags').textContent='Mesh '+(s.mesh_role||'')+' · '+(s.mesh_reason||'')+' · CAP '+(s.cap_detected?'detected':'no')+' · gate '+(s.join_gate?'on':'off');
  renderOverview();
}

function renderBleStatus(b){
  _snap.ble=b;
  const st=b.status||{};
  const ml=st.gateway_mode_effective==='central_slave'?('中枢从网关'+(st.central_bt_connected?'(已连主)':'(待主)')):'平行直连';
  const ep=(st.esphome_configured||0)>0?' · ESP32 '+(st.esphome_connected||0)+'/'+st.esphome_configured+((st.esphome_conflict||0)>0?'[冲突'+st.esphome_conflict+']':'')+((st.esphome_adv_tx||0)>0?'[TX '+st.esphome_adv_tx+']':''):'';
  const bt=b.enabled?'蓝牙:'+(st.running?(st.connected?'运行(已连OT)':(st.offline_mode?'运行(纯离线)':'运行(待OT)')):'启动中')+' · '+ml+' · 授权'+(st.authed_count||0)+' · 事件'+(st.events_sent||0)+' · 心跳'+(st.keepalives_sent||0)+' · 扫描'+(st.scanner_active?'在线('+(st.scanner_frames_tx||0)+'帧)':(st.bleak_available===false?'无bleak':'待机'))+ep:'蓝牙:已关闭';
  $('#ble-status').textContent=bt+(st.scanner_error?' · '+st.scanner_error:'');
  let mt='BLE Mesh:已关闭';
  if((st.mesh_unprov_count||0)>0&&!b.mesh_enabled)mt+=' · 待入网'+st.mesh_unprov_count;
  if(b.mesh_enabled){
    mt='BLE Mesh:开启 · '+(st.mesh_keys_ready?'密钥就绪':(st.offline_mode?'待导密钥':'待云密钥'))+' · '+(st.mesh_proxy_connected?'GATT已连('+(st.mesh_proxy_rssi||0)+'dBm)':'未连(候选'+(st.mesh_proxy_count||0)+')')+' · 设备'+(st.mesh_dev_count||0)+' · 待入网'+(st.mesh_unprov_count||0)+' · 控'+(st.mesh_cmds_sent||0)+'/报'+(st.mesh_events_sent||0)+' · 包'+(st.mesh_rx_pdus||0)+'/'+(st.mesh_tx_pdus||0)+(b.mesh_prov_enabled?' · 代配网('+(st.mesh_prov_count||0)+','+(st.mesh_prov_stage||'idle')+')':'');
    if(st.mesh_error)mt+=' · '+st.mesh_error;
    if(st.mesh_prov_error)mt+=' · 配网:'+st.mesh_prov_error;
  }
  $('#mesh-status').textContent=mt;
  renderOverview();
}

function applyBle(b){
  $('#ble-enabled').checked=!!b.enabled;$('#ble-gw-mode').value=b.gateway_mode||'auto';
  $('#ble-local-en').checked=b.local_ble_enabled!==false;$('#esp-enabled').checked=b.esphome_enabled!==false;
  $('#esp-proxies').value=b.esphome_proxies_text||'';$('#ble-rssi').value=b.rssi_min??-95;$('#ble-ka').value=b.keepalive_s??60;$('#ble-off').value=b.offline_s??7200;
  $('#mesh-enabled').checked=!!b.mesh_enabled;$('#mesh-prov-enabled').checked=!!b.mesh_prov_enabled;
  $('#mesh-rssi').value=b.mesh_proxy_rssi_min??-85;$('#mesh-reconn').value=b.mesh_reconnect_s??30;$('#mesh-filter').value=b.mesh_proxy_filter||'';
  syncSwitchAria();renderBleStatus(b);
}

function renderHaStatus(h){
  _snap.ha=h;const st=h.status||{};
  let line=h.enabled?'HA:'+(st.connected?'已连':'重连')+' '+(h.host||'')+':'+(h.port||1883)+' · 实体'+(st.entities_discovered||0)+' · 推送'+(st.published||0)+' · 控制'+(st.commands_rx||0)+' · 密:'+(h.has_password?'有':'无'):'HA:已关闭 · 密:'+(h.has_password?'有':'无');
  if(h.enabled&&st.error)line+=' · '+st.error;
  $('#ha-status').textContent=line;renderOverview();
}

function applyHa(h){
  $('#ha-enabled').checked=!!h.enabled;$('#ha-host').value=h.host||'';$('#ha-port').value=h.port??1883;$('#ha-user').value=h.username||'';
  $('#ha-pass').value='';$('#ha-tls').checked=!!h.tls;$('#ha-disc').value=h.discovery_prefix||'homeassistant';$('#ha-topic').value=h.topic_prefix||'xiaomihub';
  syncSwitchAria();renderHaStatus(h);
}

function renderLinkStatus(l){
  _snap.link=l;const st=l.status||{};
  let line='状态:'+(l.enabled?(st.running?'运行中':'待启动'):'已关闭')+' · 客户端:'+(st.clients??0)+' · 设备:'+(st.devices??0)+' · 控制:'+(st.commands_rx??0)+' · 帧:'+(st.frames_tx??0)+' · 密:'+(l.has_key?'有':'无');
  if(st.error)line+=' · '+st.error;
  $('#link-status').textContent=line;renderOverview();
}

function applyLink(l){
  $('#link-enabled').checked=!!l.enabled;$('#link-host').value=l.host||'';$('#link-port').value=l.tcp_port??18089;$('#link-sock').value=l.socket_path||'';
  $('#link-key').value='';$('#link-clear-key').checked=false;$('#link-unix-auth').checked=!!l.require_auth_on_unix;
  syncSwitchAria();renderLinkStatus(l);
}

function renderOff(j){
  _snap.off=j;
  $('#off-mode').checked=!!j.offline_mode;$('#off-promote').checked=!!j.offline_standalone_primary;$('#off-geek-auto').checked=!!j.geek_auto_login;
  syncSwitchAria();
  $('#off-status').textContent='离线:'+(j.offline_mode?'开':'关')+' · 升主:'+(j.offline_standalone_primary?'开':'关')+' · 免码:'+(j.geek_auto_login?'开':'关')+' · Mesh密:'+(j.has_mesh_keys?(j.mesh_keys_source||'local'):'无')+' · BLE'+(j.ble_key_count||0)+' · Mesh'+(j.mesh_dev_count||0)+' · 规则'+(j.mesh_rule_count||0)+' · 目录'+(j.catalog_count||0)+' · db:'+(j.db_present?'有':'无')+' · 缓存:'+(j.geek_cached_count||0)+' · 固件:'+(j.pack_version||'无')+(j.ota_staged?'(待更新)':'');
  renderOverview();
}

async function load(){applyState(await(await fetch('/api/state')).json());}
async function loadBle(){applyBle(await(await fetch('/api/ble-gateway')).json());}
async function loadHa(){applyHa(await(await fetch('/api/ha-bridge')).json());}
async function loadLink(){applyLink(await(await fetch('/api/unihome-link')).json());}
async function loadOff(){renderOff(await(await fetch('/api/offline-keys')).json());}
async function loadBootstrap(){
  const j=await(await fetch('/api/bootstrap')).json();
  if(j.hub_lan)_snap.lan=j.hub_lan;
  if(j.identity)applyState(j.identity);
  if(j.ble)applyBle(j.ble);
  if(j.ha)applyHa(j.ha);
  if(j.link)applyLink(j.link);
  if(j.offline)renderOff(j.offline);
}

async function postJson(path,body,msgSel,btnSel,waitTxt,authTxt,okTxt,onOk){
  const btn=$(btnSel);btn.disabled=true;setMsg(msgSel,waitTxt,'');
  try{
    const o=body===null?{method:'POST'}:{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)};
    const r=await fetch(apiUrl(path),o);const j=await r.json();
    if(j.code===401){setMsg(msgSel,'需要管理密码解锁。','err');promptAuth(authTxt);return;}
    const ok=r.ok&&!j.error&&j.code!==403&&j.code!==503;
    const m=ok?(typeof okTxt==='function'?okTxt(j):okTxt):(j.error||j.msg||'失败');
    setMsg(msgSel,m,ok?'ok':'err');toast(m,ok?'ok':'err');
    if(ok&&onOk)onOk(j);
  }catch(e){setMsg(msgSel,String(e),'err');toast(String(e),'err');}finally{btn.disabled=false;}
}

const _sp=!('switch' in HTMLInputElement.prototype);
function syncSwitchAria(){if(_sp)document.querySelectorAll('input[type="checkbox"][switch]').forEach((e)=>e.setAttribute('aria-checked',e.checked?'true':'false'));}
if(_sp){document.querySelectorAll('input[type="checkbox"][switch]').forEach((e)=>{e.setAttribute('role','switch');e.addEventListener('change',()=>e.setAttribute('aria-checked',e.checked?'true':'false'));});syncSwitchAria();}

const _tabsMeta={
  overview:['总览与向导','全局中枢角色、通道状态与双路径快速接入指南'],
  identity:['身份与容灾','写入 identity/current 供 request_dinfo 读取，密钥绝不在网页回显'],
  ble:['蓝牙与 Mesh 网关','保存后热生效（data/local/ble-gateway.json），支持普通蓝牙补盲与 0x1828 Mesh 代理'],
  bridge:['本地联动桥接','UniHome Link 二进制直连协议 (v1) 与 Home Assistant MQTT 自动发现并行管理'],
  offline:['离线模式与密钥','支持米家扫码用后即焚拉取密钥、离线导入 JSON / ESPHome BindKey 及独立固件升级']
};
const _hashTab={
  'health-strip':'overview','guide-box':'overview',
  'sec-identity':'identity','sec-mesh':'identity',
  'sec-ble':'ble','sec-mesh2':'ble',
  'sec-link':'bridge','sec-ha':'bridge',
  'sec-offline':'offline'
};
function activateTab(tabKey,pushHash){
  const key=_tabsMeta[tabKey]?tabKey:'overview';
  document.querySelectorAll('[data-pane]').forEach((paneEl)=>{
    if(paneEl.getAttribute('data-pane')===key){paneEl.hidden=false;}
    else{paneEl.setAttribute('hidden','until-found');}
  });
  document.querySelectorAll('.side-nav .nav-item').forEach((navEl)=>{
    const cur=navEl.getAttribute('data-tab')===key;
    if(cur){navEl.setAttribute('aria-current','page');if(navEl.scrollIntoView)navEl.scrollIntoView({block:'nearest',inline:'nearest'});}
    else{navEl.removeAttribute('aria-current');}
  });
  const meta=_tabsMeta[key];
  const titleEl=document.querySelector('.topbar-title');
  const subEl=document.querySelector('.topbar-sub');
  if(titleEl)titleEl.textContent=meta[0];
  if(subEl)subEl.textContent=meta[1];
  try{sessionStorage.setItem('xh_tab',key);}catch(_){}
  if(pushHash&&history.replaceState){history.replaceState(null,'',pushHash);}
}
document.addEventListener('click',(ev)=>{
  const navLink=ev.target.closest&&ev.target.closest('a[data-tab]');
  if(navLink){
    ev.preventDefault();
    const tabKey=navLink.getAttribute('data-tab');
    const hrefVal=navLink.getAttribute('href')||'';
    activateTab(tabKey,hrefVal||null);
    return;
  }
  const authPill=ev.target.closest&&ev.target.closest('.auth-pill');
  if(authPill){
    const box=$('#auth-box');box.hidden=!box.hidden;if(!box.hidden)$('#auth-pwd').focus();
    return;
  }
  const btnEl=ev.target.closest('.pw-btn');
  if(!btnEl)return;
  const inp=document.getElementById(btnEl.getAttribute('data-pw'));
  if(!inp)return;
  const show=inp.type==='password';
  inp.type=show?'text':'password';
  btnEl.textContent=show?'🙈':'👁';
  btnEl.setAttribute('aria-pressed',show?'true':'false');
});
document.addEventListener('keydown',(ev)=>{
  if((ev.key==='Enter'||ev.key===' ')&&ev.target&&ev.target.classList&&ev.target.classList.contains('auth-pill')){
    ev.preventDefault();const box=$('#auth-box');box.hidden=!box.hidden;if(!box.hidden)$('#auth-pwd').focus();
  }
});
document.addEventListener('beforematch',(ev)=>{
  const paneEl=ev.target&&ev.target.closest&&ev.target.closest('[data-pane]');
  if(paneEl)activateTab(paneEl.getAttribute('data-pane'),null);
});
window.addEventListener('hashchange',()=>{
  const hKey=location.hash?location.hash.slice(1):'';
  if(_hashTab[hKey])activateTab(_hashTab[hKey],null);
});
document.addEventListener('invalid',(ev)=>{
  const paneEl=ev.target&&ev.target.closest&&ev.target.closest('[data-pane]');
  if(paneEl)activateTab(paneEl.getAttribute('data-pane'),null);
  const detEl=ev.target&&ev.target.closest&&ev.target.closest('details');
  if(detEl)detEl.open=true;
},true);

async function copyText(t){
  if(navigator.clipboard&&window.isSecureContext){await navigator.clipboard.writeText(t);return;}
  const a=document.createElement('textarea');a.value=t;a.style.position='fixed';a.style.opacity='0';document.body.appendChild(a);a.select();
  const ok=document.execCommand('copy');document.body.removeChild(a);if(!ok)throw new Error('剪贴板写入被拒绝');
}

on('#diag-copy','click',()=>{
  const s=_snap.st||{},b=_snap.ble||{},bs=b.status||{},h=_snap.ha||{},hs=h.status||{},l=_snap.link||{},ls=l.status||{},o=_snap.off||{},n=_snap.lan||{};
  const txt=[
    'Xiaomi Hub Diagnostic Summary (sanitized)',
    'gw='+(n.gw_role||'-')+' mesh='+(s.mesh_role||'-')+' ip='+(n.lan_ip||'-')+' pri='+(n.live_primary_ip||n.production_host||'-'),
    'id='+(!!s.did)+' bound='+(!!s.bound)+' key='+(!!s.has_key)+' tok='+(!!s.has_token)+' pw='+(!!s.has_luci_password),
    'ble='+(!!b.enabled)+' run='+(!!bs.running)+' mode='+(bs.gateway_mode_effective||b.gateway_mode||'-')+' auth='+(bs.authed_count||0)+' esp='+(bs.esphome_connected||0)+'/'+(bs.esphome_configured||0),
    'mesh2='+(!!b.mesh_enabled)+' devs='+(bs.mesh_dev_count||0)+' proxy='+(!!bs.mesh_proxy_connected),
    'ha='+(!!h.enabled)+' ha_conn='+(!!hs.connected)+' link='+(!!l.enabled)+' link_run='+(!!ls.running),
    'offline='+(!!o.offline_mode)+' pri='+(!!o.offline_standalone_primary)+' mkeys='+(!!o.has_mesh_keys)+' bkeys='+(o.ble_key_count||0)+' pack='+(o.pack_version||'-'),
  ].join('\\n');
  copyText(txt).then(()=>toast('已复制脱敏诊断摘要','ok'),(e)=>toast('复制失败: '+e,'err'));
});

on('#logout-btn','click',()=>{stok='';try{sessionStorage.removeItem('xh_stok');}catch(_){}syncAuth();toast('已退出管理会话','ok');});
on('#geek-btn','click',()=>{const p=(_snap.lan&&_snap.lan.geek_ui_port>0)?_snap.lan.geek_ui_port:18086;window.open(location.protocol+'//'+location.hostname+':'+p+'/','_blank','noopener');});
on('#show-auth','click',()=>{$('#auth-box').hidden=!$('#auth-box').hidden;if(!$('#auth-box').hidden)$('#auth-pwd').focus();});

on('#auth-form','submit',async(ev)=>{
  ev.preventDefault();const btn=$('#auth-btn'),pwd=$('#auth-pwd').value;if(!pwd)return;
  btn.disabled=true;setMsg('#auth-msg','验证中…','');
  try{
    const cr=await fetch('/cgi-bin/luci/api/xqsystem/login_challenge',{cache:'no-store'});
    const cj=await cr.json();
    if(!cr.ok||cj.code!==0||!cj.nonce){setMsg('#auth-msg',cj.msg||'获取登录挑战失败','err');return;}
    const nonce=cj.nonce,hash=sha256Hex(nonce+sha256Hex(pwd+XQ_KEY));
    const r=await fetch('/cgi-bin/luci/api/xqsystem/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:'admin',nonce,password:hash})});
    const j=await r.json();
    if(r.ok&&j.code===0&&j.token){stok=j.token;try{sessionStorage.setItem('xh_stok',stok);}catch(_){}$('#auth-pwd').value='';setMsg('#auth-msg','已解锁。','ok');$('#auth-box').hidden=true;syncAuth();toast('管理会话已解锁','ok');}
    else setMsg('#auth-msg',j.msg||'密码错误','err');
  }catch(e){setMsg('#auth-msg',String(e),'err');}finally{btn.disabled=false;}
});

on('#reload','click',()=>load().catch((e)=>setMsg('#msg',e,'err')));
on('#ble-reload','click',()=>loadBle().catch((e)=>setMsg('#ble-msg',e,'err')));
on('#ha-reload','click',()=>loadHa().catch(()=>{}));
on('#link-reload','click',()=>loadLink().catch(()=>{}));
on('#off-reload','click',()=>loadOff().catch(()=>{}));
on('#mesh-reset','click',()=>postJson('/api/mesh-reset',null,'#msg','#mesh-reset','重置 Mesh…','请先解锁管理密码。','已重置 Mesh 角色（DID 保留）。',()=>load().catch(()=>{})));

on('#f','submit',(ev)=>{
  ev.preventDefault();const fd=new FormData(ev.target),body=Object.fromEntries(fd.entries());body.bound=fd.has('bound');
  postJson('/api/save',body,'#msg','#id-save','保存中…','请先解锁管理密码。','已写入 identity/current。',()=>load().catch(()=>{}));
});

on('#ble-form','submit',(ev)=>{
  ev.preventDefault();if(!ev.target.reportValidity())return;
  const payload={enabled:$('#ble-enabled').checked,gateway_mode:$('#ble-gw-mode').value,local_ble_enabled:$('#ble-local-en').checked,esphome_enabled:$('#esp-enabled').checked,esphome_proxies_text:$('#esp-proxies').value,rssi_min:Number($('#ble-rssi').value),keepalive_s:Number($('#ble-ka').value),offline_s:Number($('#ble-off').value),mesh_enabled:$('#mesh-enabled').checked,mesh_prov_enabled:$('#mesh-prov-enabled').checked,mesh_proxy_rssi_min:Number($('#mesh-rssi').value),mesh_reconnect_s:Number($('#mesh-reconn').value),mesh_proxy_filter:$('#mesh-filter').value.trim()};
  postJson('/api/ble-gateway',payload,'#ble-msg','#ble-save','保存中…','请先解锁管理密码。','已保存，约 2 秒内热生效。',(j)=>{renderBleStatus(j);sched('ble',loadBle,2500);});
});

on('#ha-enabled','change',()=>$('#ha-host').setCustomValidity(''));
on('#ha-host','input',()=>$('#ha-host').setCustomValidity(''));
on('#ha-form','submit',(ev)=>{
  ev.preventDefault();const hi=$('#ha-host');hi.setCustomValidity('');if($('#ha-enabled').checked&&!hi.value.trim())hi.setCustomValidity('请填写 MQTT Broker 地址。');if(!ev.target.reportValidity())return;
  const payload={enabled:$('#ha-enabled').checked,host:hi.value.trim(),port:Number($('#ha-port').value),username:$('#ha-user').value.trim(),password:$('#ha-pass').value,tls:$('#ha-tls').checked,discovery_prefix:$('#ha-disc').value.trim(),topic_prefix:$('#ha-topic').value.trim()};
  postJson('/api/ha-bridge',payload,'#ha-msg','#ha-save','保存中…','请先解锁管理密码。','已保存并即时生效。',(j)=>{$('#ha-pass').value='';renderHaStatus(j);sched('ha',loadHa,2000);});
});

on('#link-enabled','change',()=>$('#link-host').setCustomValidity(''));
on('#link-host','input',()=>$('#link-host').setCustomValidity(''));
on('#link-port','input',()=>$('#link-host').setCustomValidity(''));
on('#link-sock','input',()=>$('#link-host').setCustomValidity(''));
on('#link-key','input',()=>{if($('#link-key').value)$('#link-clear-key').checked=false;});
on('#link-clear-key','change',()=>{if($('#link-clear-key').checked)$('#link-key').value='';});
on('#link-form','submit',(ev)=>{
  ev.preventDefault();const hi=$('#link-host');hi.setCustomValidity('');const rp=$('#link-port').value.trim(),tp=rp===''?0:Number(rp);
  if($('#link-enabled').checked&&!((hi.value.trim()&&tp>0)||$('#link-sock').value.trim()))hi.setCustomValidity('请配置有效 TCP 地址+端口或 Unix Socket 路径。');
  if(!ev.target.reportValidity())return;
  const payload={enabled:$('#link-enabled').checked,host:hi.value.trim(),tcp_port:tp,socket_path:$('#link-sock').value.trim(),key:$('#link-key').value,clear_key:$('#link-clear-key').checked,require_auth_on_unix:$('#link-unix-auth').checked};
  postJson('/api/unihome-link',payload,'#link-msg','#link-save','保存中…','请先解锁管理密码。','已保存并即时生效。',(j)=>{$('#link-key').value='';$('#link-clear-key').checked=false;renderLinkStatus(j);sched('link',loadLink,1500);});
});

let _qt=null,_qsid='';
function drawQrRows(rows){
  const cv=$('#off-qr-canvas'),ctx=cv.getContext('2d'),base=Number(cv.dataset.base||cv.width||196);
  cv.dataset.base=String(base);
  const n=rows.length,pad=4,tot=n+pad*2,sc=Math.max(1,Math.floor(base/tot)),sz=tot*sc;
  cv.width=sz;cv.height=sz;ctx.fillStyle='#fff';ctx.fillRect(0,0,sz,sz);ctx.fillStyle='#000';
  for(let y=0;y<n;y++){const r=rows[y];for(let x=0;x<r.length;x++)if(r[x]==='1')ctx.fillRect((x+pad)*sc,(y+pad)*sc,sc,sc);}
  $('#off-qr-box').hidden=false;
}

async function pollQr(sid,left){
  if(sid!==_qsid)return;
  if(left<=0){setMsg('#off-msg','扫码超时，请重新生成。','err');$('#off-qr-box').hidden=true;return;}
  try{
    const r=await fetch(apiUrl('/api/offline-qr'),{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:'poll',session_id:sid})});
    const j=await r.json();
    if(sid!==_qsid)return;
    if(!r.ok||j.status==='expired'||j.status==='error'){setMsg('#off-msg',j.error||j.msg||'扫码拉取失败','err');$('#off-qr-box').hidden=true;return;}
    if(j.status==='synced'){$('#off-qr-box').hidden=true;const m='已提取 BLE '+((j.ble_key_count)||0)+' 条，Mesh '+((j.mesh_dev_count)||0)+' 个，凭据已销毁。'+(j.warning?' 提示：'+j.warning:'');setMsg('#off-msg',m,'ok');toast(m,'ok');loadOff().catch(()=>{});loadBle().catch(()=>{});return;}
    _qt=setTimeout(()=>pollQr(sid,left-1),2200);
  }catch(e){if(sid===_qsid)setMsg('#off-msg',String(e),'err');}
}

on('#off-qr-btn','click',()=>{
  clearTimeout(_qt);_qsid='';
  postJson('/api/offline-qr',{action:'start',region:($('#off-region').value||'cn').trim()},'#off-msg','#off-qr-btn','获取二维码…','请先解锁管理密码。','请用米家扫码确认（仅保存本地密钥）。',(j)=>{if(j.qr_rows&&j.session_id){_qsid=j.session_id;drawQrRows(j.qr_rows);_qt=setTimeout(()=>pollQr(j.session_id,60),2000);}});
});
on('#off-passcode-btn','click',()=>postJson('/api/geek-passcode',null,'#off-msg','#off-passcode-btn','读取连接码…','请先解锁管理密码。',(j)=>'极客版 6 位连接码: '+j.passcode+(j.url?' · '+j.url:''),null));
on('#off-ota-btn','click',()=>postJson('/api/offline-ota',null,'#off-msg','#off-ota-btn','提交固件更新…','请先解锁管理密码。',(j)=>'已安排本地 OTA（当前 '+(j.pack_version||'未安装')+'），将自动验签重启。',null));
on('#off-form','submit',(ev)=>{
  ev.preventDefault();
  const payload={offline_mode:$('#off-mode').checked,offline_standalone_primary:$('#off-promote').checked,geek_auto_login:$('#off-geek-auto').checked,net_key:$('#off-netkey').value.trim(),app_key:$('#off-appkey').value.trim(),iv_index:$('#off-iv').value.trim(),uni_address:Number($('#off-uni').value||1),import_json:$('#off-json').value.trim(),clear_keys:$('#off-clear').checked};
  postJson('/api/offline-keys',payload,'#off-msg','#off-save','保存中…','请先解锁管理密码。','已保存并热重载离线密钥。',(j)=>{$('#off-netkey').value='';$('#off-appkey').value='';$('#off-json').value='';$('#off-clear').checked=false;renderOff(j);sched('ble',loadBle,1500);});
});

syncAuth();
let initTab='overview';
const initMsg=$('#msg');
if(initMsg&&initMsg.textContent.trim()){initTab='identity';}
else{
  const hInit=location.hash?location.hash.slice(1):'';
  if(_hashTab[hInit]){initTab=_hashTab[hInit];}
  else{try{const savedTab=sessionStorage.getItem('xh_tab');if(savedTab&&_tabsMeta[savedTab])initTab=savedTab;}catch(_){}}
}
activateTab(initTab,null);
loadBootstrap().catch(()=>{load().catch(()=>{});loadBle().catch(()=>{});loadLink().catch(()=>{});loadHa().catch(()=>{});loadOff().catch(()=>{});});
</script>
</body>
</html>
"""


_raw = IDENTITY_HTML.encode("utf-8")
IDENTITY_RAW_LEN = len(_raw)
IDENTITY_HTML_GZIP = gzip.compress(_raw, compresslevel=9)
del IDENTITY_HTML, _raw



def identity_html_text() -> str:
    return gzip.decompress(IDENTITY_HTML_GZIP).decode("utf-8")


def identity_html_bytes() -> bytes:
    return gzip.decompress(IDENTITY_HTML_GZIP)

def script_string(val: str) -> str:
    """Return JS string literal safe inside a <script> block."""
    return (
        json.dumps(str(val))
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )


def identity_page(msg: str = "", ok: bool | None = None) -> str | bytes:
    """Render identity and Mesh configuration page; secrets are never echoed."""
    raw_bytes = gzip.decompress(IDENTITY_HTML_GZIP)
    if not msg:
        return raw_bytes
    cls = "ok" if ok else ("err" if ok is False else "")
    snippet = (
        "<script>document.addEventListener('DOMContentLoaded',function(){"
        "var m=document.getElementById('msg');if(!m)return;"
        f"m.className={script_string(cls)};m.textContent={script_string(msg)};"
        "});</script></body>"
    )
    return raw_bytes.decode("utf-8").replace("</body>", snippet, 1)
