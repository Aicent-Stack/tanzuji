<?php
/**
 * METER verification page — fetch a sealed record and let the visitor verify it.
 * The page displays the public bytes and links to a self-contained offline verifier.
 * Signature verification is performed OFFLINE by the visitor, not by this server —
 * that is the point: no callback, no trust in this page's uptime.
 *
 * Demo only. No carbon accounting / certification / trading / data service is offered.
 */
header('Content-Type: text/html; charset=utf-8');

$id = preg_replace('/[^a-zA-Z0-9\-]/', '', $_GET['id'] ?? '');
$record = null; $err = '';
if ($id !== '') {
    $url = 'https://demo.tanzuji.com/meter/queue.php?action=receipt&id=' . $id;
    $ctx = stream_context_create(['http' => ['timeout' => 8, 'header' => "User-Agent: meter-verify\r\n"]]);
    $raw = @file_get_contents($url, false, $ctx);
    if ($raw) {
        $d = json_decode($raw, true);
        if (!empty($d['ok']) && !empty($d['record'])) $record = $d['record'];
        else $err = '回执未找到（可能尚未签发完成）';
    } else { $err = '无法读取回执'; }
}
?>
<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="icon" type="image/png" sizes="32x32" href="https://demo.tanzuji.com/assets/images/brand-logo.png">
<link rel="icon" type="image/png" sizes="16x16" href="https://demo.tanzuji.com/assets/images/brand-logo.png">
<link rel="apple-touch-icon" sizes="180x180" href="https://demo.tanzuji.com/assets/images/brand-logo.png">
<link rel="shortcut icon" href="https://demo.tanzuji.com/assets/images/brand-logo.png">
<title>可验证回执 · 离线验签 — meter</title>
<style>
:root{--gold:#d4af37;--cyan:#00f2fe;--fg:#e6edf3;--dim:#8b949e;--line:#1e2732;--bg:#0a0b0d;--card:#11161c;--green:#10b981}
body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.75 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}
main{max-width:880px;margin:0 auto;padding:36px 20px 60px}h1{font-size:1.6em;margin:.3em 0 .5em}h2{font-size:1.15em;margin:1.8em 0 .6em;color:var(--gold);border-bottom:1px solid var(--line);padding-bottom:.3em}
a{color:var(--gold)}code,pre{font-family:ui-monospace,Consolas,monospace;background:#161b22;border:1px solid var(--line);border-radius:6px;color:#7dd3fc}
code{padding:1px 6px;font-size:.85em;word-break:break-all}pre{padding:14px 16px;overflow-x:auto;font-size:12px;line-height:1.6;white-space:pre-wrap;word-break:break-all}
.note{border-left:3px solid var(--gold);background:rgba(212,175,55,.06);padding:12px 16px;margin:1.2em 0;border-radius:0 6px 6px 0;font-size:14px}
form{display:flex;gap:10px;flex-wrap:wrap;margin:1.2em 0}input[type=text]{flex:1;min-width:260px;background:#11161c;border:1px solid var(--line);border-radius:6px;color:var(--fg);padding:11px 14px;font-size:14px}
button{background:var(--gold);color:#000;border:0;border-radius:6px;padding:11px 20px;font-weight:700;cursor:pointer}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px 18px;margin:1em 0}
.meta{color:var(--dim);font-size:13px}
.dl{display:inline-block;background:rgba(16,185,129,.1);border:1px solid var(--green);color:var(--green);border-radius:6px;padding:8px 14px;text-decoration:none;font-size:13px;font-weight:700}
</style></head><body><main>
<p class="note">这是<strong>演示样板</strong>。本页不提供碳核算、碳认证、碳交易或任何碳数据服务，不构成任何要约。</p>
<h1>可验证回执 · 离线验签</h1>
<p>每一笔碳计量结果都由一把<strong>受根签名约束的 scoped key</strong> 签发 sealed record。任何人都可以只用公开字节离线复算——<strong>不依赖本页、不回调服务器</strong>。本页只负责把公开字节交给你，真正的验签在你自己的机器上完成。</p>
<h2>取回执字节</h2>
<form method="get"><input type="text" name="id" placeholder="回执 ID，如 carbon-20261224030018-a2099ca8" value="<?=htmlspecialchars($id)?>"><button type="submit">取回执</button></form>
<?php if ($id !== '' && !$record): ?>
<p class="card">未能获取回执：<?=htmlspecialchars($err)?></p>
<?php elseif ($record): ?>
<div class="card">
<p class="meta">subject: <code><?=htmlspecialchars($record['subject'])?></code><br>
address: <code><?=htmlspecialchars($record['address'])?></code><br>
carbon_kg: <?=htmlspecialchars($record['carbon_kg'])?> · scoped_fp: <code><?=htmlspecialchars($record['scoped_fp'])?></code> · serial: <code><?=htmlspecialchars($record['cred_serial'] ?? '')?></code>
<?php if (!empty($record['intent_uri'])): ?><br>
client_tier: <code><?=htmlspecialchars($record['client_tier'] ?? '')?></code> · intent_uri: <code><?=htmlspecialchars($record['intent_uri'])?></code> · route_shard: <code><?=htmlspecialchars($record['route_shard'] ?? '')?></code> · canonical_digest: <code><?=htmlspecialchars($record['canonical_digest'] ?? '')?></code>
<?php endif; ?></p>
<?php
$det = $record['details'] ?? array();
if (is_string($det)) { $det = json_decode($det, true); }
if (is_array($det) && count($det) > 0):
?>
<p class="meta" style="margin-top:14px"><strong style="color:#e6edf3">Signed item-level details</strong> — same rows as the record detail view, each covered by the signature:</p>
<table style="width:100%;border-collapse:collapse;margin:8px 0 14px;font-size:13px">
<thead><tr>
<th style="text-align:left;padding:6px 10px;border-bottom:1px solid #1e2732;color:#d4af37">Category</th>
<th style="text-align:left;padding:6px 10px;border-bottom:1px solid #1e2732;color:#d4af37">Item</th>
<th style="text-align:right;padding:6px 10px;border-bottom:1px solid #1e2732;color:#d4af37">Value</th>
<th style="text-align:right;padding:6px 10px;border-bottom:1px solid #1e2732;color:#d4af37">kg CO₂</th>
</tr></thead>
<tbody>
<?php foreach ($det as $it): ?>
<tr>
<td style="padding:5px 10px;border-bottom:1px solid #161b22"><?=htmlspecialchars((string)($it['category'] ?? ''))?></td>
<td style="padding:5px 10px;border-bottom:1px solid #161b22"><?=htmlspecialchars((string)($it['name'] ?? ''))?></td>
<td style="text-align:right;padding:5px 10px;border-bottom:1px solid #161b22;font-family:ui-monospace,Consolas,monospace;color:#8b949e"><?=htmlspecialchars((string)($it['input_value'] ?? ''))?> <?=htmlspecialchars((string)($it['unit'] ?? ''))?></td>
<td style="text-align:right;padding:5px 10px;border-bottom:1px solid #161b22;font-family:ui-monospace,Consolas,monospace;color:#7dd3fc"><?=is_numeric($it['emission_value'] ?? null)?number_format((float)$it['emission_value'],2):'0.00'?></td>
</tr>
<?php endforeach; ?>
<tr><td colspan="3" style="padding:6px 10px;font-weight:700;color:#e6edf3">Total</td><td style="text-align:right;padding:6px 10px;font-weight:700;font-family:ui-monospace,Consolas,monospace;color:#10b981"><?=htmlspecialchars((string)$record['carbon_kg'])?></td></tr>
</tbody></table>
<?php endif; ?>
<p><a class="dl" href="/meter/queue.php?action=receipt&id=<?=urlencode($id)?>" target="_blank" rel="noopener">下载回执 JSON</a></p>
<p class="meta">把下载的 JSON 保存为 <code>receipt.json</code>，用下面的离线工具验证（<code>python3 verify_meter_offline.py receipt.json</code>）。</p>
</div>
<?php endif; ?>
<h2>完全离线验证（推荐）</h2>
<p>下载自包含验签工具——Python 标准库 + 内置纯 Python Ed25519，内置根公钥与授权凭证，<strong>无任何网络调用</strong>。在你自己的机器上跑：</p>
<ul>
<li><a href="/meter/verify/ed25519.py">ed25519.py</a> — 纯 Python Ed25519 验签实现</li>
<li><a href="/meter/verify/verify_meter_offline.py">verify_meter_offline.py</a> — 内置根公钥 + 凭证 + 一枚真实示例回执</li>
</ul>
<p>验证内置示例：<code>python3 verify_meter_offline.py --demo</code> → 10 项 PASS，RESULT: VERIFIED。</p>
<h2>信任链</h2>
<p>根私钥留在签名机，只对凭证签名；凭证把 <code>scope=tanzuji/*</code>、有效期、序列与 scoped key 绑定；scoped key 只对 meter 回执签名。验签方用根公钥验凭证、用凭证里的 scoped key 验回执，全程离线、fail-closed。规范语义见 <a href="https://datatracker.ietf.org/doc/html/draft-li-rttp-iqa-addressing-04#section-8.2.1" target="_blank" rel="noopener">draft-04 §8.2.1 / §8.2.2</a>。</p>
<!-- Matomo -->
<script>
  var _paq = window._paq = window._paq || [];
  _paq.push(['trackPageView']);
  _paq.push(['enableLinkTracking']);
  (function() {
    var u="//paas.tanzuji.com/";
    _paq.push(['setTrackerUrl', u+'matomo.php']);
    _paq.push(['setSiteId', '45']);
    var d=document, g=d.createElement('script'), s=d.getElementsByTagName('script')[0];
    g.async=true; g.src=u+'matomo.js'; s.parentNode.insertBefore(g,s);
  })();
</script></main></body></html>
