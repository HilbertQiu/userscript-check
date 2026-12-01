/*!
 * script-check — 只看代码文本，不执行它。
 *
 * 用正则和结构统计做一次"体检"：混淆迹象、外发请求、读本地凭证、
 * 危险 API、userscript 头部声明。结论是参考，不是沙箱，也不等于安全。
 */
(function (root, factory) {
  var api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  if (root) root.ScriptCheck = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  var HIGH = 'high', MED = 'medium', LOW = 'info';

  var RULES = [
    { id: 'eval', level: HIGH, re: /\beval\s*\(/, title: '动态执行 eval()', hint: '字符串被当代码跑，混淆脚本的标配' },
    { id: 'new-function', level: HIGH, re: /new\s+Function\s*\(/, title: 'new Function()', hint: '与 eval 等价，能把字符串变代码' },
    { id: 'atob', level: HIGH, re: /\batob\s*\(/, title: 'Base64 解码 atob()', hint: '常见于把下一段载荷藏进 base64' },
    { id: 'from-charcode', level: HIGH, re: /String\.fromCharCode\s*\(/, title: 'String.fromCharCode', hint: '用字符码拼字符串，绕过关键字扫描' },
    { id: 'btoa', level: MED, re: /\bbtoa\s*\(/, title: 'Base64 编码 btoa()', hint: '把内容编码后再发出去，常见于打包本地数据' },
    { id: 'hex-escape', level: HIGH, re: /\\x[0-9a-fA-F]{2}\\x[0-9a-fA-F]{2}/, title: '十六进制转义串', hint: '典型的混淆写法' },
    { id: 'cookie', level: HIGH, re: /document\.cookie/, title: '读取 document.cookie', hint: '会话凭证，正常脚本很少需要' },
    { id: 'chrome-cookie', level: HIGH, re: /chrome\.(cookies|webRequest)/, title: '浏览器 cookie/webRequest API', hint: '扩展权限级别的能力' },
    { id: 'webhook', level: HIGH, re: /discord(?:app)?\.com\/api\/webhooks/, title: 'Discord webhook', hint: '最常见的"偷数据丢到频道"通道' },
    { id: 'pastebin', level: HIGH, re: /pastebin\.com|rentry\.co|ngrok\.io|trycloudflare\.com/, title: '匿名投递/隧道域名', hint: '放载荷或收数据的常用落脚点' },
    { id: 'telegram', level: HIGH, re: /api\.telegram\.org\/bot/, title: 'Telegram Bot API', hint: '另一种常见的回传通道' },
    { id: 'cors-proxy', level: HIGH, re: /cors-anywhere|allorigins\.win|corsproxy\.io|thingproxy|codetabs\.com\/proxy|yacdn\.org|whateverorigin/i, title: '公共 CORS 代理', hint: '借别人的服务器中转请求，真实去向和内容都会被藏起来' },
    { id: 'ip-url', level: HIGH, re: /https?:\/\/\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\//, title: '直接连裸 IP', hint: '正常服务很少直连 IP，常见于自建回传服务器' },
    { id: 'anon-drop', level: HIGH, re: /webhook\.site|requestbin\.(?:net|com)|pipedream\.net|hookbin\.com|interactsh|burpcollaborator|oast\.(?:fun|online|site|live)/i, title: '匿名接收/回连端点', hint: '专门收数据、看有没有人上钩的临时服务' },
    { id: 'stealer-path', level: HIGH, re: /leveldb|logins\.json|login data|discord.{0,20}token|[\\/]\.ssh[\\/]id_/i, title: '账号/浏览器凭证路径', hint: '这是"拎包脚本"（stealer）的经典特征，网页脚本不该碰' },

    { id: 'storage', level: MED, re: /localStorage|sessionStorage/, title: '读写本地存储', hint: '本身正常；与网络请求同时出现才是问题' },
    { id: 'xhr', level: MED, re: /XMLHttpRequest|\bfetch\s*\(|WebSocket\s*\(|sendBeacon/, title: '发起网络请求', hint: '看目标域名是否合理' },
    { id: 'innerhtml', level: MED, re: /\.innerHTML\s*=/, title: '写入 innerHTML', hint: '能注入页面内容' },
    { id: 'doc-write', level: MED, re: /document\.write\s*\(/, title: 'document.write', hint: '改写整页' },
    { id: 'timeout-string', level: MED, re: /setTimeout\s*\(\s*['"\`]/, title: 'setTimeout 传字符串', hint: '隐式 eval' },
    { id: 'gm-xhr', level: MED, re: /GM_(xmlHttpRequest|download|notification)/, title: '油猴特权 API', hint: '跨域能力' },
    { id: 'gm-storage', level: MED, re: /GM_(getValue|setValue|listValues)/, title: '油猴存储 API', hint: '数据落在脚本自己的命名空间' },
    { id: 'keylog', level: MED, re: /addEventListener\s*\(\s*['"]key(down|up|press)/, title: '监听键盘', hint: '正常用途（快捷键）也常见，结合外发才可疑' },
    { id: 'clipboard', level: MED, re: /navigator\.clipboard|execCommand\s*\(\s*['"]copy/, title: '剪贴板读写', hint: '读剪贴板是敏感行为' },
    { id: 'iframe', level: MED, re: /createElement\s*\(\s*['"]iframe['"]|\biframe\b/, title: '创建 iframe', hint: '可用于隐藏页面/绕过同源' },
    { id: 'mutate-throttle', level: MED, re: /Object\.defineProperty|Proxy\s*\(/, title: '劫持对象行为', hint: '可用于掩盖自己的读写' },
    { id: 'dynamic-import', level: MED, re: /\bimport\s*\(/, title: '运行时动态 import()', hint: '执行时才去别处拉代码，来源要看清楚' },
    { id: 'unsafe-window', level: MED, re: /\bunsafeWindow\b/, title: 'unsafeWindow 逃逸沙箱', hint: '绕开油猴隔离，直接改页面全局' },
    { id: 'debugger', level: MED, re: /^\s*debugger\s*;?\s*$/, title: '反调试 debugger', hint: '单独一行的 debugger 常用来拖慢分析' },
    { id: 'canvas-read', level: MED, re: /toDataURL\s*\(|getImageData\s*\(|captureStream\s*\(/, title: '读取画面数据', hint: '游戏/验证码脚本常把截图当数据带走' },
    { id: 'silent-download', level: MED, re: /createObjectURL|\.download\s*=/, title: '静默触发下载', hint: '不用你点就落一个文件到磁盘' },
    { id: 'node-exec', level: MED, re: /require\s*\(\s*['"](?:child_process|https?|net|dns|os|fs)['"]\s*\)|\bchild_process\b|\bexecSync\s*\(/, title: 'Node 原生模块调用', hint: '网页脚本里不该出现；出现说明它其实是个本地程序' },
    { id: 'env-dump', level: MED, re: /\bprocess\.env\b/, title: '读取环境变量', hint: 'token / 密钥常放在这里' },

    { id: 'grant-none', level: LOW, re: /@grant\s+none/, title: '@grant none', hint: '不能调用油猴特权 API' },
    { id: 'require-remote', level: LOW, re: /@require\s+https?:/, title: '@require 远程脚本', hint: '运行时会再拉一份外部代码，注意来源' },
    { id: 'connect', level: LOW, re: /@connect\s+/, title: '@connect 声明', hint: '脚本声明允许跨域访问的域名' }
  ];

  var RISKY_HOSTS = /discord(?:app)?\.com|api\.telegram\.org|pastebin\.com|rentry\.co|ngrok\.io|trycloudflare\.com|transfer\.sh|0x0\.st|anonfiles|webhook\.site|requestbin|pipedream\.net|interactsh|oast\.|cors-anywhere|allorigins|corsproxy\.io|thingproxy|codetabs\.com|yacdn\.org/i;

  function hostOf(url) {
    var m = /^https?:\/\/([^\/?#]+)/i.exec(url);
    return m ? m[1].toLowerCase() : null;
  }

  function headerOf(text) {
    var head = text.slice(0, 4000);
    var grab = function (key) {
      var re = new RegExp('^\\s*//\\s*@' + key + '\\s+(.+)$', 'gim');
      var out = [], m;
      while ((m = re.exec(head))) out.push(m[1].trim());
      return out;
    };
    return {
      name: grab('name')[0] || '',
      version: grab('version')[0] || '',
      match: grab('match').concat(grab('include')),
      grant: grab('grant'),
      require: grab('require'),
      connect: grab('connect'),
      runAt: grab('run-at')[0] || ''
    };
  }

  function analyze(text) {
    var src = String(text == null ? '' : text);
    var lines = src.split(/\r?\n/);
    var findings = [];
    var seen = {};

    for (var i = 0; i < lines.length; i++) {
      var line = lines[i];
      if (!line.trim()) continue;
      for (var r = 0; r < RULES.length; r++) {
        var rule = RULES[r];
        if (!rule.re.test(line)) continue;
        var key = rule.id + ':' + i;
        if (seen[key]) continue;
        seen[key] = 1;
        findings.push({
          rule: rule.id,
          level: rule.level,
          title: rule.title,
          hint: rule.hint,
          line: i + 1,
          snippet: line.trim().slice(0, 160)
        });
      }
    }

    // 组合判断：读取本地凭证 + 发起网络请求 = 最经典的偷数据形状
    var readsLocal = findings.some(function (f) { return f.rule === 'cookie' || f.rule === 'storage' || f.rule === 'gm-storage'; });
    var sendsNet = findings.some(function (f) { return f.rule === 'xhr' || f.rule === 'webhook' || f.rule === 'telegram'; });
    var combo = readsLocal && sendsNet;
    if (combo) {
      findings.unshift({
        rule: 'combo-exfil',
        level: HIGH,
        title: '读取本地数据 + 发起网络请求',
        hint: '同时出现这两类行为时，最需要确认"请求发去了哪里、带走了什么"',
        line: 0,
        snippet: ''
      });
    }

    // 域名清单
    var hostCount = {};
    var urlRe = /https?:\/\/[^\s"'\`)\]}<>]+/gi, m2;
    while ((m2 = urlRe.exec(src))) {
      var h = hostOf(m2[0]);
      if (!h) continue;
      hostCount[h] = (hostCount[h] || 0) + 1;
    }
    var domains = Object.keys(hostCount).sort(function (a, b) { return hostCount[b] - hostCount[a]; }).map(function (h) {
      return { host: h, count: hostCount[h], risky: RISKY_HOSTS.test(h) };
    });

    // 结构统计
    var longest = 0, longestLine = 0;
    for (var j = 0; j < lines.length; j++) {
      if (lines[j].length > longest) { longest = lines[j].length; longestLine = j + 1; }
    }
    var escapes = (src.match(/\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}/g) || []).length;
    var stats = {
      lines: lines.length,
      chars: src.length,
      longest: longest,
      longestLine: longestLine,
      escapes: escapes,
      oneLiner: lines.length <= 3 && src.length > 2000
    };

    // 结论按严重程度排：高危在前，同级别按行号
    var order = { high: 0, medium: 1, info: 2 };
    var comboItem = null;
    findings = findings.filter(function (f) {
      if (f.rule === 'combo-exfil') { comboItem = f; return false; }
      return true;
    }).sort(function (a, b) {
      return (order[a.level] - order[b.level]) || (a.line - b.line);
    });
    if (comboItem) findings.unshift(comboItem);

    var counts = { high: 0, medium: 0, info: 0 };
    findings.forEach(function (f) { counts[f.level] = (counts[f.level] || 0) + 1; });
    var verdict = counts.high ? 'high' : (counts.medium ? 'medium' : 'clean');

    return {
      verdict: verdict,
      counts: counts,
      findings: findings,
      domains: domains,
      stats: stats,
      header: headerOf(src),
      combo: combo
    };
  }

  return { analyze: analyze, RULES: RULES };
});
