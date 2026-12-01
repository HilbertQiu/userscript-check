# 脚本体检器（userscript-check）

把一段 JS / userscript 粘进来，**不执行它**，只看文本特征，告诉你它有没有可疑行为。

## 打开

双击 `index.html`（同目录的 `analyzer.js` 必须在）。

或者：

```bash
cd userscript-check && python3 -m http.server 8769
# 浏览器打开 http://127.0.0.1:8769/
```

## 检查什么

- **混淆**：`eval` / `new Function` / `atob` / `btoa` / `String.fromCharCode` / 十六进制转义
- **外发**：`fetch` / `XMLHttpRequest` / `WebSocket` / `sendBeacon`，以及出现的所有域名
- **凭证**：`document.cookie`、`localStorage`、`sessionStorage`、油猴存储 API
- **投递点**：Discord webhook、Telegram Bot API、pastebin/ngrok 这类常见落脚点
- **藏去向**：公共 CORS 代理（allorigins / corsproxy / codetabs…）、裸 IP 直连、webhook.site / requestbin / interactsh 这类匿名端点
- **窃密特征**：浏览器凭证路径（`leveldb` / `logins.json` / `.ssh/id_`）、Node 原生模块（`child_process` / `fs` / `https`）、读 `process.env`
- **规避分析**：单独一行的 `debugger`、`unsafeWindow`、`defineProperty` / `Proxy` 劫持
- **数据提取**：`toDataURL` / `getImageData`（读画面）、`createObjectURL` / `.download`（静默下载）、运行时 `import()`
- **组合判断**：既读本地凭证、又发起网络请求 → 直接标高危
- **userscript 头部**：`@name` / `@match` / `@grant` / `@require` / `@connect`
- **代码形状**：行数、最长一行、转义字符数量、是否整份挤在几行里

结论分三档：高危 / 注意 / 提示，每条都带行号，点行号跳到左边对应行。

## 已知限制

- **纯正则匹配**，看不懂混淆后的真实行为；运行时拼出来的字符串也看不到
- 会**误报**：注释里出现 `eval` 也会算一条；正常 canvas 截图会撞 `toDataURL`；纯 Node 脚本会撞 `require('fs')`
- 规则是**逐行**匹配，跨行拆开的写法抓不到（例如把 `eval` 拆成两行）
- 只覆盖我认识的那几类特征，新花样可能漏
- 加规则：改 `analyzer.js` 顶部的 `RULES` 数组，一条 `{ id, level, re, title, hint }`，页面不用动
- 改完规则跑一次回归：`node selftest.cjs`（9 个样本，含良性脚本防误报）
- **不当沙箱用**：它只告诉你"看起来可疑"，不能证明安全

真要跑来源不明的东西：用不登录主账号的浏览器配置，或者干脆别跑。
