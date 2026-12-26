# WirePass 浏览器扩展上架与签名指南

每次执行 `npm run build:ext` 会自动在 `apps/browser-extension/dist/store-packages/` 生成可直接提交到各浏览器官方商店的安装包：

| 商店 | 上传文件 | 说明 |
| --- | --- | --- |
| Chrome Web Store | `wirepass-chrome-web-store.zip` | 已自动移除本地开发用 `"key"` 字段，符合 Chrome Web Store 审核规范 |
| Microsoft Edge Add-ons | `wirepass-edge-addons.zip` | 与 Chromium 兼容，已移除 `"key"` 字段 |
| Firefox Add-ons (AMO) | `wirepass-firefox-amo.xpi` | 内置固定 Gecko ID `wire-pass@k0ngk0ng.dev`，支持公开上架或免费 Unlisted 自动签名 |

---

## 1. Firefox AMO 免费自动签名（最快，几分钟完成，即可实现真·一键安装）

1. 登录 [Mozilla Add-ons Developer Hub](https://addons.mozilla.org/developers/addon/submit/distribution)。
2. 选择 **On your own**（非公开自发版，无需人工等待审核）或 **On this site**（公开上架商店），上传 `wirepass-firefox-amo.xpi`。
   - 或使用命令行自动签名：
     ```bash
     npx web-ext sign \
       --source-dir apps/browser-extension/dist/firefox \
       --channel unlisted \
       --api-key "$AMO_JWT_ISSUER" \
       --api-secret "$AMO_JWT_SECRET"
     ```
3. 下载签名后的 `.xpi`，放入 `apps/browser-extension/signed/wirepass-firefox.xpi` 并重新构建 WirePass，桌面端点击 Firefox 的「安装扩展」即可直接拉起 Firefox 弹窗一键永久安装。

## 2. Chrome Web Store 提交

1. 打开 [Chrome Web Store Developer Dashboard](https://chrome.google.com/webstore/devconsole) → **New Item** → 上传 `wirepass-chrome-web-store.zip`。
2. 审核通过后获得 32 位正式扩展 ID，填入 `apps/desktop/src-tauri/src/main.rs` 中的 `STORE_CHROME_EXT_ID` 与 `STORE_CHROME_URL`。
3. 桌面端会自动同时写入官方 `External Extensions` 注册项并直达商店安装页，无需开启开发者模式。

## 3. Microsoft Edge Add-ons 提交

1. 打开 [Microsoft Partner Center — Edge Add-ons](https://partner.microsoft.com/dashboard/microsoftedge) → 上传 `wirepass-edge-addons.zip`。
2. 审核通过后填入 `STORE_EDGE_EXT_ID` 与 `STORE_EDGE_URL`。

---

## 商店审核文案模板（可直接复制）

### Single Purpose / 单一用途说明
> WirePass connects exclusively to the user's local WirePass desktop password manager over Native Messaging to autofill login credentials and TOTP codes on the active website after an explicit user click.

### Permission Justifications / 权限说明
- **`nativeMessaging`**: Communicates strictly with the local WirePass desktop application (`com.k0ngk0ng.wire_pass`) to query origin-matched credentials and fill secrets without storing any passwords inside the browser.
- **`activeTab`**: Reads the active tab's exact origin when the user clicks the WirePass toolbar action or inline autofill button so credentials are scoped strictly to the current site.
- **`storage`**: Stores ephemeral per-session pairing identifiers in `chrome.storage.session` (cleared on lock/browser exit); zero passwords or vault data are persisted in extension storage.
- **Content Scripts (`https://*/*`, `http://*/*`)**: Detects login username, password, and OTP inputs on websites and renders an isolated Closed Shadow DOM autofill button so the user can autofill with one click.

### Privacy Policy / 隐私声明
- WirePass collects **zero** user data, analytics, browsing history, or telemetry.
- All communication occurs strictly locally between the browser extension and the user's local WirePass desktop app via OS Native Messaging; no data is ever transmitted to any remote server.
