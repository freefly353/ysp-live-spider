# YSP Live Spider for JSTV

央视频直播 spider，CatVod spider（Node.js）格式，供 JSTV 使用。

- 64 个频道：央视 30 + 卫视 34
- 三路解析：BK（cKey/TEA 签名 + bkliveinfo）、Device（投屏设备协议，含 4K/8K）、JCE（JCE/QMF 二进制协议，回看 7 天）
- 频道以站点分类条目呈现，点播时 `play()` 实时解析出带签名的播放地址；回看经 `play()` 的 `timeshift` + `proxy()`

## 文件

- `ysp-live-spider.js` — spider 本体（Node.js CommonJS，导出 spider 对象 `{ meta, init, home, homeVod, category, detail, play, search, live, proxy, destroy }`）

## 重建的 bundle（供 JSTV 直接使用）

- `cat/index.js` — 在官方 CatVodSpider iOS bundle（CatVodSpiderios 0.1.0）基础上重建：**只保留央视频 spider（`nodejs_ysp`）**，其余 53 个内置 spider 已从启动列表移除（原 bundle 内容除此之外未改动）。站点列表里将只剩央视频。
- `cat/index.js.md5` — `cat/index.js` 的 MD5 校验值。
- `cat/index.config.js` + `cat/index.config.js.md5` — JSTV 添加源时会从同一目录下载的 App 配置。**这两个文件缺了会导致添加源时报下载失败 404**，2026-10-25 补上后才完整。配置以原 bundle 发行版自带的为准，只改了一处：`sites.list` 限定为仅 `nodejs_ysp`（央视频），其余网盘登录等设置项原样保留。
- JSTV 里粘贴 `.md5` 链接：https://raw.githubusercontent.com/freefly353/ysp-live-spider/main/cat/index.js.md5
- 本地验证：重建服务在本地跑通过（/health、站点列表含 nodejs_ysp、init/home/category/detail/search/play 路由均通）；play() 的真实上游仍需在自己网络验证。

## 安装

JSTV 下发的 CatVodSpider iOS 服务端 bundle 只认编译进去的内置 spider：新 spider 须随 bundle 一起重建打包，再托管新的 `index.js` + `.md5` 供 JSTV 拉取（见上节，本仓库已提供重建版）。站点配置示例：

```json
{ "key": "nodejs_ysp", "name": "央视频", "type": 3, "searchable": 1, "quickSearch": 1, "filterable": 0 }
```

`ext`（可选）：`{ "debug": false, "storePath": "<绝对路径>", "defaultRate": "36p" }`，用于持久化设备身份与 JCE guid。

## 验证状态

- 本地验证 15/15 通过：TEA/cKey、Device 签名、JCE 编解码与 NanoTV 原版逐字节一致；`play()` 三路模拟上游均通。
- **真实上游未验证**：构建环境的出口网络连不上央视频域名（bkliveinfo/jacc 连接超时），需在自己的网络或 JSTV 实机上验证。
- timeshift 的 URL 形状与 proxy() 参数格式按 bundle 的 `/proxy` 路由推断，未经实机验证。

## 来源

移植自 [ysp-live v9.5.0](https://garysclub.sharewithyou.dpdns.org/ysp-live/ysp-live-v9.5.py)（Gary's Club）及其 NanoTV JS 移植版；目标接口形状来自 JSTV 的 CatVodSpider iOS 服务端 bundle。当前 spider v1.0.4 另移植了 nano 2.0.16 的 Device appSecret 会话复用；Gary 最终版 v20261203 的新增机制（Device 播放验证、失败计数冷却、BK 候选探测等）评估中，见下方存档。


## 直播代理（2026-10-29，解决播几分钟就停的问题）

央视频的播放地址是带签名的短有效期地址（BK 5 分钟、Device 1 分钟、JCE 14 分钟），播放器直接拿上游地址播，地址一过期就停。现改成代理式：`play()` 返回本地代理地址（`…/spider/ysp/3/proxy/live.m3u8?…`），播放器轮询这个本地地址；代理在服务端拉上游 m3u8、改写分片地址、上游地址过期时自动重新签名，保证直播不断流。另修了一个打包层问题：bundle 的 `/proxy` 路由此前会把代理返回的 `[status, content-type, body, headers]` 元组 JSON 序列化成数组（实测返回 HTTP 200 + JSON 数组），现适配层改用 Fastify reply 对象按元组真实发送，分片二进制也能正确回传。

## 上游原文件存档（Gary 最终版 v20261203）

2026-12-04 存档。Gary's Club 于 2026-12-03 发布 v20261203 并宣布今后不再更新；`upstream/v20261203/` 保存其原始发布文件，仅作参考与移植对照，权利归原作者。来源：https://garysclub.sharewithyou.dpdns.org/ysp-live/ （Gary's Club，https://t.me/garysclub）。

- `upstream/v20261203/scripts/ysp-live-v20261203.js` — nanoTV 播放器脚本
- `upstream/v20261203/scripts/ysp-live-v20261203.py` — Python 版（APTV / mytv-android / 桌面运行）
- `upstream/v20261203/rules/ysp.module` — Shadowrocket 分流模块（导入后启用直连）
- `upstream/v20261203/rules/ysp.list` — Surge / Loon 远程规则集（策略选 DIRECT）
- `upstream/v20261203/packages/ysp-live-v20261203.zip` — 桌面包（Windows/macOS/Linux，`python ysp-live-v20261203.py`）
- `upstream/v20261203/packages/ysp-live-docker-v20261203.zip` — Docker 包（`docker compose up -d --build`）
- 本机订阅地址：http://127.0.0.1:8767/all.m3u
