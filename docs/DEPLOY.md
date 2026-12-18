# 部署

## 直接跑

```bash
git clone <repo-url> qwenwork-gateway && cd qwenwork-gateway
npm install
mkdir -p data
QW_DIR="$PWD/data" \
QW_API_KEY="sk-qw-your-key" \
QW_ADMIN_PASS="your-admin-pass" \
PORT=4021 QW_BIND=127.0.0.1 \
node server.mjs
```

`QW_API_KEY` 与 `QW_ADMIN_PASS` 都是必填，缺一个进程直接退出。

## systemd

`/etc/systemd/system/qwenwork-gateway.service`：

```ini
[Unit]
Description=QwenWork Gateway
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/opt/qwenwork-gateway
Environment=PORT=4021
Environment=QW_BIND=127.0.0.1
Environment=QW_DIR=/opt/qwenwork-gateway/data
Environment=QW_API_KEY=sk-qw-your-key
Environment=QW_ADMIN_PASS=your-admin-pass
Environment=QW_CONNECTIONS=200
Environment=QW_MODE=cache-safe
Environment=TZ=Asia/Shanghai
ExecStart=/usr/bin/node server.mjs
Restart=on-failure
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now qwenwork-gateway
sudo journalctl -u qwenwork-gateway -f
```

注意 node 路径：用 `which node` 的真实路径（有的发行版装在 `/usr/local/bin/node`，写成 `/usr/bin/node` 会 203/EXEC）。

## Docker

```dockerfile
FROM node:22-alpine
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
COPY . .
ENV PORT=4021 QW_BIND=0.0.0.0 QW_DIR=/data
EXPOSE 4021
VOLUME ["/data"]
CMD ["node", "server.mjs"]
```

```bash
docker build -t qwenwork-gateway .
docker run -d --name qw-gw -p 127.0.0.1:4021:4021 \
  -e QW_API_KEY=sk-qw-your-key -e QW_ADMIN_PASS=your-admin-pass \
  -v qw-data:/data qwenwork-gateway
```

## 反向代理（nginx）

```nginx
location / {
    proxy_pass http://127.0.0.1:4021;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $remote_addr;

    # 流式必须关缓冲
    proxy_buffering off;
    proxy_cache off;
    chunked_transfer_encoding on;
    proxy_read_timeout 600s;
    proxy_send_timeout 600s;
}
```

流式被缓冲会导致客户端「一次性吐出全文」，看到这个现象先查 `proxy_buffering`。

## 安全清单

- [ ] `QW_API_KEY` / `QW_ADMIN_PASS` 用强随机值，别用示例值。
- [ ] `QW_BIND=127.0.0.1`，只通过反代暴露；确实要公网直连时前面套 HTTPS + IP 限制。
- [ ] `chmod 600 $QW_DIR/accounts.json`，里面是明文令牌。
- [ ] 面板与 API 不要走同一个不受控的公网入口；面板建议加 Basic Auth 或 IP 白名单。
- [ ] 定期清理 `usage.jsonl`、`latency.jsonl`、`gw.log`（默认不轮转）。
- [ ] 公网部署前先改掉一切默认值。

## 升级

```bash
git pull
npm install
sudo systemctl restart qwenwork-gateway
```

`PORT` 变了要同步改反代；`accounts.json` 结构向后兼容，升级不必迁移。