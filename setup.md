# 靶场环境搭建

本文记录在 Kali Linux（2026）上部署 PbootCMS 1.X 靶场的完整过程，重点是 **PHP 8 不兼容**导致必须源码编译 PHP 7.4.33 时踩到的四个坑及解法。

> 环境：Kali Linux 2026 / Nginx / PHP 7.4.33（源码编译至 `/opt/php74`）/ SQLite
> 站点端口：83，根目录 `/var/www/pboot141`（本文记录中为 `/home/kali/pboot141`）

---

## 0. 为什么必须用 PHP 7.4

PbootCMS 1.X 依赖两个在 PHP 8 下失效的机制：

| 问题 | 表现 |
| - | - |
| 加密 Kernel 文件 | `core/basic/Kernel.php` 为多层 `urldecode` + `eval` 混淆的授权文件，PHP 8.4 下抛出 `Cannot access offset of type string on string`，导致路由解析完全失效，所有 URL 均渲染首页 |
| 框架启动检查 | 缺少 `gd` 扩展时框架直接拒绝启动 |

已知的替代路径均不可行：

- **apt 安装 php7.4**：sury 源在 Kali 2026 上依赖断裂（`libsodium23` 不存在、`libxml2` 包名已变为 `libxml2-16`、`php-common` 版本冲突）；
- **Docker**：Kali 默认无 docker，且 `docker.io` 镜像拉取返回 000。

因此选择源码编译。

---

## 1. 获取源码

官方下载地址 `https://www.pbootcms.com/release/down/PbootCMS-V1.4.1.zip` 已 301 跳转首页，gitee 归档 403，`pbootcmspro/PbootCMS` 仓库 tags 仅从 V3.2.5 起。可用的第三方镜像是 GitHub `savalonewang/PbootCMS` 的 `1.X` 分支：

```bash
curl -L -o pboot.zip https://codeload.github.com/savalonewang/PbootCMS/zip/refs/heads/1.X
unzip pboot.zip
mv PbootCMS-1.X /home/kali/pboot141
```

校验版本：`data/` 目录时间戳应为 `2019-01-15`，`config/config.php` 中 `sn = 281BE285D7`。

> 该归档包 9.5MB，免安装，自带 SQLite 数据库，无需执行 install 流程。

---

## 2. 创建运行时目录（坑 1）

首次访问会报 **"会话路径目录创建失败"**，原因是归档包不含 `runtime/session`：

```bash
mkdir -p /home/kali/pboot141/runtime/session
chmod -R 777 /home/kali/pboot141/runtime
chmod -R 777 /home/kali/pboot141/data
```

---

## 3. 编译 libxml2 2.9.14（坑 2）

系统自带 libxml2 ≥ 2.12，与 PHP 7.4 的 `libxml` 扩展不兼容（编译期报 API 变更错误，运行时 `DOMDocument` 异常）。必须单独编译一份旧版并让 PHP 链接它。

官方源 `download.gnome.org`、`mirrors.kernel.org`、`mirror.rackspace.com`、`xmlsoft.org` 实测均不可达（000 / 404），**仅 `gitlab.gnome.org` 返回 200**：

```bash
cd /tmp
git clone --depth 1 --branch v2.9.14 https://gitlab.gnome.org/GNOME/libxml2.git libxml2-v2.9.14
cd libxml2-v2.9.14

# git 快照不含 configure，需先生成
sudo apt install -y autoconf automake libtool
./autogen.sh --prefix=/opt/libxml2 --without-python

make -j$(nproc)
sudo make install
```

验证：`ls /opt/libxml2/lib/libxml2.so*` 应存在。

---

## 4. 编译 PHP 7.4.33（坑 3、坑 4）

```bash
sudo apt install -y build-essential bison re2c pkg-config \
  libjpeg-dev libfreetype6-dev libpng-dev libsqlite3-dev zlib1g-dev

cd /tmp
curl -L -o php-7.4.33.tar.gz https://www.php.net/distributions/php-7.4.33.tar.gz
tar xzf php-7.4.33.tar.gz && cd php-7.4.33
```

### 坑 3：OpenSSL 3 不兼容

PHP 7.4 不支持 OpenSSL 3 的 API，configure 阶段直接失败。本项目不需要 HTTPS 客户端能力，直接关闭：

```
--without-openssl --without-curl
```

### 坑 4：GCC 默认 C23 导致 `scanf.c` 编译报错

新版 GCC 默认使用 C23 标准，PHP 7.4 源码中的 `scanf.c` 会因函数声明变更而报错。强制指定 gnu17：

```bash
export CFLAGS="-O2 -std=gnu17 -w"
```

### 坑 5：缺少 gd

框架启动检查要求 gd 扩展：

```
--enable-gd --with-jpeg --with-freetype
```

### 完整 configure

```bash
./configure \
  --prefix=/opt/php74 \
  --with-config-file-path=/opt/php74/etc \
  --with-libxml-dir=/opt/libxml2 \
  --enable-fpm \
  --with-fpm-user=www-data \
  --with-fpm-group=www-data \
  --enable-gd --with-jpeg --with-freetype \
  --enable-mbstring \
  --with-sqlite3 --with-pdo-sqlite \
  --enable-sockets \
  --with-zlib \
  --without-openssl --without-curl

make -j$(nproc)
sudo make install
```

编译成功时间戳记录：2026-12-19 12:27:02。

### 验证扩展

```bash
/opt/php74/bin/php -m | grep -E 'gd|sqlite3|pdo_sqlite|mbstring|libxml'
```

---

## 5. 配置 PHP-FPM

```bash
sudo cp /opt/php74/etc/php-fpm.conf.default /opt/php74/etc/php-fpm.conf
sudo cp /opt/php74/etc/php-fpm.d/www.conf.default /opt/php74/etc/php-fpm.d/www.conf
sudo cp /tmp/php-7.4.33/php.ini-production /opt/php74/etc/php.ini
```

systemd 单元 `/etc/systemd/system/php74-fpm.service`：

```ini
[Unit]
Description=PHP 7.4.33 FastCGI Process Manager
After=network.target

[Service]
Type=simple
ExecStart=/opt/php74/sbin/php-fpm --nodaemonize
ExecReload=/bin/kill -USR2 $MAINPID
Restart=always

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now php74-fpm
ls -l /run/php/php74-fpm.sock   # 确认 socket 存在
```

---

## 6. 配置 Nginx（PATH_INFO）

PbootCMS 1.X 使用 `index.php/控制器/方法` 形式的伪静态，必须启用 `PATH_INFO`，否则路由恒指向首页。

`/etc/nginx/sites-available/pboot141`：

```nginx
server {
    listen 83;
    root /home/kali/pboot141;
    index index.php index.html;

    location / {
        try_files $uri $uri/ /index.php?$args;
    }

    location ~ \.php(/|$) {
        fastcgi_split_path_info ^(.+\.php)(/.*)$;
        fastcgi_pass unix:/run/php/php74-fpm.sock;
        fastcgi_index index.php;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        fastcgi_param PATH_INFO $fastcgi_path_info;
    }
}
```

```bash
sudo ln -s /etc/nginx/sites-available/pboot141 /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
```

验证：`curl -s -o /dev/null -w '%{http_code} %{size_download}\n' http://127.0.0.1:83/` 应返回 `200 19363` 左右。

---

## 7. 绕过 Kernel 授权码校验

加密的 `core/basic/Kernel.php` 会校验域名授权码，校验失败即终止程序，直接返回授权错误页。由于该文件为加密混淆（多层 `urldecode` + `eval`），无法还原明文逻辑，采用**函数层短路**的方式绕过：

编辑 `core/function/helper.php`，在 `error()` 函数开头插入：

```php
function error($string = '', $back = true)
{
    // LICENSE_BYPASS: 授权码校验失败时不终止程序（仅用于本地靶场）
    if (strpos($string, '授权码') !== false) {
        return;
    }
    // ... 原有代码
}
```

修改前务必备份：`cp core/function/helper.php core/function/helper.php.orig`

> 此改动仅用于让靶场可运行，**不属于漏洞利用的一部分**，生产环境不得使用。

---

## 8. 验证部署

```bash
# 首页可达
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:83/

# 执行验证脚本
cp scripts/verify_if.php /home/kali/pboot141/
/opt/php74/bin/php /home/kali/pboot141/verify_if.php
```

预期 A 组输出 `side_effect_len=31177` 与 `HIT_PHPINFO: PHP Version 7.4.33`，B 组输出 `HIT_CMD: uid=1000(kali)`。

---

## 9. 排错速查

| 现象 | 原因 | 处理 |
| - | - | - |
| 会话路径目录创建失败 | 缺 `runtime/session` | `mkdir -p` + chmod 777 |
| 所有 URL 都返回首页 | 缺 `PATH_INFO` | Nginx 加 `fastcgi_split_path_info` |
| `Cannot access offset of type string on string` | PHP 8 执行加密 Kernel | 换 PHP 7.4 |
| 授权错误页 | Kernel 域名校验 | helper.php 短路 `error()` |
| 框架拒绝启动，提示 gd | 未编 gd | configure 加 `--enable-gd` |
| `scanf.c` 编译报错 | GCC 默认 C23 | `CFLAGS="-std=gnu17"` |
| configure 报 OpenSSL 版本 | OpenSSL 3 | `--without-openssl` |
| libxml 相关编译错误 | 系统 libxml2 ≥ 2.12 | 编译 2.9.14 并 `--with-libxml-dir` |
| GET 参数含 `{` 返回 572 | Kernel 字符过滤 | 这是靶场的入口阻断点，属研究对象的一部分，见报告 S7 |
