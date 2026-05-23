# 优易 U 盘加密软件内容恢复工具

这是面向老软件《优易U盘加密软件》`ue.exe` / `hp.disk` 容器的现代化内容恢复工具。项目目标是在 macOS、Linux、Windows 上尽量不依赖原始 Windows 驱动，直接识别旧版加密容器、验证密码、按需解密并恢复 NTFS / FAT32 文件系统中的内容。

本仓库只包含非隐私代码、一个空密码字典模板，以及兼容性分析所需的 `reference/ue.exe`。请不要把自己的 `hp.disk`、恢复出的照片/文档、raw 镜像、密码字典实填内容提交到公开仓库。

## 功能

- 探测 `hp.disk` 的旧 TrueCrypt 4.3a 风格卷头，支持 `standard` 与优易常见的 `hp-gap64` 布局。
- 支持 AES / Serpent / Twofish / Blowfish / CAST5 / Triple DES 以及旧版组合加密模式中的 LRW / CBC 变体。
- 对 NTFS 容器按需解密并列出、提取文件，支持命名数据流 sidecar 输出。
- 对 FAT32 容器按需解密并列出、提取文件，支持已删除目录项的尽力恢复。
- 对解密后的虚拟卷进行 JPG / PNG / GIF / BMP 文件雕刻。
- 可从 `reference/ue.exe` 提取内嵌的 `HPMobileDisk` 驱动用于研究比对。
- 附带 Rust 版 AES-LRW 顺序解密小工具，适合已知密钥时做大文件转储。

## 合法使用说明

本工具用于恢复你自己合法持有介质中的历史数据，或用于兼容性研究。不要用于绕过他人授权、读取他人介质、批量撞库或任何未获授权的数据访问。命令输出可能显示命中的明文密码；在共享终端日志前请先脱敏。

`LICENSE` 只覆盖本仓库的恢复工具源码。`reference/ue.exe` 是历史软件兼容性参考文件，权利归原权利人所有。

## 目录结构

```text
.
├── hpdisk_tool.py          # 卷头探测、参数确认、整卷解密
├── recover_hp_ntfs.py      # NTFS 容器列目录、提取、雕刻
├── recover_hp_fat32.py     # FAT32 容器列目录、提取、删除项恢复、雕刻
├── file_carver.py          # 文件签名雕刻通用模块
├── extract_hpmobiledisk.py # 从 ue.exe 提取内嵌驱动资源
├── hpdisk_probe.c          # 旧 TrueCrypt 4.3a 代码旁路验证用 C 包装器
├── lrw_aes_dump/           # Rust AES-LRW 顺序解密工具
├── reference/ue.exe        # 原优易程序样本，用于兼容性研究
├── password_candidates.txt # 空密码字典模板
└── tests/                  # 不含私有样本的基础单元测试
```

## 安装

### 1. 克隆仓库

```bash
git clone https://github.com/eyaeya/youyi-udisk-recovery.git
cd youyi-udisk-recovery
```

### 2. 创建 Python 虚拟环境

macOS / Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Windows PowerShell:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

### 3. 可选：安装 Rust 工具链

只有在你需要使用 `lrw_aes_dump` 做已知密钥的大文件顺序解密时才需要 Rust：

```bash
cd lrw_aes_dump
cargo build --release
cd ..
```

## 准备输入文件

把待恢复的优易容器文件放到本仓库外部或 `.gitignore` 覆盖的位置，例如：

```text
work/
└── hp.disk
```

准备密码有两种方式：

1. 已知密码时直接传 `--password`。
2. 需要尝试多个候选密码时，把候选密码逐行写入 `password_candidates.txt`。仓库里的这个文件默认是空文件，请不要提交填入真实密码后的版本。

## 快速使用

### 1. 探测容器密码与参数

```bash
python hpdisk_tool.py probe work/hp.disk password_candidates.txt
```

常见输出包含：

```text
MATCH
offset=0x0
password=你的密码
hash=ripemd160
ea=AES
mode=LRW
layout=hp-gap64
```

如果候选范围太大，可以限制探测参数：

```bash
python hpdisk_tool.py probe work/hp.disk password_candidates.txt \
  --offset 0x0 \
  --layout hp-gap64 \
  --hash ripemd160 \
  --ea AES \
  --workers 4
```

### 2. 判断文件系统类型

优易历史容器里常见 NTFS 和 FAT32。可以先尝试 NTFS：

```bash
python recover_hp_ntfs.py work/hp.disk --password "你的密码" list --limit 20
```

如果提示找不到有效 NTFS 卷，但卷头密码匹配，再尝试 FAT32：

```bash
python recover_hp_fat32.py work/hp.disk --password "你的密码" list --limit 20
```

也可以使用密码文件：

```bash
python recover_hp_ntfs.py work/hp.disk --password-file password_candidates.txt list --limit 20
```

### 3. 提取文件

NTFS 提取所有普通文件：

```bash
python recover_hp_ntfs.py work/hp.disk --password "你的密码" extract recovery_output/ntfs
```

NTFS 只提取常见图片：

```bash
python recover_hp_ntfs.py work/hp.disk --password "你的密码" extract recovery_output/photos --photos-only
```

NTFS 深度扫描删除或失联的 MFT 记录：

```bash
python recover_hp_ntfs.py work/hp.disk --password "你的密码" extract recovery_output/deep_ntfs --deep-recover-deleted
```

FAT32 提取：

```bash
python recover_hp_fat32.py work/hp.disk --password "你的密码" extract recovery_output/fat32
```

FAT32 尝试恢复删除目录项：

```bash
python recover_hp_fat32.py work/hp.disk --password "你的密码" extract recovery_output/fat32_deleted --deep-recover-deleted
```

只恢复 FAT32 删除项：

```bash
python recover_hp_fat32.py work/hp.disk --password "你的密码" extract recovery_output/fat32_deleted_only --deep-recover-deleted --deleted-only
```

### 4. 文件雕刻

当文件系统目录结构损坏时，可以在解密后的虚拟卷上按文件签名搜索：

```bash
python recover_hp_ntfs.py work/hp.disk --password "你的密码" carve carve_output/ntfs --types jpg,png,gif,bmp
python recover_hp_fat32.py work/hp.disk --password "你的密码" carve carve_output/fat32 --types jpg,png
```

限制输出数量和单文件大小：

```bash
python recover_hp_ntfs.py work/hp.disk --password "你的密码" carve carve_output/limited \
  --max-files 100 \
  --max-file-size-mb 24
```

### 5. 整卷解密为 raw 镜像

当你已经通过 `probe` 得到 offset / hash / ea / layout 后，可以导出 raw 镜像：

```bash
python hpdisk_tool.py decrypt work/hp.disk recovered.raw \
  --offset 0x0 \
  --password "你的密码" \
  --hash ripemd160 \
  --ea AES \
  --layout hp-gap64
```

macOS 上可只读挂载：

```bash
python hpdisk_tool.py decrypt work/hp.disk recovered.raw \
  --offset 0x0 \
  --password "你的密码" \
  --hash ripemd160 \
  --ea AES \
  --layout hp-gap64 \
  --mount
```

Linux 可用 `losetup` / `mount -o ro,loop` 挂载 raw 镜像；Windows 可用能挂载 raw 磁盘镜像的取证或磁盘工具。挂载前建议只读，避免改写恢复材料。

## 从 ue.exe 提取驱动

查看 `ue.exe` 的 PE 资源：

```bash
python extract_hpmobiledisk.py --list
```

提取内嵌驱动：

```bash
python extract_hpmobiledisk.py
```

默认会读取 `reference/ue.exe`，并在当前目录写出 `hpmobiledisk.sys`。该驱动不是恢复流程必需项，主要用于历史软件结构分析和兼容性验证。

## Rust AES-LRW 转储工具

当你已经有 AES 主密钥和 LRW 辅助密钥时，可使用 Rust 工具按顺序解密：

```bash
cd lrw_aes_dump
cargo build --release
./target/release/lrw_aes_dump ../work/hp.disk ../recovered.raw 0x200 <aes_key_hex> <lrw_key_hex>
```

参数含义：

- `input`：原始 `hp.disk`。
- `output`：输出 raw 文件。
- `data_offset_hex`：密文数据起始偏移。
- `aes_key_hex`：32 字节 AES-256 密钥，64 个十六进制字符。
- `lrw_key_hex`：16 字节 LRW key，32 个十六进制字符。
- `bytes_to_decrypt_hex`：可选，限制解密长度。

## 测试

仓库测试不包含任何私人 `hp.disk` 样本：

```bash
python -m unittest discover -s tests -v
```

如果你在本地有自己的样本，可以先运行：

```bash
python recover_hp_ntfs.py work/hp.disk --password "你的密码" list --limit 5
python recover_hp_fat32.py work/hp.disk --password "你的密码" list --limit 5
```

## 常见问题

### `provide --password or --password-file`

恢复命令需要 `--password` 或 `--password-file` 二选一。`password_candidates.txt` 默认是空模板，使用密码文件前需要自行填入候选密码。

### `no matching header found with the supplied password(s)`

候选密码不匹配，或卷头偏移、布局、哈希、加密算法不在默认组合里。先用 `hpdisk_tool.py probe` 扩大搜索范围，再把命中的参数用于后续命令。

### `matching header(s) found, but none opened a valid NTFS volume`

密码和卷头可能正确，但内部文件系统不是 NTFS。改用 `recover_hp_fat32.py` 尝试 FAT32。

### 提取出的文件名或目录异常

老系统里的长文件名、删除项、损坏目录项可能不完整。FAT32 删除项恢复使用连续簇读取作为尽力策略，不保证所有文件完整。

### 依赖安装失败

`pycryptoplus` 是较老的包。如果在最新 Python 上安装失败，建议先使用 Python 3.10 到 3.12 的虚拟环境，并确认已升级 `pip` 和 `setuptools`。

## 隐私与发布注意事项

公开提交前建议运行：

```bash
git status --short
git check-ignore -v work/hp.disk recovered.raw recovery_output/ 2>/dev/null
```

不要提交：

- `hp.disk` 或其他磁盘镜像。
- `recovered.raw`、`*.raw`、`*.img`、`*.disk`。
- `recovery_output/`、`carve_output/`、`recovered_files/`。
- 填入真实密码后的 `password_candidates.txt`。
- 包含个人照片、聊天记录、文档、cookie、浏览器缓存的恢复结果。
