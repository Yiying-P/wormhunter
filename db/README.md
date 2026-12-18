# 病毒库目录

这里不提交下载的病毒库原文和编译后的二进制索引（体积大且每天更新）。运行：

```bat
WormHunter.exe update
```

会在数据目录（默认 `%LOCALAPPDATA%\WormHunter`，`--data` 可改）生成：

```text
db/
  md5.bin                 排序后的 16 字节 MD5 索引
  sha256.bin              排序后的 32 字节 SHA256 索引
  custom-hashes.txt       用户自定义：每行 "MD5或SHA256 名称"
  meta.txt                更新时间与数量统计
  raw/
    clamav/               main.cvd / daily.cvd 及解析出的 .md5.txt / .sha256.txt
    virusshare/           VirusShare_00000.md5 ... VirusShare_00516.md5
  chunks/                 分块排序与归并临时文件（可安全删除，下次重建）
```

来源：

- ClamAV 官方镜像 `main.cvd` + `daily.cvd` 中的 `.hdb` / `.hsb` / `.mdb` / `.msb` 哈希；
- VirusShare 全量 MD5 列表（517 份）；
- 本地 `custom-hashes.txt`。

说明：公开哈希源无法覆盖“全网所有样本”；这里聚合的是当前可公开批量获取的两大哈希集合。
