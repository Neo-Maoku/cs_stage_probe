# `cs_stage_probe.py` 使用说明

`cs_stage_probe.py` 现在是单文件版本，不再依赖外部 `resources` 目录。

脚本已经内嵌了解码阶段需要的 x64/x86 decoder 长度信息，所以你把这一个脚本拷到别的目录，也可以直接运行，不需要再额外携带：

- `xor64.bin`
- `xor.bin`

## 这个脚本能做什么

- 主动探测 HTTP/HTTPS stager 入口
- 保存命中的原始响应体
- 离线解析响应体中的 stage
- 提取其中嵌入的 Beacon 配置项

适合做授权环境下的自查，例如：

- 默认 `/stager`、`/stager64` 是否仍然暴露
- checksum 路径是否仍然能命中
- 返回的 stage 是否能直接被解析出 watermark、URI、Host Header、User-Agent、端口等信息

## 常用命令

### 查看帮助

```powershell
python .\cs_stage_probe.py -h
```

### 在线探测目标

```powershell
python .\cs_stage_probe.py `
  --base https://<target-host>:443 `
  --save-dir .\stage_dumps
```

### 指定 Host/SNI 后探测

```powershell
python .\cs_stage_probe.py `
  --base https://<backend-host>:8443 `
  --host <listener-host> `
  --save-dir .\stage_dumps
```

### 离线解析本地保存的响应体

```powershell
python .\cs_stage_probe.py `
  --file .\sample_stage.bin `
  --arch x64
```

### 使用脱敏输出，方便截图或写文档

```powershell
python .\cs_stage_probe.py `
  --base https://<target-host>:443 `
  --redact
```

## 主要参数

- `--base`
  - 目标基础 URL
- `--file`
  - 离线解析本地文件
- `--profile`
  - 从 profile 中提取 `uri_x86`、`uri_x64`
- `--host`
  - 覆盖 HTTP `Host` 和 TLS SNI
- `--save-dir`
  - 保存命中的原始响应体
- `--path`
  - 追加自定义探测路径
- `--header`
  - 追加额外请求头
- `--redact`
  - 对输出结果做脱敏

## 关于单文件实现

这个版本不再从外部读取 `xor.bin` 和 `xor64.bin`，而是直接在脚本内部内嵌了解码所需的长度信息：

- x64 decoder 长度：`63`
- x86 decoder 候选长度：`53` 到 `88`

对于这个脚本的用途来说，真正需要的是这些长度，而不是整份二进制资源文件本身。

## 验证建议

先做两个基本检查：

```powershell
python -m py_compile .\cs_stage_probe.py
python .\cs_stage_probe.py -h
```

如果你准备截图或对外展示，建议直接加 `--redact`。
