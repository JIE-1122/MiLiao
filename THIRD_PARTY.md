# 第三方组件

- [GmSSL-Python](https://github.com/GmSSL/GmSSL-Python/tree/ca69e8caa1c5e536e377b4b8d92c783fd3739472) 的 Python 绑定位于 gmssl.py。本项目修改了动态库加载路径，固定加载随项目提供的 Windows x64 库。
- [GmSSL](https://github.com/guanzhi/GmSSL) 3.2.0 的本地 Windows x64 运行库位于 GmSSL-3.2.0-win64/bin/gmssl.dll。随项目提供的 DLL 的 SHA-256 如下，供核对文件一致性。

```text
9DA9CC70507CE7A124B67CFC10C32A6C8C14F08CAA6F50A19ECFA21C8F75DEB0
```

Copyright 2014–2026 The GmSSL Project. All Rights Reserved.

以上第三方组件使用 [Apache License 2.0](GmSSL-Python-LICENSE.txt)。此许可说明仅针对第三方组件。

其他 Python 依赖由 pip 安装，版本见 requirements.txt。
