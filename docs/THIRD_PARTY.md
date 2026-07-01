# 第三方代码说明

本仓库在 `vendor/russh-chisel/` 中内置了一份 `russh` 源码副本，用于固定当前重构版本依赖的 SSH 行为。

- 上游项目：<https://github.com/warp-tech/russh>
- vendored crate 名称：`russh`
- vendored crate 版本：`0.61.2`
- 上游许可：Apache-2.0

主项目使用 MIT License。发布二进制或源码包时，请同时保留本文件、根目录 `LICENSE` 以及 `vendor/russh-chisel/Cargo.toml` 中的许可信息。
