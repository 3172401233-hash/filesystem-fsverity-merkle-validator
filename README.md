# filesystem-fsverity-merkle-validator

验证 fs-verity Merkle 树、页和文件更新（纯内存模拟）。

## 重要说明

本项目**不访问任何真实的加密文件或启用了 fs-verity 的文件**，也不调用
内核 fs-verity 接口。所有文件内容、页摘要、Merkle 节点和签名都在内存中
用 `hashlib` / `hmac` 模拟，用于复现和研究"启用 verity 后又发生
append/truncate，导致 Merkle 树与文件大小只更新了一部分"的不一致状态。

## 功能

- `fsverity_sim/merkle.py`：fs-verity 风格 Merkle 树构建（SHA-256，
  每块 `page_size` 字节、不足补零；页尾部分零填充到整页）。
- `fsverity_sim/state.py`：状态机与页校验器。
  - 事件：`enable`（文件长度 + 页摘要 + 签名）、`append`、
    `truncate`、`read`。
  - `append(..., update_tree=False)` 模拟部分更新：文件大小增长但
    Merkle 树/根未重算——旧树覆盖的页仍校验通过，新页被拒绝。
  - `truncate` 处理页尾部分：截断到页中间时尾页摘要必须随之更新，
    否则尾页失效。
  - 旧树根保存在 `root_history`；读方通过 `begin_read()` 票据检测
    并发更新（`STALE_ROOT`）；更新用锁串行化。
  - `report()` 输出错误页、失效摘要和恢复顺序
    （页 → 内部层 → 根 → 重新签名）。

## 运行测试

```
python -m unittest
```

代码兼容 Python 3.8.2（仅用标准库）。
