# 签名回归数据

`hash-signatures.json` 通过 `_internal` 检查 SLH-DSA、SPHINCS-A 的 SM3 / robust 变体的核心运算是否仍产生相同的密钥和签名。共 32 个参数集，每套包含空消息和非空消息两条。公开接口现已自动加入 context 前缀，其行为另外由 context 测试验证。

数据来自提交 `42f5b6e6fe7e4951ffc9437ecd77c9a5af93ff08` 的独立构建，保存固定输入及预期密钥、签名的 SHA-256。这些变体尚未找到原始 KAT，所以单独保存在这里，不计入 KAT 通过数；已有原始 KAT 见 [test_vectors/](../../test_vectors/README.md)。

配置时校验本目录的 `SHA256SUMS` 并将数据编入 `pqmagic_test`。运行时无需读取此目录，也不会重新生成预期值。

```sh
./build-cli/pqmagic_test --kind compatibility
```

测试结果显示在 `COMPAT` 列。
