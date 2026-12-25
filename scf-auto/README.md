# scf-auto 自动化测试

本目录存放 scf-security 的自动化用例（gtest）及配套脚本，用于回归 SCF 提供的策略、RBAC、TLS 等能力。

## 目录结构

```text
scf-auto
├── CMakeLists.txt              # 独立构建入口
├── README.md                   # 本文档
├── scripts
│   ├── install_rpms.sh         # 安装编译/运行依赖
│   └── run_tests.sh            # 编译并执行用例
└── test_auto
    ├── CMakeLists.txt
    ├── test_cpp                # 用例实现（test_scf_api.cpp、test_scf_rbac.cpp 等）
    ├── test_include            # 用例头文件
    └── test_utils              # TCP/日志等测试辅助实现
```

## 环境依赖

- openEuler（建议 24.03 LTS 及以上），gcc/g++、cmake 3.20 及以上
- gtest-devel、openssl（用例通过 `openssl` 命令行动态签发证书）
- 已安装 scf-security 与 libboundscheck 的开发包（提供 `scf.h`、`libscf.so`、`libboundscheck.so`）

依赖安装可参考：

```shell
sudo bash scf-auto/scripts/install_rpms.sh
```

## 编译与运行

```shell
# 编译并执行全部用例
bash scf-auto/scripts/run_tests.sh

# 只执行指定用例
scf-auto/build/bin/scf_automation_tests --gtest_filter='TestScfRbac.TC_Restore_Factory_Setting_001'
```

构建参数可通过环境变量覆盖：

| 环境变量 | 说明 |
| --- | --- |
| `SCF_AUTOMATION_BUILD_DIR` | 构建目录，默认 `scf-auto/build` |
| `SCF_INCLUDE_DIR` | `scf.h` 所在目录 |
| `SCF_LIBRARY` | `libscf.so` 路径 |
| `SCF_GTEST_SOURCE_DIR` | 离线开发时指定 googletest 源码目录 |
| `SCF_AUTO_WORK_DIR` | 运行时生成证书的工作目录，默认由 CMake 注入为构建目录 |

## 测试数据与证书

用例使用的证书均在运行时动态生成，仓库内不再预置 pem 证书。

RBAC 用例通过 `openssl` 生成 CA、服务端证书与私钥，用于验证节点 ID、角色扩展、策略规则等能力。生成目录默认位于构建目录下（由 CMake 注入 `SCF_AUTO_WORK_DIR`），也可用同名环境变量指定；用例执行结束时会清理自身产生的临时目录。

## 用例执行说明

`scf-auto/scripts/run_tests.sh` 会编译并执行全部用例：

- RBAC 用例在运行时通过 `openssl` 命令行动态签发 CA、服务端证书与私钥，因此需要环境中已安装 `openssl`；
- 动态生成的证书写入构建目录（或环境变量 `SCF_AUTO_WORK_DIR`），用例结束时会清理自身产生的临时目录。

如需只执行单个用例，可参考上文的 `--gtest_filter` 用法。

## 许可证

Copyright (c) Huawei Technologies Co., Ltd. 2024-2025. All rights reserved.

本项目遵循 Mulan PSL v2 许可证协议，详情请见仓库根目录 [LICENSE](../LICENSE) 文件。