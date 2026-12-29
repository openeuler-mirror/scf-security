#!/usr/bin/env bash
# Copyright (c) Huawei Technologies Co., Ltd. 2024-2025. All rights reserved.
# Secure Communication Framework is licensed under Mulan PSL v2.
# You can use this software according to the terms and conditions of the Mulan
# PSL v2.
# You may obtain a copy of Mulan PSL v2 at:
#          http://license.coscl.org.cn/MulanPSL2
# THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY
# KIND, EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO
# NON-INFRINGEMENT, MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
# See the Mulan PSL v2 for more details.

set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
    echo "install_rpms.sh must run as root in a disposable test environment" >&2
    exit 1
fi

if [[ $# -eq 0 ]]; then
    echo "usage: $0 <runtime.rpm> [devel.rpm ...]" >&2
    exit 1
fi

for rpm_path in "$@"; do
    if [[ ! -f ${rpm_path} || ${rpm_path} != *.rpm ]]; then
        echo "invalid RPM path: ${rpm_path}" >&2
        exit 1
    fi
done

dnf install -y "$@"
