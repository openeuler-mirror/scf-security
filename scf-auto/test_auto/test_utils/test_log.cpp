/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2024-2025. All rights reserved.
 * Secure Communication Framework is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan
 * PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY
 * KIND, EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO
 * NON-INFRINGEMENT, MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

#include "test_log.h"

namespace test::fw {
namespace {

int g_logLevel = -1;
std::string g_logMessage;

} // namespace

void ResetLog()
{
    g_logLevel = -1;
    g_logMessage.clear();
}

void TestLogCallback(int level, const char *message)
{
    g_logLevel = level;
    g_logMessage = message == nullptr ? "" : message;
}

int GetLogLevel()
{
    return g_logLevel;
}

const std::string &GetLogMessage()
{
    return g_logMessage;
}

} // namespace test::fw
