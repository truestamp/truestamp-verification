# syntax=docker/dockerfile:1
# Copyright (c) 2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

# The content of the agent-test mixin (agent-test.yaml): the hash-pinned requirements its
# install hook reads, and the variables that turn off Claude Code's updater, telemetry and
# error reports. An overlay, so it ships only what it adds, owned by root and outside /home.
FROM scratch
COPY requirements.txt /opt/truestamp-agent-test/requirements.txt
ENV DISABLE_AUTOUPDATER=1 \
    DISABLE_TELEMETRY=1 \
    DISABLE_ERROR_REPORTING=1 \
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1
