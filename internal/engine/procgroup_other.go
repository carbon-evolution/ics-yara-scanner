// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

//go:build !unix

package engine

import "os/exec"

// killGroup is a no-op where process groups are unavailable; cancellation
// then kills binwalk itself only.
func killGroup(cmd *exec.Cmd) {}
