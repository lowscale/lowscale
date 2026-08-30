// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build (linux || (darwin && !ios)) && !ts_omit_tap

package condregister

import _ "tailscale.com/feature/tap"
