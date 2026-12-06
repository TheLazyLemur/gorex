//go:build darwin || freebsd || linux || windows

package rex

import (
	"strings"
	"testing"
)

// idempotencyScenario repeats calls with an idempotency_key (story 93):
// from another connection and with other arguments, after a call that
// failed, in another session, and after what the first call made has
// gone, with an empty key and one too long.
var idempotencyScenario = scenario{"idempotency keys", []call{
	{actor, "session.create", `{"label":"keyed","idempotency_key":"k1"}`},
	{actor, "session.create", `{"label":"keyed","idempotency_key":"k1"}`},
	{stranger, "session.create", `{"label":"other","idempotency_key":"k1"}`},
	{actor, "session.create", `{"label":"unkeyed","idempotency_key":""}`},
	{actor, "session.create", `{"label":"unkeyed","idempotency_key":""}`},
	{actor, "session.create", `{"label":"long","idempotency_key":"` + strings.Repeat("x", 129) + `"}`},
	{actor, "session.create", `{"label":"longest","idempotency_key":"` + strings.Repeat("x", 128) + `"}`},
	{actor, "session.new_window", `{"session_id":"session#1","layout":` + noDir + `,"idempotency_key":"k1"}`},
	{actor, "session.new_window", `{"session_id":"session#1","layout":` + noDir + `,"idempotency_key":"k1"}`},
	{actor, "session.new_split", `{"session_id":"session#1","direction":"horizontal","side":"after","layout":` + noDir + `,"idempotency_key":"k2"}`},
	{actor, "session.new_split", `{"session_id":"session#1","direction":"vertical","side":"before","layout":` + noDir + `,"idempotency_key":"k2"}`},
	{actor, "session.new_block", `{"session_id":"session#1","flavor":"com.superlogical.terminal.shell","options":{"shell":"none","login":false,"command":["/bin/sh","-c","exec sleep 600"]},"idempotency_key":"k3"}`},
	{actor, "session.new_block", `{"session_id":"session#1","flavor":"com.superlogical.terminal.shell","options":{"shell":"none","login":false,"command":["/bin/sh","-c","exec sleep 600"]},"idempotency_key":"k3"}`},
	{actor, "session.new_window", `{"session_id":"session:01a2429c-0000-7000-8000-000000000000","layout":` + noDir + `,"idempotency_key":"k4"}`},
	{actor, "session.new_window", `{"session_id":"session#1","layout":` + noDir + `,"idempotency_key":"k4"}`},
	{actor, "session.attach", `{"session_id":"session#2"}`},
	{actor, "session.new_window", `{"session_id":"session#2","layout":` + noDir + `,"idempotency_key":"k1"}`},
	{actor, "session.close_window", `{"session_id":"session#1","window_id":"window#1"}`},
	{actor, "session.new_window", `{"session_id":"session#1","layout":` + noDir + `,"idempotency_key":"k1"}`},
	{actor, "session.view", `{"session_id":"session#1"}`},
}}

// TestDifferentialIdempotency runs the idempotency scenario against a
// throwaway Rex and a GoRex server.
func TestDifferentialIdempotency(t *testing.T) {
	// given
	// ... a throwaway Rex and a GoRex server
	// when
	// ... calls are repeated with idempotency keys
	// then
	// ... each answers as Rex does
	differ(t, idempotencyScenario)
}
