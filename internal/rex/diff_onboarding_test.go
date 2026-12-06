//go:build darwin || freebsd || linux || windows

package rex

// onboard is a com.superlogical.onboarding call on block#n of session#1.
func onboard(method, block, args string) call {
	return call{actor, OnboardingCreator + "." + method, `{"session_id":"session#1","block_id":"` + block + `","args":` + args + `}`}
}

// onboardingScenario checks the onboarding block, which runs no program
// and keeps the step of a walkthrough its clients draw: made in a layout
// and on its own, its state, a step set, set again and left out, the
// step_changed events, and the session's blocks.
var onboardingScenario = scenario{"onboarding blocks", []call{
	{actor, "session.new_window", `{"session_id":"session#1","layout":{"block":{"flavor":"com.superlogical.onboarding.onboarding","options":{"step":"migrate"}}}}`},
	onboard("state", "block#1", `{}`),
	onboard("set_step", "block#1", `{"step":"styling"}`),
	onboard("set_step", "block#1", `{"step":"styling"}`),
	onboard("set_step", "block#1", `{}`),
	onboard("set_step", "block#1", `{"step":""}`),
	onboard("state", "block#1", `{"extra":1}`),
	{observer, "events.block", `{"names":["step_changed"]}`},
	{actor, "session.describe_block", `{"session_id":"session#1","block_id":"block#1"}`},
	{actor, "session.new_block", `{"session_id":"session#1","flavor":"com.superlogical.onboarding.onboarding","options":{"step":"keys"}}`},
	onboard("state", "block#2", `{}`),
	{actor, "session.new_block", `{"session_id":"session#1","flavor":"com.superlogical.onboarding.onboarding","options":{"bogus":1}}`},
	{actor, "session.new_block", `{"session_id":"session#1","flavor":"com.superlogical.onboarding.onboarding","options":{"step":3}}`},
	{actor, "session.list_blocks", `{"session_id":"session#1"}`},
}}

func init() { scenarios = append(scenarios, onboardingScenario) }
