//go:build darwin || freebsd || linux || windows

package rex

import (
	"sync"
	"time"
)

// An onboarding block runs no program: it keeps the step of a walkthrough
// its clients draw, as Rex's com.superlogical.onboarding does, so that
// every client showing it agrees on the step, and the step outlives a
// client's reconnecting and the server's restart. Clients name the
// steps; an empty one is the first.

const (
	OnboardingCreator = "com.superlogical.onboarding"
	OnboardingFlavor  = OnboardingCreator + ".onboarding"
)

type onboardingOptions struct {
	Step string `json:"step,omitempty" jsonschema:"The step the walkthrough starts on; the first when left out."`
}

type onboardingState struct {
	Generation int    `json:"generation" jsonschema:"Goes up with each change of the state."`
	Step       string `json:"step,omitempty" jsonschema:"The step the walkthrough is on; empty for the first."`
}

type setStepIn struct {
	Step string `json:"step" jsonschema:"The step to go to; empty for the first."`
}

var onboarding = &blockCreator{
	name: OnboardingCreator, title: "Onboarding", description: "Keeps the step of a walkthrough that sets up the app, which its clients draw.",
	flavors: []flavor{{Name: "onboarding", Flavor: OnboardingFlavor, Title: "Onboarding",
		Description: "A walkthrough's step, which runs no program.", OptionsSchema: schemaOf[onboardingOptions]()}},
	methods: sync.OnceValue(func() map[string]*blockMethod {
		return map[string]*blockMethod{
			"state":    stateful(bdef("state", "Tell the step the walkthrough is on.", (*Server).onboardingStateOf)),
			"set_step": stateful(bdef("set_step", "Go to another step of the walkthrough, sending step_changed when it changes.", (*Server).onboardingSetStep)),
		}
	}),
	events: sync.OnceValue(func() map[string]any {
		s := schemaOf[onboardingState]()
		zero := 0.0
		s.Properties["generation"].Minimum = &zero
		s.Description = "Sent as the walkthrough goes to another step; one whose generation is no newer than the state a client holds is stale."
		return map[string]any{"step_changed": s}
	}),
}

// stateful gives a method's result Rex's bound on its generation.
func stateful(m *blockMethod) *blockMethod {
	zero := 0.0
	m.output.Properties["generation"].Minimum = &zero
	return m
}

// walkthrough is an onboarding block's state, under the block's lock.
type walkthrough struct {
	generation int
	step       string
}

// startOnboarding makes an onboarding block on step.
func (s *Server) startOnboarding(id, step string) *block {
	return &block{id: id, created: time.Now(), creator: onboarding, flavor: OnboardingFlavor, rules: &s.rules,
		walk: &walkthrough{step: step}, opts: BlockOptions{Step: step},
		streams: map[*stream]struct{}{}, done: make(chan struct{}), ended: make(chan struct{}), wake: make(chan struct{}, 1)}
}

func (s *Server) onboardingStateOf(_ *ctrl, b *block, _ struct{}) (onboardingState, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return onboardingState{Generation: b.walk.generation, Step: b.walk.step}, nil
}

func (s *Server) onboardingSetStep(_ *ctrl, b *block, in setStepIn) (onboardingState, error) {
	b.mu.Lock()
	w := b.walk
	changed := w.step != in.Step
	if changed {
		w.generation++
		w.step = in.Step
	}
	out := onboardingState{Generation: w.generation, Step: w.step}
	b.mu.Unlock()
	if changed {
		b.send("step_changed", out)
	}
	return out, nil
}
