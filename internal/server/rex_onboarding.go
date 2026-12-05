package server

import (
	"encoding/json"
	"strings"
	"sync"

	ronboarding "github.com/lockwo/openrex/internal/rextypes/onboarding"
)

// onboarding is the state of a client's setup walkthrough: the step it is
// on and a generation that counts its changes. The client shows the steps.
type onboarding struct {
	mu         sync.Mutex
	step       string
	generation int64
}

type onboardingState struct {
	Generation int64  `json:"generation"`
	Step       string `json:"step,omitempty"`
}

// onboardingOptions are the onboarding creator's options.
type onboardingOptions struct {
	Step string `json:"step"`
}

func newOnboarding(options json.RawMessage) (*onboarding, error) {
	var o onboardingOptions
	if len(options) > 0 && string(options) != "null" {
		if err := json.Unmarshal(options, &o); err != nil {
			return nil, &fault{400, "decoding flavor options: " + strings.ReplaceAll(err.Error(), "server.onboardingOptions", "onboarding.Options")}
		}
	}
	return &onboarding{step: o.Step}, nil
}

// call answers state and set_step. Rex ignores arguments they do not take.
func (o *onboarding) call(method string, args json.RawMessage, changed func(any)) (any, error) {
	if method == "state" {
		if err := rexBlockArgs(onboardingCreator, method, args, &ronboarding.StateReq{}); err != nil {
			return nil, err
		}
		o.mu.Lock()
		defer o.mu.Unlock()
		return onboardingState{o.generation, o.step}, nil
	}
	var p ronboarding.SetStepReq
	if err := rexBlockArgs(onboardingCreator, method, args, &p); err != nil {
		return nil, err
	}
	o.mu.Lock()
	moved := p.Step != o.step
	if moved {
		o.step = p.Step
		o.generation++
	}
	st := onboardingState{o.generation, o.step}
	o.mu.Unlock()
	if moved {
		changed(st)
	}
	return st, nil
}
