// Package onboarding mirrors the argument types of Rex's onboarding block
// methods.
package onboarding

// SetStepReq is set_step's arguments.
type SetStepReq struct {
	Step string `json:"step"`
}

// StateReq is state's arguments.
type StateReq struct{}
