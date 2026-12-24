package testutil

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// PublishGateType is the type of PublishGateRule.
const PublishGateType = "test-publish-gate"

var registerPublishGate sync.Once

// PublishGateRule returns a rule of a test-only type, registered with the
// policy package on first use, that refuses at the publish stage every
// version whose package name contains "blocked", with a reason naming the
// artifact digest it was shown, and is not evaluated at any other stage.
// It stands in for the rule types that judge publishes (provenance,
// signature) in tests of the hosted publish paths.
func PublishGateRule() config.Rule {
	registerPublishGate.Do(func() {
		policy.RegisterRule(PublishGateType, policy.RuleType{
			New:            func(config.Rule, policy.RuleDeps) (policy.Rule, error) { return publishGate{}, nil },
			Stages:         []policy.Stage{policy.StagePublish},
			StageInvariant: true,
		})
	})
	return config.Rule{Name: "gate", Type: PublishGateType, OnError: config.FailClosed}
}

type publishGate struct{}

func (publishGate) Evaluate(ctx context.Context, in *policy.Input) (policy.Outcome, error) {
	info, err := in.VersionInfo(ctx)
	if err != nil {
		return policy.Outcome{}, err
	}
	if strings.Contains(in.Coordinates.Name, "blocked") {
		return policy.Outcome{Verdict: policy.Deny, Reason: fmt.Sprintf("test gate refuses %s (%s)", in.Coordinates.Name, info.ArtifactDigest)}, nil
	}
	return policy.Outcome{Verdict: policy.Allow, Reason: "test gate allows " + info.ArtifactDigest}, nil
}

func (publishGate) StateToken(context.Context, coord.Coordinates) (string, error) { return "", nil }
