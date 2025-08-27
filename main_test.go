package main

import (
	"github.com/stretchr/testify/assert"
	"os"
	"testing"
	"time"

	acmetest "github.com/cert-manager/cert-manager/test/acme"
)

var (
	zone = os.Getenv("TEST_ZONE_NAME")
)

func TestSolver_Initialize(t *testing.T) {
	solver := customDNSProviderSolver{}
	done := make(chan struct{})
	err := solver.Initialize(nil, done)
	assert.NoError(t, err, "Expected Initialize not to error")
	close(done)
}

func TestSolver_Name(t *testing.T) {
	solver := customDNSProviderSolver{}
	assert.Equal(t, "webnames", solver.Name())
}

func TestRunsSuite(t *testing.T) {
	// this is run via `make test`, that also sets other envs for kubebuilder
	if zone == "" {
		t.Skip("Not running actual zone tests - need TEST_ZONE_NAME")
		return
	}

	// The manifest path should contain a file named config.json that is a
	// snippet of valid configuration that should be included on the
	// ChallengeRequest passed as part of the test cases.
	//

	fixture := acmetest.NewFixture(&customDNSProviderSolver{},
		acmetest.SetResolvedZone(zone),
		acmetest.SetAllowAmbientCredentials(false),
		acmetest.SetManifestPath("testdata/my-custom-solver"),
		acmetest.SetDNSServer("87.242.73.100:53"), //ns1.nameself.com:53"),
		acmetest.SetUseAuthoritative(false),       // skip auth search - already using primary
		acmetest.SetPollInterval(5*time.Second),   // dns propagates slowly (~150s)
		acmetest.SetPropagationLimit(3*time.Minute),
		// acmetest.SetStrict(true), // test multiple txt records in RunConformance
	)

	// fixture.RunBasic(t)
	fixture.RunConformance(t)
}
