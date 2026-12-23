package activeledger

import (
	"strings"
	"testing"
	"time"
)

func expireBuilder(s *stubSigner) *Builder {
	return NewBuilder().Namespace("ns").Contract("c").
		Input(strings.Repeat("a", 64), s, NewObject().Set("x", 1))
}

func TestExpireIsWrittenLikeToISOStringAndSigned(t *testing.T) {
	s := newStub()
	when := time.Date(2027, 1, 2, 3, 4, 5, 678901000, time.FixedZone("x", 2*3600))
	tx, err := expireBuilder(s).Expire(when).Build()
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := tx.Body.Get("$expire"); got != "2027-01-02T01:04:05.678Z" {
		t.Errorf("$expire = %v", got)
	}
	signed, _ := tx.SignedBytes()
	if !strings.Contains(string(signed), `"$expire":"2027-01-02T01:04:05.678Z"`) {
		t.Errorf("$expire not in signed bytes: %s", signed)
	}
	if string(s.signed[0]) != string(signed) {
		t.Error("signer did not sign the body")
	}

	tx, _ = expireBuilder(newStub()).Expire(when).Expire(time.Time{}).Build()
	if _, ok := tx.Body.Get("$expire"); ok {
		t.Error("zero time did not clear $expire")
	}
}

func TestLeaderIsSignedAndAbsentUnlessSet(t *testing.T) {
	tx, _ := expireBuilder(newStub()).Build()
	if _, ok := tx.Body.Get("$leader"); ok {
		t.Error("$leader present without being set")
	}
	s := newStub()
	tx, _ = expireBuilder(s).Leader(true).Build()
	if got, _ := tx.Body.Get("$leader"); got != true {
		t.Errorf("$leader = %v", got)
	}
	if !strings.Contains(string(s.signed[0]), `"$leader":true`) {
		t.Error("$leader not signed")
	}
}

func TestTerritorialityIsOnTheEnvelopeAndNotSigned(t *testing.T) {
	s := newStub()
	tx, _ := expireBuilder(s).Territoriality("node-1").Build()
	env, _ := tx.JSON()
	if !strings.Contains(env, `"$territoriality":"node-1"`) {
		t.Errorf("envelope: %s", env)
	}
	if _, ok := tx.Body.Get("$territoriality"); ok || strings.Contains(string(s.signed[0]), "territoriality") {
		t.Error("$territoriality must not be in $tx")
	}
	tx, _ = expireBuilder(newStub()).Build()
	if env, _ := tx.JSON(); strings.Contains(env, "territoriality") {
		t.Error("$territoriality present without being set")
	}
}

func TestLeaderWithTerritorialityIsRefusedAtBuild(t *testing.T) {
	if _, err := expireBuilder(newStub()).Leader(true).Territoriality("node-1").Build(); err == nil ||
		!strings.Contains(err.Error(), "territoriality") {
		t.Errorf("want a territoriality error, got %v", err)
	}
	// The node tests truthiness, so an empty node id is not "set".
	if _, err := expireBuilder(newStub()).Leader(true).Territoriality("").Build(); err != nil {
		t.Errorf("empty territoriality: %v", err)
	}
	if _, err := expireBuilder(newStub()).Leader(false).Territoriality("node-1").Build(); err != nil {
		t.Errorf("territoriality alone: %v", err)
	}
}
