package activeledger_test

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strings"
	"testing"

	activeledger "github.com/activeledger/SDK-Golang/v2"
)

// Canonical number formatting, against the published vectors.
//
// What gets signed is JSON.stringify($tx) and the ledger verifies against a
// re-stringified $tx, so JavaScript's number formatting is the specification.
// A number written differently produces a signature the ledger rejects as
// 1220, with nothing in the message about numbers.
//
// These exist because the `float` case in pq-vectors.json - 1, 0.1, -2.5, 0 -
// sits entirely inside the range where every language already agrees.

type numberVector struct {
	Name     string  `json:"name"`
	Value    float64 `json:"value"`
	Expected string  `json:"expected"`
}

func loadNumberVectors(t *testing.T) []numberVector {
	t.Helper()

	raw, err := os.ReadFile("testdata/number-vectors.json")
	if err != nil {
		t.Fatalf("number-vectors.json: %v", err)
	}
	var doc struct {
		Vectors []numberVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("number-vectors.json: %v", err)
	}
	if len(doc.Vectors) == 0 {
		t.Fatal("no number vectors - the tests below would pass by not running")
	}
	return doc.Vectors
}

func TestJSNumberMatchesTheReference(t *testing.T) {
	for _, v := range loadNumberVectors(t) {
		if got := activeledger.JSNumber(v.Value); got != v.Expected {
			t.Errorf("%s: got %q, want %q", v.Name, got, v.Expected)
		}
	}
}

// The formatter being right is not enough if the encoder does not call it.
func TestCanonicalJSONUsesJSNumber(t *testing.T) {
	for _, v := range loadNumberVectors(t) {
		obj := activeledger.NewObject().Set("n", v.Value)
		b, err := activeledger.CanonicalJSON(obj)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		want := fmt.Sprintf(`{"n":%s}`, v.Expected)
		if string(b) != want {
			t.Errorf("%s: got %s, want %s", v.Name, b, want)
		}
	}
}

func TestNegativeZeroLosesItsSign(t *testing.T) {
	// Go's strconv prints "-0"; JavaScript prints "0".
	z := 0.0
	if got := activeledger.JSNumber(-z); got != "0" {
		t.Errorf("negative zero: got %q, want \"0\"", got)
	}
}

func TestExponentHasNoLeadingZeros(t *testing.T) {
	// strconv's 'g' gives 1e-07; JavaScript writes 1e-7.
	for _, c := range []struct {
		in   float64
		want string
	}{
		{1e-7, "1e-7"}, {1e21, "1e+21"}, {-1.5e-9, "-1.5e-9"},
	} {
		if got := activeledger.JSNumber(c.in); got != c.want {
			t.Errorf("%v: got %q, want %q", c.in, got, c.want)
		}
	}
}

// Both sides of both boundaries - where implementations part company.
func TestThePlainExponentBoundaries(t *testing.T) {
	for _, c := range []struct {
		in   float64
		want string
	}{
		{1e20, "100000000000000000000"}, {1e21, "1e+21"},
		{1e-6, "0.000001"}, {1e-7, "1e-7"},
	} {
		if got := activeledger.JSNumber(c.in); got != c.want {
			t.Errorf("%v: got %q, want %q", c.in, got, c.want)
		}
	}
}

// JavaScript has no integer type, so the ledger would store another value.
func TestIntegersJavaScriptWouldChangeAreRefused(t *testing.T) {
	for _, v := range []activeledger.Value{
		1<<53 + 1, -(1<<53 + 1), int64(1<<53 + 1), math.MaxInt64, int64(math.MaxInt64), int64(math.MinInt64 + 1),
	} {
		doc := activeledger.NewObject().Set("a", []activeledger.Value{activeledger.NewObject().Set("n", v)})
		_, err := activeledger.CanonicalJSON(doc)
		if err == nil || !strings.Contains(err.Error(), "cannot be represented exactly") {
			t.Errorf("%T %v: got error %v", v, v, err)
		}
	}
}

func TestIntegersJavaScriptKeepsAreAccepted(t *testing.T) {
	for _, c := range []struct {
		in   activeledger.Value
		want string
	}{
		{1<<53 - 1, "9007199254740991"}, {1 << 53, "9007199254740992"}, {-(1 << 53), "-9007199254740992"},
		{int64(1<<53 + 2), "9007199254740994"}, {1 << 60, "1152921504606847000"},
		{int64(math.MinInt64), "-9223372036854776000"},
		// Not exact as a double, but JavaScript prints the same digits.
		{1152921504606847000, "1152921504606847000"},
		{int64(1234567890123456800), "1234567890123456800"},
		{-1234567890123456800, "-1234567890123456800"},
	} {
		got, err := activeledger.CanonicalJSON(c.in)
		if err != nil || string(got) != c.want {
			t.Errorf("%v: got %q, %v, want %q", c.in, got, err, c.want)
		}
	}
}

// Expected text is JSON.stringify's, from node.
func TestPowersOfTwoAndTiesMatchJavaScript(t *testing.T) {
	for _, c := range []struct {
		in   float64
		want string
	}{
		{math.Ldexp(1, -24), "5.960464477539063e-8"},
		{math.Ldexp(1, -25), "2.9802322387695312e-8"},
		{math.Ldexp(1, -1017), "7.120236347223045e-307"},
		{math.Ldexp(1, -1007), "7.291122019556398e-304"},
		{math.Ldexp(1, -1074), "5e-324"},
		{math.Ldexp(1, -1022), "2.2250738585072014e-308"},
		{math.Ldexp(1, 1023), "8.98846567431158e+307"},
		{math.Ldexp(1, -44), "5.684341886080802e-14"},
		{562949953421312.25, "562949953421312.2"},
		{1125899906842624.25, "1125899906842624.2"},
	} {
		if got := activeledger.JSNumber(c.in); got != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}
}
