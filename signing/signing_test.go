package signing

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// Test vector published by the Standard Webhooks specification.
const (
	vecSecret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
	vecID     = "msg_p5jXN8AQM9LWM0D4loKWxJek"
	vecTS     = 1614265330
	vecBody   = `{"test": 2432232314}`
	vecSig    = "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="
)

func TestSpecVector(t *testing.T) {
	key, err := ParseSecret(vecSecret)
	if err != nil {
		t.Fatal(err)
	}
	if got := Sign(key, vecID, time.Unix(vecTS, 0), []byte(vecBody)); got != vecSig {
		t.Fatalf("signature = %s, want %s", got, vecSig)
	}
	if !Matches(key, vecID, vecTS, []byte(vecBody), vecSig) {
		t.Fatal("spec signature did not verify")
	}
}

func TestMatchesRejectsTampering(t *testing.T) {
	key, _ := ParseSecret(vecSecret)
	body := []byte(vecBody)
	cases := map[string]func() bool{
		"body":      func() bool { return Matches(key, vecID, vecTS, []byte(`{"test": 2432232315}`), vecSig) },
		"id":        func() bool { return Matches(key, "msg_other", vecTS, body, vecSig) },
		"timestamp": func() bool { return Matches(key, vecID, vecTS+1, body, vecSig) },
		"version":   func() bool { return Matches(key, vecID, vecTS, body, "v2"+vecSig[2:]) },
		"garbage":   func() bool { return Matches(key, vecID, vecTS, body, "v1,!!! v1 nonsense") },
		"empty":     func() bool { return Matches(key, vecID, vecTS, body, "") },
	}
	for name, check := range cases {
		if check() {
			t.Errorf("%s: tampered message verified", name)
		}
	}
}

func TestRotationSendsBothSignatures(t *testing.T) {
	oldSecret, _ := GenerateSecret()
	newSecret, _ := GenerateSecret()
	oldKey, _ := ParseSecret(oldSecret)
	newKey, _ := ParseSecret(newSecret)
	h := http.Header{}
	ts := time.Unix(1700000000, 0)
	SetHeaders(h, [][]byte{newKey, oldKey}, "evt_1", ts, []byte(`{}`))
	if h.Get(HeaderID) != "evt_1" || h.Get(HeaderTimestamp) != "1700000000" {
		t.Fatalf("headers = %v", h)
	}
	sig := h.Get(HeaderSignature)
	if len(strings.Fields(sig)) != 2 {
		t.Fatalf("want two signatures, got %q", sig)
	}
	for _, key := range [][]byte{oldKey, newKey} {
		if !Matches(key, "evt_1", ts.Unix(), []byte(`{}`), sig) {
			t.Fatal("rotated key did not verify")
		}
	}
	unrelated, _ := GenerateSecret()
	unrelatedKey, _ := ParseSecret(unrelated)
	if Matches(unrelatedKey, "evt_1", ts.Unix(), []byte(`{}`), sig) {
		t.Fatal("unrelated key verified")
	}
}

func TestParseSecret(t *testing.T) {
	for _, bad := range []string{"", "MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw", "whsec_", "whsec_***", "whsec_c2hvcnQ="} {
		if _, err := ParseSecret(bad); err == nil {
			t.Errorf("ParseSecret(%q) accepted", bad)
		}
	}
	s, err := GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ParseSecret(s); err != nil {
		t.Fatalf("generated secret rejected: %v", err)
	}
}
