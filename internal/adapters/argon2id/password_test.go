package argon2id

import "testing"

func TestHashAndVerify(t *testing.T) {
	hash, err := Hash("Test123456!")
	if err != nil {
		t.Fatal(err)
	}

	verifier := Verifier{}
	if !verifier.Verify("Test123456!", hash) {
		t.Fatal("expected password to verify")
	}
	if verifier.Verify("wrong", hash) {
		t.Fatal("expected wrong password to fail")
	}
}

func TestVerifyRejectsMalformedHash(t *testing.T) {
	if (Verifier{}).Verify("password", "not-a-hash") {
		t.Fatal("expected malformed hash to fail")
	}
}
