package pgwire

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestPBKDF2AndDecodeByteaAndTags(t *testing.T) {
	// RFC 7677 / standard PBKDF2-HMAC-SHA256 test vector:
	// password="password", salt="salt", iter=1, dkLen=32
	dk := pbkdf2HMACSHA256([]byte("password"), []byte("salt"), 1, 32)
	wantHex := "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
	if got := hex.EncodeToString(dk); got != wantHex {
		t.Fatalf("PBKDF2 mismatch:\n got: %s\nwant: %s", got, wantHex)
	}

	b, err := DecodeBytea([]byte(`\xdeadbeef`))
	if err != nil || !bytes.Equal(b, []byte{0xde, 0xad, 0xbe, 0xef}) {
		t.Fatalf("DecodeBytea failed: %x, %v", b, err)
	}

	if n := parseCommandTag("DELETE 4"); n != 4 {
		t.Fatalf("parseCommandTag(DELETE 4) = %d", n)
	}
	if n := parseCommandTag("INSERT 0 1"); n != 1 {
		t.Fatalf("parseCommandTag(INSERT 0 1) = %d", n)
	}
}
