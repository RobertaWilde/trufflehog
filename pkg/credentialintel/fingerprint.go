package credentialintel

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"sort"
)

func credentialSize(credential Credential) int {
	size := len(credential.Detector) + len(credential.Identifier) + len(credential.Secret)
	for key, value := range credential.Parts {
		size += len(key) + len(value)
	}
	return size
}

// credentialFingerprint returns a fixed-size, non-reversible cache key. Length
// prefixes prevent field boundaries from creating ambiguous canonical inputs.
func credentialFingerprint(credential Credential) string {
	hasher := sha256.New()
	writeField := func(name, value string) {
		var length [8]byte
		binary.BigEndian.PutUint64(length[:], uint64(len(name)))
		_, _ = hasher.Write(length[:])
		_, _ = hasher.Write([]byte(name))
		binary.BigEndian.PutUint64(length[:], uint64(len(value)))
		_, _ = hasher.Write(length[:])
		_, _ = hasher.Write([]byte(value))
	}

	writeField("detector", credential.Detector)
	writeField("identifier", credential.Identifier)
	writeField("secret", credential.Secret)

	keys := make([]string, 0, len(credential.Parts))
	for key := range credential.Parts {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		writeField("part:"+key, credential.Parts[key])
	}

	return hex.EncodeToString(hasher.Sum(nil))
}
