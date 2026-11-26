package service

import "crypto/subtle"

const bcryptMinCost = 12

func constantTimeEqualDigest(a, b string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
