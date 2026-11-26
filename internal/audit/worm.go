package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
)

type Entry struct {
	ID        int64
	TenantID  string
	ActorID   string
	Event     string
	TargetID  string
	CreatedAt string
}

type SealedEntry struct {
	Entry
	PrevHash string
	Hash     string
}

func SealChain(entries []Entry, genesisHash string) []SealedEntry {
	prev := genesisHash
	if prev == "" {
		prev = "GENESIS"
	}
	out := make([]SealedEntry, len(entries))
	for i, e := range entries {
		h := computeEntryHash(prev, e)
		out[i] = SealedEntry{Entry: e, PrevHash: prev, Hash: h}
		prev = h
	}
	return out
}

func VerifyChain(chain []SealedEntry, genesisHash string) error {
	expectedPrev := genesisHash
	if expectedPrev == "" {
		expectedPrev = "GENESIS"
	}
	var lastID int64
	for i, se := range chain {
		if i > 0 && se.ID <= lastID {
			return errors.New("audit sequence ID regression or deletion detected")
		}
		if se.PrevHash != expectedPrev {
			return fmt.Errorf("WORM chain broken at index %d (prev_hash mismatch)", i)
		}
		want := computeEntryHash(se.PrevHash, se.Entry)
		if se.Hash != want {
			return fmt.Errorf("WORM entry tampered at index %d", i)
		}
		expectedPrev = se.Hash
		lastID = se.ID
	}
	return nil
}

func computeEntryHash(prev string, e Entry) string {
	raw := fmt.Sprintf("%s|%d|%s|%s|%s|%s|%s", prev, e.ID, e.TenantID, e.ActorID, e.Event, e.TargetID, e.CreatedAt)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}
