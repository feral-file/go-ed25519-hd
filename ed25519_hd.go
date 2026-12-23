package ed25519hd

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha512"
	"errors"
	"strconv"
	"strings"

	"github.com/tyler-smith/go-bip39"
)

const (
	HARDENED_OFFSET = 0x80000000
	MASTER_SECRET   = "ed25519 seed"
)

var (
	ErrWrongMnemonic   = errors.New("Wrong mnemonic format")
	ErrWrongSeedSize   = errors.New("Wrong seed size")
	ErrWrongDerivePath = errors.New("Wrong derive path format")
)

type PrivateKey struct {
	Key       []byte
	ChainCode []byte
}

// Get master key from BIP-39 mnemonic
func GetMasterKeyFromMnemonic(mm string) (*PrivateKey, error) {
	seed, err := bip39.NewSeedWithErrorChecking(mm, "")
	if err != nil {
		return nil, ErrWrongMnemonic
	}

	return GetMasterKeyFromSeed(seed)
}

// Get master key from seed, seed size should be in range 16 to 64
func GetMasterKeyFromSeed(seed []byte) (*PrivateKey, error) {
	if len(seed) > 64 || len(seed) < 16 {
		return nil, ErrWrongSeedSize
	}
	h := hmac.New(sha512.New, []byte(MASTER_SECRET))
	h.Write(seed)
	i := h.Sum(nil)
	// Cap Key at 32 bytes so appending to it cannot overwrite ChainCode,
	// which lives in the same backing array.
	return &PrivateKey{Key: i[:32:32], ChainCode: i[32:]}, nil
}

// Convert a derive path to calculate derive private key
// with ed25519 curve, derive path format should follow SLIP-10
func ConvertDerivePath(path string) ([]uint32, error) {
	sp := strings.Split(path, "/")
	if sp[0] != "m" {
		return nil, ErrWrongDerivePath
	}
	sp = sp[1:]
	var rs []uint32
	for _, p := range sp {
		tp := strings.TrimSuffix(p, "'")
		if tp == p {
			return nil, ErrWrongDerivePath
		}
		// Only the canonical decimal form is accepted: no sign, no leading zeros.
		if len(tp) > 1 && tp[0] == '0' {
			return nil, ErrWrongDerivePath
		}
		// Each extended key has 2^31 hardened child key
		i, err := strconv.ParseUint(tp, 10, 31)
		if err != nil {
			return nil, ErrWrongDerivePath
		}
		rs = append(rs, uint32(i)+HARDENED_OFFSET)
	}
	return rs, nil
}

// ckdPriv will derive private key to new child private key using provided index number
func ckdPriv(k PrivateKey, index uint32) PrivateKey {
	pad := make([]byte, 1)
	pad[0] = 0x00
	bi := [4]byte{
		byte(0xff & (index >> 24)),
		byte(0xff & (index >> 16)),
		byte(0xff & (index >> 8)),
		byte(0xff & index),
	}
	data := append(append(pad, k.Key...), bi[:]...)
	dh := hmac.New(sha512.New, k.ChainCode)
	dh.Write(data)
	di := dh.Sum(nil)
	return PrivateKey{Key: di[:32:32], ChainCode: di[32:]}
}

// Derive child private key from private key with specific derive path
func (pk PrivateKey) DeriveChildPrivateKey(path string) (*PrivateKey, error) {
	pl, err := ConvertDerivePath(path)
	if err != nil {
		return nil, err
	}
	var dk = pk
	for _, index := range pl {
		dk = ckdPriv(dk, index)
	}
	return &dk, nil
}

// Get public key from private key.
func (pk PrivateKey) GetPublicKey() []byte {
	// seed in crypto/ed25519 package means private key in RFC 8032,
	// that's why we use ed25519.NewKeyFromSeed to init from private key.
	// Check ed25519.NewKeyFromSeed() func comment for more detail
	return ed25519.NewKeyFromSeed(pk.Key).Public().(ed25519.PublicKey)
}

// Get public key from private key in SLIP-10 format
// According to SLIP-10, publickey with ed25519 should start with 0x0
func (pk PrivateKey) GetSLIP10PublicKey() []byte {
	return append([]byte{0x0}, pk.GetPublicKey()...)
}
