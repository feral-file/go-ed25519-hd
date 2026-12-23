package ed25519hd

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
)

type vector struct {
	seed       string
	derivePath string
	private    string
	public     string
	chainCode  string
}

type mnemonic struct {
	mn   string
	seed string
}

func TestGetMasterKeyFromMnemonic(t *testing.T) {
	for _, mm := range testMnemonics() {
		mk, err := GetMasterKeyFromMnemonic(mm.mn)
		assert.Nil(t, err)
		assert.EqualValues(t, mm.seed, hex.EncodeToString(mk.Key)+hex.EncodeToString(mk.ChainCode))
	}

	for _, wmm := range testWrongMnemonics() {
		_, err := GetMasterKeyFromMnemonic(wmm.mn)
		assert.EqualError(t, err, ErrWrongMnemonic.Error())
	}
}

func TestGetMasterKeyFromSeed(t *testing.T) {
	for _, v := range testVectors() {
		if v.derivePath == "m" {
			aa, _ := hex.DecodeString(v.seed)
			mk, err := GetMasterKeyFromSeed(aa)
			assert.Nil(t, err)
			assert.EqualValues(t, v.private, hex.EncodeToString(mk.Key))
			assert.EqualValues(t, v.chainCode, hex.EncodeToString(mk.ChainCode))
			break
		}
	}

	for _, wv := range testWrongSeedSizeVectors() {
		sd, _ := hex.DecodeString(wv.seed)
		_, err := GetMasterKeyFromSeed(sd)
		assert.EqualError(t, err, ErrWrongSeedSize.Error())
	}
}

func TestDeriveChildPrivateKey(t *testing.T) {
	for _, v := range testVectors() {
		sd, _ := hex.DecodeString(v.seed)
		mk, err := GetMasterKeyFromSeed(sd)
		assert.Nil(t, err)
		dk, err := mk.DeriveChildPrivateKey(v.derivePath)
		assert.Nil(t, err)
		assert.EqualValues(t, v.private, hex.EncodeToString(dk.Key))
		assert.EqualValues(t, v.chainCode, hex.EncodeToString(dk.ChainCode))
	}

	for _, wv := range testWrongDerivePathVectors() {
		sd, _ := hex.DecodeString(wv.seed)
		mk, err := GetMasterKeyFromSeed(sd)
		assert.Nil(t, err)
		_, err = mk.DeriveChildPrivateKey(wv.derivePath)
		assert.EqualError(t, err, ErrWrongDerivePath.Error())
	}
}

func TestGetSLIP10PublicKey(t *testing.T) {
	for _, v := range testVectors() {
		sd, _ := hex.DecodeString(v.seed)
		mk, err := GetMasterKeyFromSeed(sd)
		assert.Nil(t, err)
		dk, err := mk.DeriveChildPrivateKey(v.derivePath)
		assert.Nil(t, err)
		assert.EqualValues(t, v.public, hex.EncodeToString(dk.GetSLIP10PublicKey()))
	}
}

// Appending to Key (e.g. to build the 64-byte seed||public ed25519 key)
// must not overwrite ChainCode.
func TestAppendToKeyKeepsChainCode(t *testing.T) {
	sd, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	mk, err := GetMasterKeyFromSeed(sd)
	assert.Nil(t, err)
	dk, err := mk.DeriveChildPrivateKey("m/0'")
	assert.Nil(t, err)

	for _, k := range []*PrivateKey{mk, dk} {
		cc := hex.EncodeToString(k.ChainCode)
		_ = append(k.Key, k.GetPublicKey()...)
		assert.EqualValues(t, cc, hex.EncodeToString(k.ChainCode))
	}
}

func testVectors() []vector {
	return []vector{
		{
			seed:       "000102030405060708090a0b0c0d0e0f",
			derivePath: "m",
			private:    "2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7",
			public:     "00a4b2856bfec510abab89753fac1ac0e1112364e7d250545963f135f2a33188ed",
			chainCode:  "90046a93de5380a72b5e45010748567d5ea02bbf6522f979e05c0d8d8ca9fffb",
		},
		{
			seed:       "000102030405060708090a0b0c0d0e0f",
			derivePath: "m/0'",
			private:    "68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3",
			public:     "008c8a13df77a28f3445213a0f432fde644acaa215fc72dcdf300d5efaa85d350c",
			chainCode:  "8b59aa11380b624e81507a27fedda59fea6d0b779a778918a2fd3590e16e9c69",
		},
		{
			seed:       "000102030405060708090a0b0c0d0e0f",
			derivePath: "m/0'/1'",
			private:    "b1d0bad404bf35da785a64ca1ac54b2617211d2777696fbffaf208f746ae84f2",
			public:     "001932a5270f335bed617d5b935c80aedb1a35bd9fc1e31acafd5372c30f5c1187",
			chainCode:  "a320425f77d1b5c2505a6b1b27382b37368ee640e3557c315416801243552f14",
		},
		{
			seed:       "000102030405060708090a0b0c0d0e0f",
			derivePath: "m/0'/1'/2'",
			private:    "92a5b23c0b8a99e37d07df3fb9966917f5d06e02ddbd909c7e184371463e9fc9",
			public:     "00ae98736566d30ed0e9d2f4486a64bc95740d89c7db33f52121f8ea8f76ff0fc1",
			chainCode:  "2e69929e00b5ab250f49c3fb1c12f252de4fed2c1db88387094a0f8c4c9ccd6c",
		},
		{
			seed:       "000102030405060708090a0b0c0d0e0f",
			derivePath: "m/0'/1'/2'/2'",
			private:    "30d1dc7e5fc04c31219ab25a27ae00b50f6fd66622f6e9c913253d6511d1e662",
			public:     "008abae2d66361c879b900d204ad2cc4984fa2aa344dd7ddc46007329ac76c429c",
			chainCode:  "8f6d87f93d750e0efccda017d662a1b31a266e4a6f5993b15f5c1f07f74dd5cc",
		},
		{
			seed:       "000102030405060708090a0b0c0d0e0f",
			derivePath: "m/0'/1'/2'/2'/1000000000'",
			private:    "8f94d394a8e8fd6b1bc2f3f49f5c47e385281d5c17e65324b0f62483e37e8793",
			public:     "003c24da049451555d51a7014a37337aa4e12d41e485abccfa46b47dfb2af54b7a",
			chainCode:  "68789923a0cac2cd5a29172a475fe9e0fb14cd6adb5ad98a3fa70333e7afa230",
		},
		{
			seed:       "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
			derivePath: "m",
			private:    "171cb88b1b3c1db25add599712e36245d75bc65a1a5c9e18d76f9f2b1eab4012",
			public:     "008fe9693f8fa62a4305a140b9764c5ee01e455963744fe18204b4fb948249308a",
			chainCode:  "ef70a74db9c3a5af931b5fe73ed8e1a53464133654fd55e7a66f8570b8e33c3b",
		},
		{
			seed:       "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
			derivePath: "m/0'",
			private:    "1559eb2bbec5790b0c65d8693e4d0875b1747f4970ae8b650486ed7470845635",
			public:     "0086fab68dcb57aa196c77c5f264f215a112c22a912c10d123b0d03c3c28ef1037",
			chainCode:  "0b78a3226f915c082bf118f83618a618ab6dec793752624cbeb622acb562862d",
		},
		{
			seed:       "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
			derivePath: "m/0'/2147483647'",
			private:    "ea4f5bfe8694d8bb74b7b59404632fd5968b774ed545e810de9c32a4fb4192f4",
			public:     "005ba3b9ac6e90e83effcd25ac4e58a1365a9e35a3d3ae5eb07b9e4d90bcf7506d",
			chainCode:  "138f0b2551bcafeca6ff2aa88ba8ed0ed8de070841f0c4ef0165df8181eaad7f",
		},
		{
			seed:       "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
			derivePath: "m/0'/2147483647'/1'",
			private:    "3757c7577170179c7868353ada796c839135b3d30554bbb74a4b1e4a5a58505c",
			public:     "002e66aa57069c86cc18249aecf5cb5a9cebbfd6fadeab056254763874a9352b45",
			chainCode:  "73bd9fff1cfbde33a1b846c27085f711c0fe2d66fd32e139d3ebc28e5a4a6b90",
		},
		{
			seed:       "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
			derivePath: "m/0'/2147483647'/1'/2147483646'",
			private:    "5837736c89570de861ebc173b1086da4f505d4adb387c6a1b1342d5e4ac9ec72",
			public:     "00e33c0f7d81d843c572275f287498e8d408654fdf0d1e065b84e2e6f157aab09b",
			chainCode:  "0902fe8a29f9140480a00ef244bd183e8a13288e4412d8389d140aac1794825a",
		},
		{
			seed:       "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
			derivePath: "m/0'/2147483647'/1'/2147483646'/2'",
			private:    "551d333177df541ad876a60ea71f00447931c0a9da16f227c11ea080d7391b8d",
			public:     "0047150c75db263559a70d5778bf36abbab30fb061ad69f69ece61a72b0cfa4fc0",
			chainCode:  "5d70af781f3a37b829f0d060924d5e960bdc02e85423494afc0b1a41bbe196d4",
		},
	}
}

func testWrongDerivePathVectors() []vector {
	return []vector{
		{
			seed:       "000102030405060708090a0b0c0d0e0f",
			derivePath: "s",
		},
		{
			seed:       "000102030405060708090a0b0c0d0e0f",
			derivePath: "m'",
		},
		{
			seed:       "000102030405060708090a0b0c0d0e0f",
			derivePath: "m/0",
		},
		{
			seed:       "000102030405060708090a0b0c0d0e0f",
			derivePath: "m/0'/'0'",
		},
		{
			seed:       "000102030405060708090a0b0c0d0e0f",
			derivePath: "m/0'/0''",
		},
		{
			seed:       "000102030405060708090a0b0c0d0e0f",
			derivePath: "m/0'/''0",
		},
		{
			seed:       "000102030405060708090a0b0c0d0e0f",
			derivePath: "m/0'/0'/2147483648'/0'",
		},
		{
			seed:       "000102030405060708090a0b0c0d0e0f",
			derivePath: "m/-1'",
		},
		{
			seed:       "000102030405060708090a0b0c0d0e0f",
			derivePath: "m/-2147483648'",
		},
		{
			seed:       "000102030405060708090a0b0c0d0e0f",
			derivePath: "m/+0'",
		},
		{
			seed:       "000102030405060708090a0b0c0d0e0f",
			derivePath: "m/-0'",
		},
		{
			seed:       "000102030405060708090a0b0c0d0e0f",
			derivePath: "m/00'",
		},
		{
			seed:       "000102030405060708090a0b0c0d0e0f",
			derivePath: "m/01'",
		},
		{
			seed:       "000102030405060708090a0b0c0d0e0f",
			derivePath: "m/",
		},
		{
			seed:       "000102030405060708090a0b0c0d0e0f",
			derivePath: "m/4294967296'",
		},
	}
}

func testWrongSeedSizeVectors() []vector {
	return []vector{
		{
			seed: "000102030405060708090a0b0c0d0e0",
		},
		{
			seed: "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b48454233",
		},
	}
}

func testMnemonics() []mnemonic {
	return []mnemonic{
		{
			// length 12
			mn:   "chef caution script box buyer trigger foam fatigue feel cash grit response",
			seed: "033f64f327ba5f4d8bc3c9bbcf13b37cfe71ad4fe6069327566fe363452864e83ffff41956c9713a3178ab25bd1e2c84a471ceef59dd9fc9bd36d3f88e9b98da",
		},
		{
			// length 15
			mn:   "retreat coin stairs tennis pudding antique aunt tourist tail bike genuine royal quantum relief okay",
			seed: "2d2cf4861664f9ea3894427259a1dcc6f2d92b2d0d9819502162e02354ac2c7a317ce3fbcaff104494db4a2e214d1418600ca7a3987f371ba7fb2369d4288375",
		},
		{
			// length 24
			mn:   "again arrow scale female private multiply calm sign income junk option slice system discover disorder brain regular outdoor upset cream sword hire merry strategy",
			seed: "50e1d8ea02dc69220fc1663e040f29f7578fcf915e393beff7626ed5b9ad1618e43969baef47225232f230eda410f1091c7f934ab4c3f62fed865ce775646b51",
		},
	}
}

func testWrongMnemonics() []mnemonic {
	return []mnemonic{
		{
			// wrong words
			mn: "testte testte testte testte testte testte testte testte testte testte testte testte",
		},
		{
			// wrong length 11
			mn: "chef caution script box buyer trigger foam fatigue feel cash grit",
		},
		{
			// wrong length 25
			mn: "again arrow scale female private multiply calm sign income junk option slice system discover disorder brain regular outdoor upset cream sword hire merry strategy hire",
		},
		{
			// wrong length 13
			mn: "chef caution script box buyer trigger foam fatigue feel cash grit response grit",
		},
	}
}
