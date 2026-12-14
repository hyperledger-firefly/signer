// Copyright © 2026 Kaleido, Inc.
//
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ethsigner

import (
	"context"
	"encoding/json"
	"math/big"
	"testing"

	"github.com/hyperledger-firefly/signer/pkg/ethtypes"
	"github.com/hyperledger-firefly/signer/pkg/rlp"
	"github.com/hyperledger-firefly/signer/pkg/secp256k1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Vectors generated with go-ethereum v1.17.6 (types.SignSetCode)
const (
	testAuthAuthorityKey  = "0x8f2a55949038a9610f50fb23b5883af3b4ecb3c3bb792cbcefbd1542c692be63"
	testAuthAuthorityAddr = "0xfe3b557e8fb62b89f4916b721be55ceb828dbd73"
	testAuthDelegate      = "0x63c0c19a282a1b52b07dd5a65b58948a07dae32b"
	testAuthHash          = "0x94914301daa9a2305621cfd73d3f7e11f95345bd2e89158c968fb2ec614e579e"
	testAuthHashChainZero = "0x68963f8090ab14602fbde2d3c1403cb9dbeea6c048360899f4c65f451cc9a62e"
	testAuthHashRevoke    = "0x5b1fa943bd84fa2980d1b4da19fd1497fc436ed855003ee5ba766351e8a333c7"
	testAuthR             = "0xcc3b0d711c60db28bf5cb6b6d3e9835bbaf678222f1bdddf7e3b137f746186c6"
	testAuthS             = "0x6963e084f1d7a3e02ee153a65718e10d204a45bd7583be3f837f02f26e50d0ac"
	// The signed tuple as it appears inside the type-4 transaction vector
	testAuthSignedRLP = "0xf85c8205399463c0c19a282a1b52b07dd5a65b58948a07dae32b0501a0cc3b0d711c60db28bf5cb6b6d3e9835bbaf678222f1bdddf7e3b137f746186c6a06963e084f1d7a3e02ee153a65718e10d204a45bd7583be3f837f02f26e50d0ac"
)

func newTestUnsignedAuthorization() *Authorization {
	return &Authorization{
		ChainID: ethtypes.NewHexInteger64(1337),
		Address: ethtypes.MustNewAddress(testAuthDelegate),
		Nonce:   ethtypes.NewHexInteger64(5),
	}
}

func newTestSignedAuthorization() *Authorization {
	a := newTestUnsignedAuthorization()
	a.YParity = ethtypes.NewHexInteger64(1)
	a.R = newTestHexInteger(testAuthR)
	a.S = newTestHexInteger(testAuthS)
	return a
}

func newTestHexInteger(hex string) *ethtypes.HexInteger {
	i, ok := new(big.Int).SetString(hex, 0)
	if !ok {
		panic("bad hex integer " + hex)
	}
	return ethtypes.NewHexInteger(i)
}

func TestAuthorizationSignaturePayloadVector(t *testing.T) {
	hash, err := newTestUnsignedAuthorization().SignaturePayload(context.Background())
	require.NoError(t, err)
	assert.Equal(t, testAuthHash, hash.String())
}

func TestAuthorizationSignaturePayloadChainZero(t *testing.T) {
	a := newTestUnsignedAuthorization()
	a.ChainID = ethtypes.NewHexInteger64(0)
	hash, err := a.SignaturePayload(context.Background())
	require.NoError(t, err)
	assert.Equal(t, testAuthHashChainZero, hash.String())
}

func TestAuthorizationSignaturePayloadRevoke(t *testing.T) {
	a := &Authorization{
		ChainID: ethtypes.NewHexInteger64(1337),
		Address: ethtypes.MustNewAddress("0x0000000000000000000000000000000000000000"),
		Nonce:   ethtypes.NewHexInteger64(6),
	}
	hash, err := a.SignaturePayload(context.Background())
	require.NoError(t, err)
	assert.Equal(t, testAuthHashRevoke, hash.String())
}

func TestAuthorizationSignaturePayloadIgnoresSignature(t *testing.T) {
	hash, err := newTestSignedAuthorization().SignaturePayload(context.Background())
	require.NoError(t, err)
	assert.Equal(t, testAuthHash, hash.String())
}

func TestAuthorizationRecover(t *testing.T) {
	ctx := context.Background()
	a := newTestSignedAuthorization()
	addr, err := a.Recover(ctx)
	require.NoError(t, err)
	assert.Equal(t, testAuthAuthorityAddr, addr.String())

	// Signing the payload with the authority key gives the vector signature
	keypair, err := secp256k1.NewSecp256k1KeyPair(ethtypes.MustNewHexBytes0xPrefix(testAuthAuthorityKey))
	require.NoError(t, err)
	hash, err := a.SignaturePayload(ctx)
	require.NoError(t, err)
	sig, err := keypair.SignDirect(hash)
	require.NoError(t, err)
	assert.Equal(t, int64(28), sig.V.Int64())
	assert.Equal(t, testAuthR, ethtypes.HexBytes0xPrefix(sig.R.Bytes()).String())
	assert.Equal(t, testAuthS, ethtypes.HexBytes0xPrefix(sig.S.Bytes()).String())
}

func TestAuthorizationRecoverYParity0And1(t *testing.T) {
	ctx := context.Background()

	a1 := newTestSignedAuthorization()
	addr1, err := a1.Recover(ctx)
	require.NoError(t, err)
	assert.Equal(t, testAuthAuthorityAddr, addr1.String())

	// The other parity recovers a different address
	a0 := newTestSignedAuthorization()
	a0.YParity = ethtypes.NewHexInteger64(0)
	addr0, err := a0.Recover(ctx)
	require.NoError(t, err)
	assert.NotEqual(t, addr1.String(), addr0.String())
}

func TestAuthorizationYParity27And28Rejected(t *testing.T) {
	ctx := context.Background()

	// 27 and 28 are legacy V values (digest:rs+27 in a key manager), not a yParity
	for _, yParity := range []int64{27, 28} {
		a := newTestSignedAuthorization()
		a.YParity = ethtypes.NewHexInteger64(yParity)
		_, err := a.Recover(ctx)
		assert.Regexp(t, "FF22095.*expected 0 or 1", err)
		_, err = a.buildRLP(ctx, true)
		assert.Regexp(t, "FF22095", err)
	}
}

func TestAuthorizationBuildRLPVector(t *testing.T) {
	ctx := context.Background()

	rlpList, err := newTestSignedAuthorization().buildRLP(ctx, true)
	require.NoError(t, err)
	assert.Equal(t, testAuthSignedRLP, ethtypes.HexBytes0xPrefix(rlpList.Encode()).String())

	// yParity 0 is written as given, the empty RLP integer
	a0 := newTestSignedAuthorization()
	a0.YParity = ethtypes.NewHexInteger64(0)
	rlpList, err = a0.buildRLP(ctx, true)
	require.NoError(t, err)
	require.Len(t, rlpList, 6)
	assert.Equal(t, rlp.Data{}, rlpList[3])

	rlpList, err = newTestSignedAuthorization().buildRLP(ctx, false)
	require.NoError(t, err)
	assert.Len(t, rlpList, 3)
}

func TestAuthorizationBuildRLPTrimsLeadingZeros(t *testing.T) {
	a := newTestSignedAuthorization()
	a.R = newTestHexInteger("0x0000000000000000000000000000000000000000000000000000000000001234")
	a.S = newTestHexInteger("0x00ff")
	rlpList, err := a.buildRLP(context.Background(), true)
	require.NoError(t, err)
	assert.Equal(t, rlp.Data{0x12, 0x34}, rlpList[4])
	assert.Equal(t, rlp.Data{0xff}, rlpList[5])
}

func TestAuthorizationInvalidYParity(t *testing.T) {
	ctx := context.Background()
	a := newTestSignedAuthorization()
	a.YParity = ethtypes.NewHexInteger64(2)
	_, err := a.Recover(ctx)
	assert.Regexp(t, "FF22095", err)
	_, err = a.buildRLP(ctx, true)
	assert.Regexp(t, "FF22095", err)

	// Does not fit in an int64, so must not be truncated to a valid value
	a.YParity = ethtypes.NewHexInteger(new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 64), big.NewInt(1)))
	_, err = a.Recover(ctx)
	assert.Regexp(t, "FF22095", err)

	a.YParity = ethtypes.NewHexInteger64(-1)
	_, err = a.Recover(ctx)
	assert.Regexp(t, "FF22095", err)
}

func TestAuthorizationMissingFields(t *testing.T) {
	ctx := context.Background()

	for name, mutate := range map[string]func(a *Authorization){
		"chainId": func(a *Authorization) { a.ChainID = nil },
		"address": func(a *Authorization) { a.Address = nil },
		"nonce":   func(a *Authorization) { a.Nonce = nil },
	} {
		t.Run(name, func(t *testing.T) {
			a := newTestSignedAuthorization()
			mutate(a)
			_, err := a.SignaturePayload(ctx)
			assert.Regexp(t, "FF22094.*"+name, err)
			_, err = a.Recover(ctx)
			assert.Regexp(t, "FF22094.*"+name, err)
			_, err = a.buildRLP(ctx, false)
			assert.Regexp(t, "FF22094.*"+name, err)
			_, err = a.buildRLP(ctx, true)
			assert.Regexp(t, "FF22094.*"+name, err)
		})
	}

	for name, mutate := range map[string]func(a *Authorization){
		"yParity": func(a *Authorization) { a.YParity = nil },
		"r":       func(a *Authorization) { a.R = nil },
		"s":       func(a *Authorization) { a.S = nil },
	} {
		t.Run(name, func(t *testing.T) {
			a := newTestSignedAuthorization()
			mutate(a)
			// The signature is not part of the payload
			_, err := a.SignaturePayload(ctx)
			assert.NoError(t, err)
			_, err = a.Recover(ctx)
			assert.Regexp(t, "FF22094.*"+name, err)
			_, err = a.buildRLP(ctx, true)
			assert.Regexp(t, "FF22094.*"+name, err)
		})
	}

	var nilAuth *Authorization
	_, err := nilAuth.SignaturePayload(ctx)
	assert.Regexp(t, "FF22094", err)
	_, err = nilAuth.Recover(ctx)
	assert.Regexp(t, "FF22094", err)
}

func TestAuthorizationInvalidRS(t *testing.T) {
	ctx := context.Background()

	// All zeros is the same as missing
	a := newTestSignedAuthorization()
	a.R = ethtypes.NewHexInteger64(0)
	_, err := a.Recover(ctx)
	assert.Regexp(t, "FF22094.*r", err)

	// More than 32 significant bytes
	a = newTestSignedAuthorization()
	a.R = ethtypes.NewHexInteger(new(big.Int).Lsh(big.NewInt(1), 256))
	_, err = a.Recover(ctx)
	assert.Regexp(t, "FF22094.*r", err)

	a = newTestSignedAuthorization()
	a.S = ethtypes.NewHexInteger(new(big.Int).Lsh(big.NewInt(1), 256))
	_, err = a.Recover(ctx)
	assert.Regexp(t, "FF22094.*s", err)

	a = newTestSignedAuthorization()
	a.S = ethtypes.NewHexInteger64(0)
	_, err = a.Recover(ctx)
	assert.Regexp(t, "FF22094.*s", err)

	// Negative values
	a = newTestSignedAuthorization()
	a.R = ethtypes.NewHexInteger64(-1)
	_, err = a.Recover(ctx)
	assert.Regexp(t, "FF22094.*r", err)

	a = newTestSignedAuthorization()
	a.S = ethtypes.NewHexInteger64(-1)
	_, err = a.Recover(ctx)
	assert.Regexp(t, "FF22094.*s", err)

	// A value that is not a valid signature fails in the recover itself
	a = newTestSignedAuthorization()
	a.R = newTestHexInteger("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
	_, err = a.Recover(ctx)
	assert.Error(t, err)
}

func TestAuthorizationNonceTooLarge(t *testing.T) {
	ctx := context.Background()
	a := newTestUnsignedAuthorization()
	a.Nonce = ethtypes.NewHexInteger(new(big.Int).Lsh(big.NewInt(1), 64))
	_, err := a.SignaturePayload(ctx)
	assert.Regexp(t, "FF22094.*nonce", err)

	// The largest uint64 is fine
	a.Nonce = ethtypes.NewHexIntegerU64(^uint64(0))
	_, err = a.SignaturePayload(ctx)
	assert.NoError(t, err)
}

func TestAuthorizationNegativeValues(t *testing.T) {
	ctx := context.Background()
	a := newTestUnsignedAuthorization()
	a.Nonce = ethtypes.NewHexInteger64(-1)
	_, err := a.SignaturePayload(ctx)
	assert.Regexp(t, "FF22094.*nonce", err)

	a = newTestUnsignedAuthorization()
	a.ChainID = ethtypes.NewHexInteger64(-1)
	_, err = a.SignaturePayload(ctx)
	assert.Regexp(t, "FF22094.*chainId", err)

	// chainId is a uint256
	a.ChainID = ethtypes.NewHexInteger(new(big.Int).Lsh(big.NewInt(1), 256))
	_, err = a.SignaturePayload(ctx)
	assert.Regexp(t, "FF22094.*chainId", err)
}

func TestAuthorizationJSONRoundTrip(t *testing.T) {
	a := newTestSignedAuthorization()
	b, err := json.Marshal(a)
	require.NoError(t, err)
	assert.JSONEq(t, `{
		"chainId": "0x539",
		"address": "`+testAuthDelegate+`",
		"nonce": "0x5",
		"yParity": "0x1",
		"r": "`+testAuthR+`",
		"s": "`+testAuthS+`"
	}`, string(b))

	var a2 Authorization
	err = json.Unmarshal(b, &a2)
	require.NoError(t, err)
	assert.Equal(t, a, &a2)
	addr, err := a2.Recover(context.Background())
	require.NoError(t, err)
	assert.Equal(t, testAuthAuthorityAddr, addr.String())

	// The signature fields are left out before signing
	b, err = json.Marshal(newTestUnsignedAuthorization())
	require.NoError(t, err)
	assert.JSONEq(t, `{
		"chainId": "0x539",
		"address": "`+testAuthDelegate+`",
		"nonce": "0x5"
	}`, string(b))
}

func TestAuthorizationJSONQuantityRS(t *testing.T) {
	// r has a leading zero nibble. go-ethereum rejects a padded quantity like "0x0a..."
	a := newTestSignedAuthorization()
	a.R = newTestHexInteger("0x0a3b0d711c60db28bf5cb6b6d3e9835bbaf678222f1bdddf7e3b137f746186c6")
	b, err := json.Marshal(a)
	require.NoError(t, err)
	assert.JSONEq(t, `{
		"chainId": "0x539",
		"address": "`+testAuthDelegate+`",
		"nonce": "0x5",
		"yParity": "0x1",
		"r": "0xa3b0d711c60db28bf5cb6b6d3e9835bbaf678222f1bdddf7e3b137f746186c6",
		"s": "`+testAuthS+`"
	}`, string(b))

	var a2 Authorization
	err = json.Unmarshal(b, &a2)
	require.NoError(t, err)
	assert.Equal(t, a, &a2)

	// go-ethereum prints r and s as minimal quantities, which can have an odd number of digits
	var a3 Authorization
	err = json.Unmarshal([]byte(`{"r":"0xabc","s":"0x0abc"}`), &a3)
	require.NoError(t, err)
	assert.Equal(t, int64(0xabc), a3.R.Int64())
	assert.Equal(t, int64(0xabc), a3.S.Int64())
}

func TestAuthorizationFromRLPRoundTrip(t *testing.T) {
	ctx := context.Background()

	// From the bytes of the vector
	decoded, _, err := rlp.Decode(ethtypes.MustNewHexBytes0xPrefix(testAuthSignedRLP))
	require.NoError(t, err)
	a, err := authorizationFromRLP(ctx, decoded)
	require.NoError(t, err)
	assert.Equal(t, newTestSignedAuthorization(), a)
	addr, err := a.Recover(ctx)
	require.NoError(t, err)
	assert.Equal(t, testAuthAuthorityAddr, addr.String())

	// Zero values survive the round trip (chainId 0, revoke, nonce 0, yParity 0)
	zeros := &Authorization{
		ChainID: ethtypes.NewHexInteger64(0),
		Address: ethtypes.MustNewAddress("0x0000000000000000000000000000000000000000"),
		Nonce:   ethtypes.NewHexInteger64(0),
		YParity: ethtypes.NewHexInteger64(0),
		R:       newTestHexInteger(testAuthR),
		S:       newTestHexInteger(testAuthS),
	}
	rlpList, err := zeros.buildRLP(ctx, true)
	require.NoError(t, err)
	decoded, _, err = rlp.Decode(rlpList.Encode())
	require.NoError(t, err)
	a, err = authorizationFromRLP(ctx, decoded)
	require.NoError(t, err)
	assert.Equal(t, zeros.Address, a.Address)
	assert.Equal(t, int64(0), a.ChainID.Int64())
	assert.Equal(t, int64(0), a.Nonce.Int64())
	assert.Equal(t, int64(0), a.YParity.Int64())
	assert.Equal(t, zeros.R, a.R)
	assert.Equal(t, zeros.S, a.S)
	rlpList2, err := a.buildRLP(ctx, true)
	require.NoError(t, err)
	assert.Equal(t, rlpList.Encode(), rlpList2.Encode())
}

func TestAuthorizationFromRLPYParity27And28(t *testing.T) {
	ctx := context.Background()

	// Decoding keeps the value it finds. Recover and buildRLP then reject it.
	for _, yParity := range []int64{27, 28} {
		rlpList, err := newTestSignedAuthorization().buildRLP(ctx, true)
		require.NoError(t, err)
		rlpList[3] = rlp.WrapInt(big.NewInt(yParity))
		decoded, _, err := rlp.Decode(rlpList.Encode())
		require.NoError(t, err)
		a, err := authorizationFromRLP(ctx, decoded)
		require.NoError(t, err)
		assert.Equal(t, yParity, a.YParity.Int64())
		_, err = a.Recover(ctx)
		assert.Regexp(t, "FF22095", err)
		_, err = a.buildRLP(ctx, true)
		assert.Regexp(t, "FF22095", err)
	}
}

func TestAuthorizationFromRLPErrors(t *testing.T) {
	ctx := context.Background()

	good, err := newTestSignedAuthorization().buildRLP(ctx, true)
	require.NoError(t, err)

	// Not a list
	_, err = authorizationFromRLP(ctx, rlp.Data{0x01})
	assert.Regexp(t, "FF22094", err)

	// Nil element
	_, err = authorizationFromRLP(ctx, nil)
	assert.Regexp(t, "FF22094", err)

	// Fewer than 6 items
	_, err = authorizationFromRLP(ctx, good[0:5])
	assert.Regexp(t, "FF22097.*found 5", err)
	_, err = authorizationFromRLP(ctx, rlp.List{})
	assert.Regexp(t, "FF22097.*found 0", err)

	// More than 6 items
	_, err = authorizationFromRLP(ctx, append(append(rlp.List{}, good...), rlp.Data{0x01}))
	assert.Regexp(t, "FF22097.*found 7", err)

	// Any item that is a list instead of data
	for i := range good {
		bad := make(rlp.List, len(good))
		copy(bad, good)
		bad[i] = rlp.List{}
		_, err = authorizationFromRLP(ctx, bad)
		assert.Regexp(t, "FF22094", err, "item %d", i)
	}

	// A nil item
	bad := make(rlp.List, len(good))
	copy(bad, good)
	bad[0] = nil
	_, err = authorizationFromRLP(ctx, bad)
	assert.Regexp(t, "FF22094", err)

	// Address that is not 20 bytes
	bad = make(rlp.List, len(good))
	copy(bad, good)
	bad[1] = rlp.Data{0x01, 0x02}
	_, err = authorizationFromRLP(ctx, bad)
	assert.Regexp(t, "FF22094.*address", err)
}
